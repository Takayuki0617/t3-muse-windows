#!/usr/bin/env python3
"""Poll T3 Code over SSH and emit de-duplicated notification events.

Output is one line: WAKE<TAB>JSON or SILENT<TAB>JSON. The hook wrapper turns
that into the runtime's wake/silent decision. State is kept in the hook state
directory. The first successful poll is a silent baseline, so historical
completions are not reported.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

TERMINAL = {"completed", "failed", "interrupted"}
MAX_EVENTS = 20


def ssh_command(env: dict[str, str] | None = None) -> list[str]:
    """Build the SSH command from environment configuration.

    T3WIN_SSH_HOST is required in normal use. It should name an SSH host
    alias whose key-based login reaches the Windows machine running T3 Code.
    T3WIN_SSH_CONFIG, T3WIN_REMOTE_PYTHON, and T3WIN_REMOTE_SCRIPT are
    optional overrides.
    """

    env = os.environ if env is None else env
    command = ["ssh"]
    ssh_config = env.get("T3WIN_SSH_CONFIG")
    if ssh_config:
        command.extend(["-F", ssh_config])
    command.extend(
        [
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            env.get("T3WIN_SSH_HOST", "t3-windows"),
            env.get("T3WIN_REMOTE_PYTHON", "python"),
            env.get(
                "T3WIN_REMOTE_SCRIPT",
                "AppData/Local/t3-muse-windows/app/t3win.py",
            ),
            "events",
        ]
    )
    return command


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_z(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value):
    if not isinstance(value, str):
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def thread_state(thread: dict) -> dict:
    return {
        "run_id": thread.get("run_id"),
        "run_ordinal": thread.get("run_ordinal"),
        "status": thread.get("session_status"),
        "updated_at": thread.get("updated_at"),
        "title": thread.get("title"),
        "project_title": thread.get("project_title"),
        "provider": thread.get("provider"),
    }


def snapshot_state(snapshot: dict, previous: dict | None = None) -> dict:
    previous = previous or {}
    return {
        "version": 1,
        "baseline_at": previous.get("baseline_at") or snapshot.get("observed_at"),
        "last_success_at": snapshot.get("observed_at"),
        "threads": {
            thread["thread_id"]: thread_state(thread)
            for thread in snapshot.get("threads") or []
            if isinstance(thread, dict) and isinstance(thread.get("thread_id"), str)
        },
        "pending": {
            item["request_id"]: item
            for item in snapshot.get("pending") or []
            if isinstance(item, dict) and isinstance(item.get("request_id"), str)
        },
        "consecutive_failures": 0,
        "last_error": None,
        "expiry_notified_for": previous.get("expiry_notified_for"),
    }


def diff_events(previous: dict, snapshot: dict) -> list[dict]:
    events: list[dict] = []
    old_threads = previous.get("threads") or {}
    baseline_at = parse_time(previous.get("baseline_at"))

    for thread in snapshot.get("threads") or []:
        if not isinstance(thread, dict) or not isinstance(thread.get("thread_id"), str):
            continue
        thread_id = thread["thread_id"]
        status = thread.get("session_status")
        if status not in TERMINAL:
            continue
        old = old_threads.get(thread_id)
        if isinstance(old, dict):
            changed_run = old.get("run_id") != thread.get("run_id")
            was_running = old.get("status") == "running"
            if not changed_run and not was_running:
                continue
            if old.get("status") == status and not changed_run:
                continue
        else:
            updated_at = parse_time(thread.get("updated_at"))
            if baseline_at is None or updated_at is None or updated_at <= baseline_at:
                continue
        events.append(
            {
                "type": f"thread_{status}",
                "thread_id": thread_id,
                "run_id": thread.get("run_id"),
                "run_ordinal": thread.get("run_ordinal"),
                "title": thread.get("title"),
                "project_title": thread.get("project_title"),
                "provider": thread.get("provider"),
                "updated_at": thread.get("updated_at"),
            }
        )

    old_pending = previous.get("pending") or {}
    new_pending = {
        item["request_id"]: item
        for item in snapshot.get("pending") or []
        if isinstance(item, dict) and isinstance(item.get("request_id"), str)
    }
    for request_id, item in new_pending.items():
        if request_id not in old_pending:
            events.append({"type": "pending_new", **item})
    for request_id, item in old_pending.items():
        if request_id not in new_pending:
            events.append(
                {
                    "type": "pending_resolved",
                    "request_id": request_id,
                    "thread_id": item.get("thread_id"),
                    "thread_title": item.get("thread_title"),
                    "kind": item.get("kind"),
                    "provider_kind": item.get("provider_kind"),
                }
            )

    observed_at = parse_time(snapshot.get("observed_at")) or utc_now()
    for label in ("read_token", "operate_token"):
        token = snapshot.get(label) or {}
        expires_at = token.get("expires_at")
        expiry = parse_time(expires_at)
        if (
            expiry is not None
            and expiry - observed_at <= dt.timedelta(days=7)
            and previous.get("expiry_notified_for") != expires_at
        ):
            events.append(
                {
                    "type": "token_expiring",
                    "token_kind": token.get("kind") or label.removesuffix("_token"),
                    "expires_at": expires_at,
                }
            )
    return events


def load_state(path: Path) -> dict | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) and value.get("version") == 1 else None


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".state-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def fetch_snapshot() -> dict:
    proc = subprocess.run(
        ssh_command(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=40,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        raise RuntimeError(detail[-1][:300] if detail else f"ssh exited {proc.returncode}")
    snapshot = json.loads(proc.stdout)
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("threads"), list):
        raise RuntimeError("events snapshot had an unexpected shape")
    return snapshot


def poll(state_path: Path, dry_run: bool = False) -> tuple[bool, dict]:
    previous = load_state(state_path)
    try:
        snapshot = fetch_snapshot()
    except Exception as exc:
        failures = int((previous or {}).get("consecutive_failures") or 0) + 1
        if previous is not None and not dry_run:
            previous["consecutive_failures"] = failures
            previous["last_error"] = f"{type(exc).__name__}: {exc}"[:500]
            previous["last_failure_at"] = iso_z(utc_now())
            save_state(state_path, previous)
        return False, {
            "reason": "t3_unreachable_or_invalid",
            "consecutive_failures": failures,
            "error": f"{type(exc).__name__}: {exc}"[:500],
        }

    if previous is None:
        state = snapshot_state(snapshot)
        if not dry_run:
            save_state(state_path, state)
        return False, {
            "reason": "baseline_created",
            "threads": len(state["threads"]),
            "pending": len(state["pending"]),
            "observed_at": snapshot.get("observed_at"),
        }

    events = diff_events(previous, snapshot)
    state = snapshot_state(snapshot, previous)
    expiry_events = [e for e in events if e.get("type") == "token_expiring"]
    if expiry_events:
        state["expiry_notified_for"] = expiry_events[-1].get("expires_at")
    if not dry_run:
        save_state(state_path, state)
    if not events:
        return False, {
            "reason": "no_new_events",
            "threads": len(state["threads"]),
            "pending": len(state["pending"]),
            "observed_at": snapshot.get("observed_at"),
        }
    return True, {
        "reason": "t3_events",
        "observed_at": snapshot.get("observed_at"),
        "event_count": len(events),
        "events": events[:MAX_EVENTS],
        "overflow_count": max(0, len(events) - MAX_EVENTS),
    }


def main() -> int:
    state_dir = Path(
        os.environ.get("T3WIN_STATE_DIR")
        or os.environ.get("HATCH_HOOK_STATE_DIR")
        or Path.home() / ".local/state/t3-muse-windows"
    )
    dry_run = os.environ.get("T3WIN_DRY_RUN") == "1" or os.environ.get("HATCH_HOOK_DRY_RUN") == "1"
    wake, payload = poll(state_dir / "state.json", dry_run=dry_run)
    print(("WAKE" if wake else "SILENT") + "\t" + json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
