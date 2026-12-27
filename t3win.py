#!/usr/bin/env python3
"""Windows adapter for T3 Code state, pending requests, and answer relay.

Adapted from mzkmnk-labs/t3-muse at commit
93ec71edb8b1404f1fccf055128784a48348e874 (MIT License; see LICENSE).

Commands:
    python t3win.py health
    python t3win.py status
    python t3win.py setup-read-token
    python t3win.py pending
    python t3win.py events
    python t3win.py token-status
    python t3win.py revoke-read-token
    python t3win.py setup-operate-token
    python t3win.py operate-token-status
    python t3win.py revoke-operate-token
    python t3win.py answer --stdin

The read and operate credentials are separate 30-day sessions, encrypted
with Windows DPAPI for the current user and sent only to a loopback T3 Code
server. `answer --stdin` reads one JSON object:
{"request_id": "...", "response": "...", "user_approved": true}.
The flag records that the human made that exact decision; it is not
cryptographic proof. Approval responses map to T3's single-use `accept` or
`decline`, never to a permanent grant.
"""

from __future__ import annotations

import base64
import ctypes
import datetime as dt
import hashlib
import itertools
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.request import pathname2url

UPSTREAM_COMMIT = "93ec71edb8b1404f1fccf055128784a48348e874"
TOKEN_TTL_DAYS = 30
SESSION_NAME = "t3-muse-windows-read"
OPERATE_SESSION_NAME = "t3-muse-windows-operate"
TOKEN_KINDS = {
    "read": {
        "session_name": SESSION_NAME,
        "scopes": ["orchestration:read"],
        "token_file": "read-token.dpapi",
        "metadata_file": "read-token.json",
        "entropy": b"t3-muse-windows/read-token/v1",
    },
    "operate": {
        "session_name": OPERATE_SESSION_NAME,
        "scopes": ["orchestration:read", "orchestration:operate"],
        "token_file": "operate-token.dpapi",
        "metadata_file": "operate-token.json",
        "entropy": b"t3-muse-windows/operate-token/v1",
    },
}
TOKEN_MAGIC = b"T3WIN-DPAPI-1\n"
DPAPI_ENTROPY = TOKEN_KINDS["read"]["entropy"]
MAX_ANSWER = 4000
REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9:%_.~-]{0,799}")
DECISIONS = {"approve": "accept", "deny": "decline"}
MAX_MESSAGE_BYTES = 32 * 1024 * 1024
MAX_SUMMARY = 2000
CONNECT_TIMEOUT = 5
IO_TIMEOUT = 30
CLI_TIMEOUT = 60

LOOPBACK = {
    "0.0.0.0": "127.0.0.1",
    "127.0.0.1": "127.0.0.1",
    "localhost": "127.0.0.1",
    "::": "::1",
    "::1": "::1",
}
APPROVAL_KINDS = {"command", "file-read", "file-change", "mcp-elicitation", "permission"}
QUESTION_KIND = "user_input"
TOKEN_SHAPE = re.compile(r"[\x21-\x7e]+")
SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_CONTINUATION, OP_TEXT, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x8, 0x9, 0xA


class T3WinError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_z(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def t3_home() -> Path:
    return Path(os.environ.get("T3M_T3_HOME", Path.home() / ".t3")).expanduser()


def app_dir() -> Path:
    configured = os.environ.get("T3WIN_HOME")
    if configured:
        return Path(configured).expanduser()
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "t3-muse-windows"
    return Path.home() / ".t3-muse-windows"


def token_path(kind: str = "read") -> Path:
    return app_dir() / TOKEN_KINDS[kind]["token_file"]


def metadata_path(kind: str = "read") -> Path:
    return app_dir() / TOKEN_KINDS[kind]["metadata_file"]


def audit_path() -> Path:
    return app_dir() / "answer-audit.jsonl"


def db_path() -> Path:
    return Path(os.environ.get("T3M_DB", t3_home() / "userdata" / "statev2.sqlite")).expanduser()


# --- Windows DPAPI ---------------------------------------------------------


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _blob(data: bytes) -> tuple[_DataBlob, ctypes.Array]:
    buffer = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))), buffer


def _dpapi(data: bytes, protect: bool, entropy: bytes = DPAPI_ENTROPY) -> bytes:
    if os.name != "nt":
        raise T3WinError("DPAPI_UNAVAILABLE", "DPAPI token storage requires Windows")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, _in_buffer = _blob(data)
    entropy_blob, _entropy_buffer = _blob(entropy)
    out_blob = _DataBlob()
    func = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    func.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    func.restype = ctypes.c_int
    # CRYPTPROTECT_UI_FORBIDDEN = 0x1. Current-user scope is the default.
    ok = func(
        ctypes.byref(in_blob),
        "t3-muse-windows token" if protect else None,
        ctypes.byref(entropy_blob),
        None,
        None,
        0x1,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise T3WinError("DPAPI_FAILED", f"Windows DPAPI failed ({ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def protect_token(token: str, kind: str = "read") -> bytes:
    return TOKEN_MAGIC + _dpapi(
        token.encode("ascii"), protect=True, entropy=TOKEN_KINDS[kind]["entropy"]
    )


def unprotect_token(payload: bytes, kind: str = "read") -> str:
    if not payload.startswith(TOKEN_MAGIC):
        raise T3WinError("TOKEN_INSECURE", "token file is not a DPAPI token file")
    token = (
        _dpapi(
            payload[len(TOKEN_MAGIC) :],
            protect=False,
            entropy=TOKEN_KINDS[kind]["entropy"],
        )
        .decode("ascii", "strict")
        .strip()
    )
    if not TOKEN_SHAPE.fullmatch(token):
        raise T3WinError("TOKEN_INSECURE", "decrypted token has an invalid shape")
    return token


def ensure_private_app_dir() -> Path:
    folder = app_dir()
    folder.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        username = os.environ.get("USERNAME")
        if username:
            # Best-effort hardening; DPAPI remains the primary protection.
            subprocess.run(
                [
                    "icacls",
                    str(folder),
                    "/inheritance:r",
                    "/grant:r",
                    f"{username}:(OI)(CI)F",
                    "/grant:r",
                    "SYSTEM:(OI)(CI)F",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
    return folder


def write_private_file(path: Path, data: bytes, overwrite: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def read_token(kind: str = "read") -> str:
    path = token_path(kind)
    if path.is_symlink() or not path.is_file():
        raise T3WinError("NO_TOKEN", f"no DPAPI {kind} token; run setup-{kind}-token")
    try:
        return unprotect_token(path.read_bytes(), kind)
    except T3WinError:
        raise
    except Exception as exc:
        raise T3WinError("TOKEN_INSECURE", f"cannot read DPAPI token ({type(exc).__name__})") from exc


def read_metadata(kind: str = "read") -> dict:
    path = metadata_path(kind)
    if not path.is_file():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


# --- T3 CLI ----------------------------------------------------------------


def cli_command() -> tuple[list[str], dict[str, str]]:
    """Return an argument-array command for the bundled T3 CLI.

    Invoking Electron directly avoids cmd.exe quoting for future commands and
    does not depend on Node being installed.
    """

    env = os.environ.copy()
    env["ELECTRON_RUN_AS_NODE"] = "1"
    env["T3CODE_DESKTOP_CLI_LAUNCHER"] = "1"
    env.setdefault("T3CODE_HOME", str(t3_home()))
    env.setdefault("T3CODE_CLI_PATH", str(t3_home() / "bin" / "t3.cmd"))

    configured_exe = os.environ.get("T3WIN_T3_EXE")
    configured_script = os.environ.get("T3WIN_T3_SCRIPT")
    if configured_exe and configured_script:
        exe, script = Path(configured_exe), Path(configured_script)
        # The bundled script normally lives inside server.asar, so the full
        # virtual path is not a regular filesystem file.
        script_container = next((p for p in script.parents if p.suffix == ".asar"), script)
        if exe.is_file() and script_container.is_file():
            return [str(exe), str(script)], env
        raise T3WinError("T3CLI_NOT_FOUND", "configured T3 CLI executable/script not found")

    local_app_data = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    candidates = [
        local_app_data / "Programs" / "t3code",
        local_app_data / "Programs" / "T3 Code",
    ]
    for root in candidates:
        asar = root / "resources" / "server.asar"
        script = asar / "apps" / "server" / "dist" / "bin.mjs"
        exes = sorted(root.glob("*.exe")) if root.is_dir() else []
        # Prefer the desktop app over updater/helper executables.
        exes.sort(key=lambda p: (0 if "t3 code" in p.name.lower() else 1, p.name.lower()))
        for exe in exes:
            if asar.is_file() and exe.is_file():
                return [str(exe), str(script)], env
    raise T3WinError("T3CLI_NOT_FOUND", "bundled T3 Code CLI not found")


def run_cli(args: list[str], capture: bool = True) -> subprocess.CompletedProcess:
    command, env = cli_command()
    try:
        return subprocess.run(
            command + args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=CLI_TIMEOUT,
            env=env,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise T3WinError("T3CLI_FAILED", f"T3 CLI did not finish ({type(exc).__name__})") from exc


def list_sessions(kind: str = "read") -> dict[str, dict] | None:
    session_name = TOKEN_KINDS[kind]["session_name"]
    try:
        proc = run_cli(["auth", "session", "list", "--json"])
        rows = json.loads(proc.stdout.decode("utf-8"))
    except (T3WinError, UnicodeDecodeError, ValueError):
        return None
    if proc.returncode != 0 or not isinstance(rows, list):
        return None
    sessions: dict[str, dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            return None
        session_id = row.get("sessionId")
        label = (row.get("client") or {}).get("label") if isinstance(row.get("client"), dict) else None
        if row.get("subject") == session_name and label == session_name:
            if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
                return None
            sessions[session_id] = row
    return sessions


def revoke_session(session_id: str, kind: str = "read") -> bool:
    if not SESSION_ID.fullmatch(session_id):
        return False
    try:
        run_cli(["auth", "session", "revoke", session_id], capture=False)
    except T3WinError:
        pass
    remaining = list_sessions(kind)
    return remaining is not None and session_id not in remaining


def setup_token(kind: str) -> dict:
    config = TOKEN_KINDS[kind]
    session_name = config["session_name"]
    scopes = list(config["scopes"])
    ensure_private_app_dir()
    if token_path(kind).exists() or metadata_path(kind).exists():
        raise T3WinError(
            "TOKEN_EXISTS", f"{kind} token already exists; revoke it before replacing it"
        )
    before = list_sessions(kind)
    if before is None:
        raise T3WinError("ISSUE_FAILED", "could not list existing sessions before issuing a token")
    if before:
        raise T3WinError("TOKEN_EXISTS", f"a {session_name} session already exists")

    issue_args = ["auth", "session", "issue"]
    for scope in scopes:
        issue_args.extend(["--scope", scope])
    issue_args.extend(
        [
            "--ttl",
            f"{TOKEN_TTL_DAYS}d",
            "--label",
            session_name,
            "--subject",
            session_name,
            "--token-only",
        ]
    )
    proc = run_cli(issue_args)
    token = proc.stdout.decode("ascii", "ignore").strip() if proc.returncode == 0 else ""
    after = list_sessions(kind)
    new_ids = [] if after is None else [sid for sid in after if sid not in before]

    def cleanup_new_session() -> None:
        if len(new_ids) == 1:
            revoke_session(new_ids[0], kind)

    if proc.returncode != 0 or not TOKEN_SHAPE.fullmatch(token) or len(new_ids) != 1:
        cleanup_new_session()
        raise T3WinError(
            "ISSUE_FAILED", f"T3 CLI did not issue exactly one usable {kind} session"
        )

    session_id = new_ids[0]
    expires_at = after[session_id].get("expiresAt") if after else None
    if not isinstance(expires_at, str):
        expires_at = iso_z(utc_now() + dt.timedelta(days=TOKEN_TTL_DAYS))
    metadata = {
        "session_id": session_id,
        "scope": scopes,
        "issued_at": iso_z(utc_now()),
        "expires_at": expires_at,
        "upstream_commit": UPSTREAM_COMMIT,
    }
    try:
        write_private_file(token_path(kind), protect_token(token, kind))
        write_private_file(
            metadata_path(kind), json.dumps(metadata, indent=2).encode("utf-8") + b"\n"
        )
        pending_items = list_pending(read_token(kind))
    except BaseException:
        for path in (token_path(kind), metadata_path(kind)):
            try:
                path.unlink()
            except OSError:
                pass
        cleanup_new_session()
        raise
    return {
        "issued": True,
        "kind": kind,
        "scope": scopes,
        "expires_at": expires_at,
        "token_storage": "Windows DPAPI (current user)",
        "pending_count": len(pending_items),
    }


def setup_read_token() -> dict:
    return setup_token("read")


def setup_operate_token() -> dict:
    return setup_token("operate")


def token_status(kind: str = "read") -> dict:
    metadata = read_metadata(kind)
    return {
        "kind": kind,
        "token_present": token_path(kind).is_file(),
        "metadata_present": metadata_path(kind).is_file(),
        "scope": metadata.get("scope"),
        "issued_at": metadata.get("issued_at"),
        "expires_at": metadata.get("expires_at"),
        "storage": "Windows DPAPI (current user)",
    }


def operate_token_status() -> dict:
    return token_status("operate")


def revoke_token(kind: str) -> dict:
    metadata = read_metadata(kind)
    session_id = metadata.get("session_id")
    if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
        raise T3WinError("NO_TOKEN", f"no recorded {kind}-token session to revoke")
    revoked = revoke_session(session_id, kind)
    if not revoked:
        raise T3WinError("REVOKE_FAILED", "session could not be proven revoked; local token kept")
    for path in (token_path(kind), metadata_path(kind)):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    return {"revoked": True, "kind": kind, "local_token_removed": True}


def revoke_read_token() -> dict:
    return revoke_token("read")


def revoke_operate_token() -> dict:
    return revoke_token("operate")


# --- SQLite status ----------------------------------------------------------


def open_db(path: Path) -> tuple[sqlite3.Connection, str]:
    if not path.is_file():
        raise T3WinError("DB_NOT_FOUND", f"database not found: {path}")
    errors = []
    for mode, suffix in (("ro", "?mode=ro"), ("ro+immutable", "?mode=ro&immutable=1")):
        try:
            con = sqlite3.connect("file:" + pathname2url(str(path)) + suffix, uri=True, timeout=10)
            con.execute("PRAGMA query_only = ON")
            con.execute("SELECT count(*) FROM sqlite_master").fetchone()
            return con, mode
        except sqlite3.Error as exc:
            errors.append(f"{mode}: {exc}")
    raise T3WinError("DB_OPEN_FAILED", "; ".join(errors))


def table_names(con: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
    }


def health() -> dict:
    path = db_path()
    con, open_mode = open_db(path)
    try:
        tables = table_names(con)
        result = {
            "ok": True,
            "db": str(path),
            "db_open_mode": open_mode,
            "db_size_bytes": path.stat().st_size,
            "table_count": len(tables),
            "orchestration_v2": {
                name: name in tables
                for name in (
                    "orchestration_v2_projection_threads",
                    "orchestration_v2_projection_runs",
                    "orchestration_v2_projection_runtime_requests",
                    "orchestration_v2_projection_messages",
                    "orchestration_v2_projection_turn_items",
                )
            },
            "token": token_status(),
            "operate_token": token_status("operate"),
        }
    finally:
        con.close()
    try:
        host, port = server_address()
        result["server"] = {"host": host, "port": port, "loopback": True}
    except T3WinError as exc:
        result["server"] = {"ok": False, "code": exc.code, "error": exc.message}
    try:
        proc = run_cli(["--version"])
        result["t3_version"] = proc.stdout.decode("utf-8", "replace").strip() or None
    except T3WinError as exc:
        result["t3_version"] = None
        result["t3_cli_error"] = exc.message
    return result


def status(limit: int = 30) -> dict:
    path = db_path()
    con, open_mode = open_db(path)
    try:
        tables = table_names(con)
        required = {
            "orchestration_v2_projection_threads",
            "orchestration_v2_projection_runs",
            "orchestration_v2_projection_runtime_requests",
        }
        if not required <= tables:
            raise T3WinError("DB_SCHEMA", "orchestration_v2 projection tables are missing")
        project_title = (
            "(SELECT p.title FROM projection_projects p WHERE p.project_id = t.project_id)"
            if "projection_projects" in tables
            else "NULL"
        )
        rows = con.execute(
            f"""
            WITH pending AS (
                SELECT thread_id,
                       SUM(kind <> 'user_input') AS approvals,
                       SUM(kind = 'user_input') AS questions
                FROM orchestration_v2_projection_runtime_requests
                WHERE status = 'pending'
                GROUP BY thread_id
            )
            SELECT t.thread_id, t.title, {project_title},
                   COALESCE(p.approvals, 0), COALESCE(p.questions, 0),
                   t.updated_at, COALESCE(r.status, 'idle'),
                   COALESCE(r.provider, t.default_provider),
                   t.archived_at IS NOT NULL, r.run_id, r.ordinal
            FROM orchestration_v2_projection_threads t
            LEFT JOIN pending p ON p.thread_id = t.thread_id
            LEFT JOIN orchestration_v2_projection_runs r ON r.run_id = (
                SELECT x.run_id FROM orchestration_v2_projection_runs x
                WHERE x.thread_id = t.thread_id
                ORDER BY x.ordinal DESC LIMIT 1
            )
            WHERE t.deleted_at IS NULL
            ORDER BY t.updated_at DESC, t.thread_id
            """
        )
        counts = {
            "visible_threads": 0,
            "archived_threads": 0,
            "threads_waiting_approval": 0,
            "threads_waiting_input": 0,
            "pending_approvals": 0,
            "pending_questions": 0,
        }
        threads = []
        for (
            thread_id,
            title,
            project,
            approvals,
            questions,
            updated_at,
            run_status,
            provider,
            archived,
            run_id,
            run_ordinal,
        ) in rows:
            approvals = int(approvals or 0)
            questions = int(questions or 0)
            counts["pending_approvals"] += approvals
            counts["pending_questions"] += questions
            if archived:
                counts["archived_threads"] += 1
                continue
            counts["visible_threads"] += 1
            counts["threads_waiting_approval"] += approvals > 0
            counts["threads_waiting_input"] += questions > 0
            waiting = approvals > 0 or questions > 0
            if waiting or len(threads) < limit:
                threads.append(
                    {
                        "thread_id": thread_id,
                        "title": title,
                        "project_title": project,
                        "pending_approval_count": approvals,
                        "pending_user_input_count": questions,
                        "updated_at": updated_at,
                        "session_status": run_status,
                        "provider": provider,
                        "run_id": run_id,
                        "run_ordinal": run_ordinal,
                    }
                )
        return {
            "db": str(path),
            "db_open_mode": open_mode,
            "source": "orchestration_v2",
            "counts": counts,
            "threads": threads,
        }
    finally:
        con.close()


# --- Loopback WebSocket pending reader -------------------------------------


def server_address() -> tuple[str, int]:
    path = t3_home() / "userdata" / "server-runtime.json"
    if path.is_symlink() or not path.is_file():
        raise T3WinError("T3_NOT_RUNNING", "no readable T3 server runtime file")
    try:
        runtime = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise T3WinError("T3_NOT_RUNNING", "T3 server runtime file is unreadable") from exc
    host = runtime.get("host") if isinstance(runtime, dict) else None
    port = runtime.get("port") if isinstance(runtime, dict) else None
    if type(port) is not int or not 1 <= port <= 65535:
        raise T3WinError("T3_NOT_RUNNING", "T3 server runtime file has no usable port")
    target = LOOPBACK.get(host) if isinstance(host, str) else None
    if target is None:
        raise T3WinError("T3_NOT_LOCAL", "refusing to send the token to a non-loopback host")
    return target, port


class WebSocket:
    def __init__(self, sock: socket.socket, leftover: bytes = b""):
        self._sock = sock
        self._buf = bytearray(leftover)

    @classmethod
    def connect(cls, host: str, port: int, token: str) -> "WebSocket":
        try:
            sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        except OSError as exc:
            raise T3WinError("T3_NOT_RUNNING", f"T3 Code is not reachable ({type(exc).__name__})") from exc
        try:
            sock.settimeout(IO_TIMEOUT)
            leftover = cls._handshake(sock, host, port, token)
        except BaseException:
            sock.close()
            raise
        return cls(sock, leftover)

    @staticmethod
    def _handshake(sock: socket.socket, host: str, port: int, token: str) -> bytes:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        sock.sendall(
            (
                "GET /ws?orchestrationProtocol=2 HTTP/1.1\r\n"
                f"Host: {authority}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                f"Authorization: Bearer {token}\r\n"
                "\r\n"
            ).encode("ascii")
        )
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk or len(data) > 65536:
                raise T3WinError("T3_PROTOCOL", "no valid WebSocket handshake")
            data += chunk
        head, leftover = data.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        status_code = parts[1] if len(parts) > 1 else ""
        if status_code in ("401", "403"):
            raise T3WinError("TOKEN_REJECTED", f"T3 Code refused the read token (HTTP {status_code})")
        if status_code != "101":
            raise T3WinError("T3_PROTOCOL", f"WebSocket upgrade failed (HTTP {status_code})")
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        expected = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        if headers.get("sec-websocket-accept") != expected:
            raise T3WinError("T3_PROTOCOL", "bad Sec-WebSocket-Accept")
        return leftover

    def _read(self, count: int) -> bytes:
        while len(self._buf) < count:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise T3WinError("T3_PROTOCOL", "connection closed by T3 Code")
            self._buf += chunk
        data = bytes(self._buf[:count])
        del self._buf[:count]
        return data

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        size = len(payload)
        head = bytes([0x80 | opcode])
        if size < 126:
            head += bytes([0x80 | size])
        elif size < 65536:
            head += bytes([0x80 | 126]) + size.to_bytes(2, "big")
        else:
            head += bytes([0x80 | 127]) + size.to_bytes(8, "big")
        mask = os.urandom(4)
        masked = bytes(byte ^ mask[i & 3] for i, byte in enumerate(payload))
        self._sock.sendall(head + mask + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(OP_TEXT, text.encode("utf-8"))

    def recv_text(self) -> str:
        parts: list[bytes] = []
        total = 0
        deadline = time.monotonic() + IO_TIMEOUT
        while True:
            if time.monotonic() > deadline:
                raise T3WinError("T3_PROTOCOL", "timed out waiting for T3 Code")
            byte0, byte1 = self._read(2)
            if byte0 & 0x70 or byte1 & 0x80:
                raise T3WinError("T3_PROTOCOL", "unexpected WebSocket frame bits")
            size = byte1 & 0x7F
            if size == 126:
                size = int.from_bytes(self._read(2), "big")
            elif size == 127:
                size = int.from_bytes(self._read(8), "big")
            total += size
            if total > MAX_MESSAGE_BYTES:
                raise T3WinError("T3_PROTOCOL", "WebSocket message too large")
            payload = self._read(size)
            opcode = byte0 & 0x0F
            if opcode == OP_PING:
                total -= size
                self._send_frame(OP_PONG, payload)
            elif opcode == OP_PONG:
                total -= size
            elif opcode == OP_CLOSE:
                raise T3WinError("T3_PROTOCOL", "connection closed by T3 Code")
            elif opcode in (OP_TEXT, OP_CONTINUATION):
                parts.append(payload)
                if byte0 & 0x80:
                    return b"".join(parts).decode("utf-8")
            else:
                raise T3WinError("T3_PROTOCOL", f"unexpected WebSocket opcode {opcode}")

    def close(self) -> None:
        try:
            self._send_frame(OP_CLOSE, (1000).to_bytes(2, "big"))
        except OSError:
            pass
        self._sock.close()


def _exit_value(exit_message: dict):
    if exit_message.get("_tag") == "Success":
        return exit_message.get("value")
    for cause in exit_message.get("cause") or []:
        if not isinstance(cause, dict):
            continue
        error = cause.get("error")
        if isinstance(error, dict):
            if error.get("_tag") == "EnvironmentAuthorizationError":
                raise T3WinError("TOKEN_SCOPE", str(error.get("message"))[:500])
            text = error.get("detail") or error.get("message") or error.get("_tag")
            raise T3WinError("SERVER_REJECTED", str(text)[:500])
        if "defect" in cause:
            raise T3WinError("SERVER_REJECTED", str(cause["defect"])[:500])
    raise T3WinError("SERVER_REJECTED", "the request ended without a result")


class Rpc:
    def __init__(self, ws: WebSocket):
        self._ws = ws
        self._ids = itertools.count(1)

    def _send(self, message: dict) -> None:
        self._ws.send_text(json.dumps(message, ensure_ascii=False))

    def _request(self, tag: str, payload: dict) -> str:
        request_id = str(next(self._ids))
        self._send(
            {"_tag": "Request", "id": request_id, "tag": tag, "payload": payload, "headers": []}
        )
        return request_id

    def _messages(self):
        while True:
            decoded = json.loads(self._ws.recv_text())
            for message in decoded if isinstance(decoded, list) else [decoded]:
                if not isinstance(message, dict):
                    raise T3WinError("T3_PROTOCOL", "non-object RPC message")
                if message.get("_tag") == "Defect":
                    raise T3WinError("T3_PROTOCOL", str(message.get("defect"))[:500])
                yield message

    def call(self, tag: str, payload: dict):
        request_id = self._request(tag, payload)
        for message in self._messages():
            if message.get("_tag") == "Exit" and message.get("requestId") == request_id:
                return _exit_value(message.get("exit") or {})

    def shell_snapshot(self) -> dict:
        request_id = self._request("orchestration.subscribeShell", {})
        for message in self._messages():
            if message.get("requestId") != request_id:
                continue
            if message.get("_tag") == "Exit":
                _exit_value(message.get("exit") or {})
                raise T3WinError("T3_PROTOCOL", "shell stream had no snapshot")
            if message.get("_tag") == "Chunk":
                for item in message.get("values") or []:
                    if isinstance(item, dict) and item.get("kind") == "snapshot":
                        self._send({"_tag": "Interrupt", "requestId": request_id})
                        snapshot = item.get("snapshot")
                        if not isinstance(snapshot, dict):
                            raise T3WinError("T3_PROTOCOL", "shell snapshot was not an object")
                        return snapshot
                self._send({"_tag": "Ack", "requestId": request_id})


def _short(text):
    if text is None:
        return None
    text = str(text)
    return text if len(text) <= MAX_SUMMARY else text[:MAX_SUMMARY] + "…"


def _option_answer(option: dict):
    return option.get("value") if option.get("value") is not None else option.get("label")


def _choices(question: dict) -> list[dict]:
    return [
        {
            "answer": _option_answer(option),
            "label": option.get("label"),
            "description": option.get("description"),
        }
        for option in question.get("options") or []
        if isinstance(option, dict)
    ]


def describe_pending(thread: dict, request: dict, item: dict | None) -> dict:
    is_question = request.get("kind") == QUESTION_KIND
    entry = {
        "request_id": request.get("id"),
        "thread_id": thread.get("id"),
        "thread_title": thread.get("title"),
        "kind": "user-input" if is_question else "approval",
        "provider_kind": request.get("kind"),
        "created_at": request.get("createdAt"),
        "answerable": True,
    }
    if item is None:
        entry.update(
            {
                "summary": None,
                "answerable": False,
                "unanswerable_reason": "T3 Code returned no details for it",
            }
        )
        return entry
    if is_question:
        questions = [q for q in item.get("questions") or [] if isinstance(q, dict)]
        if len(questions) == 1:
            entry["summary"] = _short(questions[0].get("question"))
            choices = _choices(questions[0])
            if choices:
                entry["choices"] = choices
        else:
            entry["summary"] = _short(" / ".join(str(q.get("question")) for q in questions))
            entry["questions"] = [
                {"id": q.get("id"), "question": q.get("question"), "choices": _choices(q)}
                for q in questions
            ]
            entry["answerable"] = False
            entry["unanswerable_reason"] = "it has several questions; answer it in the T3 Code app"
    else:
        entry["summary"] = _short(item.get("prompt") or item.get("title"))
        if item.get("reason"):
            entry["reason"] = _short(item.get("reason"))
        offered = {
            option.get("decision"): option
            for option in item.get("options") or []
            if isinstance(option, dict)
        }
        choices = []
        for answer, decision in (("approve", "accept"), ("deny", "decline")):
            if offered and decision not in offered:
                continue
            choice = {"answer": answer}
            warning = offered.get(decision, {}).get("warning")
            if warning:
                choice["warning"] = warning
            choices.append(choice)
        entry["choices"] = choices
    capability = request.get("responseCapability") or {}
    if isinstance(capability, dict) and capability.get("type") == "not_resumable":
        entry["answerable"] = False
        entry["unanswerable_reason"] = capability.get("reason") or "T3 Code can no longer deliver this"
    return entry


def iter_pending_raw(rpc: Rpc):
    """Yield (thread, request, turn item or None) for each pending request."""

    snapshot = rpc.shell_snapshot()
    for thread in snapshot.get("threads") or []:
        if not isinstance(thread, dict) or not thread.get("pendingRuntimeRequest"):
            continue
        projection = rpc.call(
            "orchestration.getThreadProjection", {"threadId": thread.get("id")}
        )
        if not isinstance(projection, dict):
            raise T3WinError("T3_PROTOCOL", "thread projection was not an object")
        items = {
            item.get("requestId"): item
            for item in projection.get("turnItems") or []
            if isinstance(item, dict)
            and item.get("type") in ("approval_request", "user_input_request")
        }
        for request in projection.get("runtimeRequests") or []:
            if not isinstance(request, dict) or request.get("status") != "pending":
                continue
            if request.get("kind") in APPROVAL_KINDS or request.get("kind") == QUESTION_KIND:
                yield thread, request, items.get(request.get("id"))


def list_pending(token: str) -> list[dict]:
    host, port = server_address()
    ws = WebSocket.connect(host, port, token)
    try:
        return [describe_pending(*found) for found in iter_pending_raw(Rpc(ws))]
    finally:
        ws.close()


def pending() -> dict:
    items = list_pending(read_token())
    return {"pending_count": len(items), "pending": items}


def events() -> dict:
    """One read-only snapshot for the notification poller."""

    snapshot = status(limit=10000)
    return {
        "observed_at": iso_z(utc_now()),
        "counts": snapshot["counts"],
        "threads": [
            {
                key: thread.get(key)
                for key in (
                    "thread_id",
                    "title",
                    "project_title",
                    "updated_at",
                    "session_status",
                    "provider",
                    "run_id",
                    "run_ordinal",
                )
            }
            for thread in snapshot["threads"]
        ],
        "pending": list_pending(read_token()),
        "read_token": token_status(),
        "operate_token": token_status("operate"),
    }


# --- Answer relay ------------------------------------------------------------


def validate_answer_payload(payload) -> tuple[str, str]:
    if not isinstance(payload, dict):
        raise T3WinError("USAGE", "answer payload must be a JSON object")
    if set(payload) != {"request_id", "response", "user_approved"}:
        raise T3WinError(
            "USAGE", "answer payload must contain request_id, response, and user_approved"
        )
    if payload.get("user_approved") is not True:
        raise T3WinError(
            "USER_APPROVAL_REQUIRED",
            "user_approved must be true, recording that the human made this exact decision",
        )
    request_id = payload.get("request_id")
    response = payload.get("response")
    if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
        raise T3WinError("INVALID_REQUEST_ID", "not a valid request id")
    if not isinstance(response, str) or not response.strip():
        raise T3WinError("INVALID_ANSWER", "the answer text is empty")
    if len(response) > MAX_ANSWER:
        raise T3WinError("INVALID_ANSWER", f"the answer text is over {MAX_ANSWER} characters")
    return request_id, response


def _not_resumable_reason(request: dict):
    capability = request.get("responseCapability") or {}
    if isinstance(capability, dict) and capability.get("type") == "not_resumable":
        return capability.get("reason") or "T3 Code can no longer deliver this"
    return None


def _question_answer(question: dict, text: str):
    resolved = next(
        (
            _option_answer(option)
            for option in question.get("options") or []
            if isinstance(option, dict)
            and text in (option.get("value"), option.get("label"))
        ),
        None,
    )
    if resolved is None:
        if question.get("allowCustomAnswer") is False:
            raise T3WinError(
                "ANSWER_NOT_A_CHOICE", "this question only accepts one of its choices"
            )
        return text
    return [resolved] if question.get("multiSelect") else resolved


def respond_command(thread: dict, request: dict, item: dict | None, response: str) -> dict:
    reason = _not_resumable_reason(request)
    if reason:
        raise T3WinError("NOT_ANSWERABLE", str(reason)[:500])
    if item is None:
        raise T3WinError(
            "DETAILS_UNAVAILABLE",
            "T3 Code returned no details for this request, so it cannot have been shown to the user",
        )
    command = {
        "type": "runtime-request.respond",
        "commandId": f"t3win:{uuid.uuid4()}",
        "threadId": thread.get("id"),
        "requestId": request.get("id"),
    }
    if request.get("kind") == QUESTION_KIND:
        questions = [q for q in item.get("questions") or [] if isinstance(q, dict)]
        if len(questions) != 1:
            raise T3WinError(
                "MULTI_QUESTION",
                f"this request has {len(questions)} questions and one text cannot answer them",
            )
        question = questions[0]
        if not isinstance(question.get("id"), str):
            raise T3WinError("DETAILS_UNAVAILABLE", "question has no usable id")
        command["answers"] = {
            question["id"]: _question_answer(question, response.strip())
        }
        return command

    decision = DECISIONS.get(response)
    if decision is None:
        raise T3WinError(
            "INVALID_APPROVAL_RESPONSE",
            "this request is an approval; response must be exactly approve or deny",
        )
    offered = [
        option.get("decision")
        for option in item.get("options") or []
        if isinstance(option, dict)
    ]
    if offered and decision not in offered:
        raise T3WinError(
            "DECISION_NOT_OFFERED", f"{response} is not offered for this request"
        )
    command["decision"] = decision
    return command


def append_audit(entry: dict) -> None:
    ensure_private_app_dir()
    path = audit_path()
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "ab") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False).encode("utf-8") + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        raise


def answer(payload) -> dict:
    request_id, response = validate_answer_payload(payload)
    audit_base = {
        "at": iso_z(utc_now()),
        "request_id": request_id,
        "response_sha256": hashlib.sha256(response.encode("utf-8")).hexdigest(),
        "response_chars": len(response),
        "user_approved": True,
    }
    token = read_token("operate")
    host, port = server_address()
    ws = WebSocket.connect(host, port, token)
    thread = request = item = None
    try:
        rpc = Rpc(ws)
        for found_thread, found_request, found_item in iter_pending_raw(rpc):
            if found_request.get("id") == request_id:
                thread, request, item = found_thread, found_request, found_item
                break
        if request is None:
            raise T3WinError(
                "REQUEST_NOT_FOUND",
                "no pending request has that id; it may already be answered",
            )
        command = respond_command(thread, request, item, response)
        ack = rpc.call("orchestration.dispatchCommand", command)
    except T3WinError as exc:
        append_audit(
            {
                **audit_base,
                "thread_id": thread.get("id") if isinstance(thread, dict) else None,
                "kind": request.get("kind") if isinstance(request, dict) else None,
                "result": "refused_or_failed",
                "error_code": exc.code,
            }
        )
        raise
    finally:
        ws.close()

    result = {
        "answered": True,
        "request_id": request_id,
        "thread_id": thread.get("id"),
        "kind": "user-input" if request.get("kind") == QUESTION_KIND else "approval",
        "provider_kind": request.get("kind"),
        "user_approved": True,
        "command_id": command["commandId"],
        "ack": ack,
    }
    if "decision" in command:
        result["decision"] = command["decision"]
    append_audit(
        {
            **audit_base,
            "thread_id": result["thread_id"],
            "kind": result["provider_kind"],
            "result": "answered",
            "command_id": command["commandId"],
            "decision": command.get("decision"),
        }
    )
    return result


def answer_stdin() -> dict:
    raw = sys.stdin.buffer.read(64 * 1024 + 1)
    if len(raw) > 64 * 1024:
        raise T3WinError("USAGE", "answer payload is too large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise T3WinError("USAGE", "answer payload is not valid UTF-8 JSON") from exc
    return answer(payload)


COMMANDS = {
    "health": health,
    "status": status,
    "setup-read-token": setup_read_token,
    "pending": pending,
    "events": events,
    "token-status": token_status,
    "revoke-read-token": revoke_read_token,
    "setup-operate-token": setup_operate_token,
    "operate-token-status": operate_token_status,
    "revoke-operate-token": revoke_operate_token,
}


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, OSError, ValueError):
            pass
    is_answer = argv[1:] == ["answer", "--stdin"]
    if not is_answer and (len(argv) != 2 or argv[1] not in COMMANDS):
        print(
            json.dumps(
                {
                    "error": {
                        "code": "USAGE",
                        "message": "usage: t3win.py " + "|".join(COMMANDS) + "|answer --stdin",
                    }
                },
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 2
    try:
        result = answer_stdin() if is_answer else COMMANDS[argv[1]]()
    except T3WinError as exc:
        print(
            json.dumps({"error": {"code": exc.code, "message": exc.message}}, ensure_ascii=False),
            file=sys.stderr,
        )
        return 3
    except Exception as exc:  # Fail closed without leaking local values.
        print(
            json.dumps(
                {"error": {"code": "INTERNAL", "message": f"unexpected {type(exc).__name__}"}},
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 4
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
