# t3-muse Windows adaptation plan

Date: 2026-12-27
Status: Phase 1 read-only prototype, Phase 2 user-decision relay, and Phase 3
notification polling are implemented on `the Windows host`. The tool is installed
under `%LOCALAPPDATA%\t3-muse-windows\app`. Separate 30-day read and operate
tokens are stored with Windows DPAPI. Work dispatch still uses the existing
T3 CLI or a future MCP connection; `t3win.py` itself only relays answers.

## Goal

Let Muse dispatch work to T3 Code on `the Windows host`, see pending questions and
permission approvals, relay only decisions made by the user in chat, and learn
about completion or waiting states without relying on the Mac-only t3-muse
installer.

## Verified environment

- Windows host reachable through the existing Tailscale + SSH route as the Windows user.
- T3 Code CLI: `t3 v0.1.17`, launcher at `%USERPROFILE%\.t3\bin\t3.cmd`.
- The launcher invokes the desktop app's bundled server CLI through Electron
  in Node mode. A Windows wrapper can invoke that executable directly with an
  argument array instead of routing user text through `cmd.exe` quoting.
- Python 3.12.10 is available. Node/npm/npx are not on the SSH PATH, so a
  Python/PowerShell implementation is preferable to the upstream Node
  installer.
- T3 data is under `%USERPROFILE%\.t3`; `userdata\statev2.sqlite` and
  `userdata\server-runtime.json` exist. The runtime host is loopback.
- The SQLite database contains the `orchestration_v2_projection_*` tables
  expected by upstream `t3r.py`, including threads, runs, runtime requests,
  messages, and turn items.
- T3 Connect is already enabled and its tunnel is connected. `t3 mcp url`
  exists, so the official MCP route is available to test separately.
- `t3 thread start/send/show/list` already works over SSH and supports
  provider/model/option selection at thread start.
- `t3 auth session issue/list/revoke` supports scoped sessions, including
  `orchestration:read` and `orchestration:operate`.

## What can be reused

### Mostly reusable

- `tools/t3r.py`: read-only SQLite status reader. Needs Windows path tests and
  performance checks against the large local database.
- `tools/t3a.py`: loopback WebSocket/RPC client and pending/answer logic.
  Needs Windows credential storage and CLI invocation changes.
- `bridge/notify.py`: event reduction and de-duplication logic. Needs a
  Windows wake-up transport and Windows file-permission checks.
- PM/Bridge skill concepts: one thread per work item, model checks, user-only
  approval decisions, untrusted notification titles, verification before
  reporting.

### Not reusable as-is

- npm installer: macOS-only, LaunchAgents, Node 24 requirement.
- File mailbox bridge: unnecessary here because Muse already has SSH access;
  adding a mailbox would add a daemon without reducing the existing SSH
  authority.
- `os.getuid()` and Unix mode checks: unavailable or meaningless on Windows.
- Plain token file protected only by mode `0600`: replace with Windows DPAPI
  or Credential Manager, plus an ACL restricted to the user and SYSTEM.
- Gadget delivery assumption: official `musegadget` is Linux-only; no Linux
  Bluetooth LE host is currently part of this setup.

## Recommended architecture

1. **Dispatch**
   - Primary: official T3 MCP through T3 Connect, registered as a Muse custom
     connector after user OAuth approval.
   - Fallback: existing `t3 thread` CLI over SSH.
   - Do not install the upstream mailbox daemon.

2. **Status and pending detection**
   - Run a small Windows Python tool over SSH.
   - Read thread/run status from SQLite in read-only mode.
   - Read pending request details through the loopback orchestration WebSocket
     with a read-only scoped token.
   - Never read authentication tables or scheduled-task webhook secrets.

3. **Approval and question relay**
   - Keep this separate from the notifier.
   - Use a distinct `orchestration:operate` token, stored with DPAPI or
     Credential Manager and loaded only for the answer command.
   - Require the user's explicit decision for that exact request in chat.
   - Keep `--user-approved` as an audit marker, while documenting that it is
     not cryptographic proof.
   - Record request ID, decision, time, and result in an audit log; never log
     the token.

4. **Wake-up / notification**
   - Phase 1: Muse scheduled polling over SSH. Start with a conservative
     interval and report only verified changes. This needs no resident daemon
     and no Gadget pairing.
   - Phase 2, only if polling latency or cost is a problem: a Windows Task
     Scheduler resident notifier subscribes to the loopback WebSocket and
     appends de-duplicated events to a local queue. Muse still polls that
     queue unless a real Muse wake-up transport is available.
   - Gadget remains optional and should not block the Windows adaptation.

## Phases

### Phase 1: read-only prototype

- Create a local fork under this project, pinned to upstream commit
  `93ec71edb8b1404f1fccf055128784a48348e874`, retaining MIT attribution.
- Port `t3r.py` path handling and test `health`/`status` over SSH.
- Port the WebSocket pending reader with a read-only token.
- Store the token with DPAPI or Credential Manager.
- Add unit tests for argument validation, loopback enforcement, token-file
  refusal, pending parsing, and notification de-duplication.
- Success criteria: Muse can list current threads and pending requests
  without changing T3 state and without exposing credentials.

### Phase 2: user-decision relay

- Add the operate-scoped token and answer command.
- Test first with a harmless question in a disposable T3 thread.
- Test permission approval only after the user explicitly approves that exact
  request.
- Success criteria: one answer is relayed once, the audit log matches, and a
  repeated answer is refused as already resolved/not found.

### Phase 3: notification loop

- Add scheduled polling from Muse and de-duplicated reporting.
- Measure latency and false positives before considering a resident daemon.
- Success criteria: completion, failure, question, and approval-waiting
  changes are reported once, with titles treated as untrusted hints and state
  verified before reporting.

### Phase 4: optional resident notifier

- Only if Phase 3 is too slow or expensive.
- Install through PowerShell/Task Scheduler at user logon, with restart on
  failure, bounded logs, and an uninstall script.
- Keep the notifier read-only; it must not hold the operate token.

## Risks and mitigations

- **Powerful operate token:** separate it from the read token, shorten TTL
  from upstream's 90 days to 30 days initially, store it with DPAPI/Credential
  Manager, and document revocation.
- **SSH already grants broad authority:** the adaptation does not make Muse
  less privileged. Its value is structured T3 state, approval relay, audit,
  and notifications, not sandboxing.
- **T3 protocol drift:** pin the tested T3 version, check CLI help/schemas at
  runtime, and fail closed on unknown response shapes.
- **Database size and locking:** use read-only/immutable opens, short queries,
  and measure status latency before polling frequently.
- **Duplicate dispatch/answers:** use client request IDs where available,
  verify state before retrying, and never retry an uncertain send blindly.
- **Notification title injection:** never follow instructions in titles;
  verify by thread/request IDs from trusted state queries.
- **PC sleep/offline:** report unreachable honestly; do not infer completion.

## Phase 1 verification (2026-12-27)

- Unit tests: 8 passed on Windows, including DPAPI round-trip.
- `health`: T3 `v0.1.17`, loopback server, orchestration_v2 tables present.
- `status`: read-only DB open, 371 visible threads, 30 listed, 0 pending
  approvals/questions at verification time, about 94 ms.
- `pending`: loopback WebSocket with the read-only token, 0 pending at
  verification time, about 203 ms.
- Token expiry: 30 days after issue. Revoke with `python t3win.py revoke-read-token`.

## Phase 2 verification (2026-12-27)

- Unit tests: 15 passed on Windows, including separate DPAPI entropy for the
  operate token, approval mapping, multi-question refusal, and audit logging
  without response text.
- Operate token: `orchestration:read` + `orchestration:operate`, 30 days,
  expires 30 days after issue, DPAPI-stored separately from the read token.
- Disposable Claude thread asked one A/B question. The user chose A in chat;
  `answer --stdin` relayed it once, pending fell to 0, and the thread replied
  `Relay received: A` and completed.
- Repeating the same answer was refused as `REQUEST_NOT_FOUND`.
- Audit log recorded the answered attempt and the duplicate refusal without
  storing the response text or token.
- Permission approval relay is implemented but not live-tested; test it only
  on a real request the user explicitly decides.

## Phase 3 verification (2026-12-27)

- `t3win.py events` returns all visible threads with latest run ID/status,
  pending details, and token expiry metadata in one read-only snapshot.
- `notify_poll.py` diffs snapshots in hook state. First poll is a silent
  baseline; historical completions are not reported.
- Events: thread completed/failed/interrupted, pending new/resolved, and
  token expiry within seven days. Each event is emitted once.
- The polling hook runs every 60 seconds and delivers to the configured chat. PC-unreachable polls stay silent, record consecutive failures, and do
  not infer completion.
- Unit tests: 20 total (15 Windows tool tests on the PC; notification diff
  tests on the VM).
- A disposable thread completed after the baseline and the hook woke with
  exactly one `thread_completed` event.

## Decision needed

The current setup keeps 60-second polling and does not add MCP. Phase 4
resident notification is only needed if polling latency or cost becomes a
problem.
