# ServerShield • system design

Phase 1 design. See [security boundaries](threat-model.md), [screen review](screens.html), [verification](verification.md) and [decisions](../DECISIONS.md).

## Deployment and boundaries

```text
Local Qt client (desktop UID) ───────────┐
Remote Qt client → verified SSH → relay ─┤ server UID of signed-in user
                                         ├─ monitor.sock → agent → local SQLite
                                         └─ control.sock → helper → OS adapters
                                                              ↑
                                      early boot recovery + independent timer
```

Both sockets use pathname Unix streams under root-owned /run/servershield. No TCP listener. A local client connects directly to each. In remote mode an unprivileged fixed SSH subsystem relays bounded frames to the selected socket on the server. No shell, port forwarding, environment overrides, command strings or agent forwarding. The original server user must own each connecting process. Passing the request through the monitor would hide those credentials.

The agent runs continuously as servershield with narrowly scoped journal and file access, no login, no network administration, no sudo and no Docker socket. Grant only reviewed log ACLs, including rotation. Report missing fields when process ownership or container data is inaccessible. Prefer a separately approved fixed inventory export from the helper to granting broad privileges. Isolate delivery workers from parsers and secret storage. The UI rejects effective UID zero. Install system units and immutable code through a verified package transaction. Remote bootstrap needs existing administrative authorization through the SSH session and a verified package digest. Never pipe downloaded scripts into a shell. Cancel on insufficient access. Group changes require a fresh login.

## API v1 proposal

Use a 4-byte unsigned big-endian length followed by UTF-8 JSON, capped at 256 KiB before allocation, nesting depth 8. Reject duplicate keys, invalid Unicode, non-finite numbers, unknown fields, wrong types and trailing bytes. Time out partial frames. Limit connections and in-flight requests per UID. Start with hello and negotiate an exact common major, server identity, boot ID, clock and individual capabilities with availability reasons. Incompatible versions close without mutation.

| Endpoint | Methods | Result |
| --- | --- | --- |
| monitor | hello, health, sources, inventory | Observation time, coverage, stale flags, per-adapter errors |
| monitor | incidents, evidence, timeline, activity | Stable cursor pages of at most 100 items scoped to server and filter |
| monitor | subscribe, resume | Sequence-numbered deltas, bounded backlog, gap requires a fresh snapshot |
| control | preview | Typed action, affected resources, risk, protected paths, digest, expiry |
| control | apply, status, confirm, revert | Transaction ID, verified phase, remaining duration, recovery result |

Request envelope fields are version, request_id, method and params. Responses echo version and request_id with exactly one of result or error. Errors include stable code, localization key, safe arguments, retryability and remediation. Never forward raw exception strings. For writes, bind a single-use server nonce to the UID, session, boot, target, canonical arguments and baseline hash. Persist the request ID and result so retries return status without reapplying. Reject changed payloads, stale previews and cross-host confirmations. Reconnect queries status first. A new connection never implicitly confirms.

## Mutation and recovery

[Machine-readable state graph](../contracts/change.json) describes one risky transaction. All changes require a review, authorization, fresh validation, backup, application, independent readback and activity entry. Undo after commit starts a new reviewed transaction with conflict checks. Scheduled changes require prior approval of a narrow policy, expiry and exclusions. Disable automatic mutation if its safeguards cannot be enforced.

1. Serialize writes under a host lock. Recheck protected access against current kernel sessions and trusted settings. Validate adapter ownership, native syntax, free space, boot recovery availability and restore readiness. Refuse ambiguous stacks and changes that cannot be backed up or verified.
2. Save runtime and persistent configuration, ownership, modes, dependencies and prior generation in root-only storage independent of agent retention. Sync files and directory, atomically publish pending state and reserve recovery space. On any incomplete preflight leave policy intact.
3. Arm and verify a separate systemd timer and restore service before touching policy. Record boot ID and elapsed-time deadline, use explicit tight AccuracySec and zero randomized delay. Timer starts before apply. Bound apply time and child lifetime so a stalled writer cannot hold the recovery lock indefinitely. Recovery fences late writes and cancels the apply worker before restore.
4. Read back both families, effective packet path and management access. Require fresh connectivity proof through the intended path before accepting explicit Keep. For password disable, require an independent successful key-only connection to the pinned host and account first. Verification failure starts restoration immediately. Lost clients leave the timer armed.
5. Under the same lock, check deadline again and sync a committed record before disarming. Late callbacks recheck transaction identity. Until commit, reboot invokes idempotent recovery ordered before managed firewall load, networking and SSH where feasible. Validate actual unit dependencies per distribution before enabling writes. Restore only the owned changes, check for external drift, verify baseline and retain failed records for retry. Surface failure prominently and lock mutations. Never report success on timer expiry alone.

## Collection and storage

Read os-release as data using ID and VERSION_ID, fall back to ID_LIKE for candidate selection only. Probe architecture, service manager, package database, log permissions and actual firewall owner separately. Ubuntu and Debian first. An unknown combination advertises only verified reads. Without a usable local agent offer verified SSH inventory through an available restricted reader or explain unavailability.

Each source emits provenance, cursor, UTC event and receive times, normalized IP, target, observed facts and bounded raw bytes. Prefer one authoritative source per service. Commit cursor and aggregate in one transaction. Use journal cursor or file identity plus offset for replay protection. Handle rotation, truncation and clock jumps with explicit coverage gaps. Never deduplicate by identical text alone.

Local SQLite tables planned for sources, checkpoints, observations, incidents, sessions, metrics, alert_outbox and activity. Index by source/cursor (unique), incident/time, address/time and delivery deadline. One batch writer, short paged readers, bounded WAL with checkpoint monitoring, age and byte caps including sidecars, and incremental cleanup. Purge expired evidence first. Under pressure preserve counters and critical records where possible, bound queues, flag dropped records and suspend collection before exhausting the filesystem. Never purge pending recovery. Redact sensitive fields by default. Encrypt credentials separately with OS-backed keys.

Group related attempts by server, canonical source, service and incident family across rolling windows. Preserve individual outcomes and distinct users within the group. Promote severity on correlated success without losing the failures. Keep bounded time buckets and a capped active-key cache with disk spill. Mark incomplete counts when capacity is exceeded. Coalesce UI deltas and limit visible rows. Desktop workers perform all I/O, cancel stale requests on host change and deliver immutable snapshots to Qt's main thread.

Authenticated application traffic establishes Allowed for that observed request. A rejected SSH password is Allowed / Failed. An explicit matching firewall drop is Blocked / Unknown. A listening socket alone proves neither. Never infer public reachability from a bind address. Show bind, local policy, Docker forwarding and externally measured reachability separately with scope and time. No automatic probes of third parties.

## Implementation layout by phase

| Path | Responsibility | First phase |
| --- | --- | --- |
| contracts/, docs/, tests/design.ps1 | Reviewable design and executable checks | 1 |
| src/servershield/{protocol,agent,storage,helper} | Wire validation, collectors, database, privileged entry point | 2 |
| src/servershield/adapters/distro/ | Debian and Ubuntu detection, later separate families | 2 |
| deploy/systemd/, deploy/polkit/ | Service identities, units, authorization policies | 2 |
| src/servershield/adapters/firewall/ | UFW, firewalld, nftables, iptables and Docker path resolution | 3 |
| src/servershield/{recovery,ui} | Durable transactions and first PySide6 port workflow | 3 |
| src/servershield/{adapters/logs,detection,alerts}, rules/ | Source parsers, editable bounded rules, notifications | 4 |
| src/servershield/{adapters/packages,management} | apt, dnf, zypper, pacman and host workflows | 5–6 |
| src/servershield/remote/ | SSH bootstrap, relay and host profiles | 6 |
| src/servershield/{backups,scans,reports}, packaging/ | Recovery tools, reports and signed installers | 7 |
| tests/{unit,integration,vm,ui,performance} | Tests land with each implementation | 2–7 |

Only phase 1 paths are materialized. Future directories describe module ownership. No empty runtime modules are shipped.
