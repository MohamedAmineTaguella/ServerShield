# Phase 2 • Linux service implementation

Historical phase 2 notes. For the current feature set, deployment and snapshot API usage see the [README](../README.md). The monitor now also reads security events and provides a snapshot method.

Development build for disposable guests. No firewall, SSH, account, package or other server changes are available through this API. Monitoring currently means host health. Attack parsing begins in phase 4.

## Runtime contract

The Python modules under src/servershield require CPython 3.12+ with SQLite supporting STRICT tables, asyncio and ctypes. No third-party Python packages are required. Deployment assumes a root-owned interpreter at /opt/servershield/bin/python3 with the package installed in its isolated site-packages. Packaging that interpreter is later work. Do not run a privileged interpreter from a checkout or user-writable directory.

The deployment files describe the following intended layout in disposable Ubuntu and Debian guests.

| Source | Guest location or behavior |
| --- | --- |
| deploy/sysusers.d/servershield.conf | /usr/lib/sysusers.d/ creates the service identity and groups. No human is granted membership automatically. |
| deploy/systemd/ | /usr/lib/systemd/system/ contains two socket and two service units. Enable both sockets and the monitor service at boot. The control socket starts its helper on demand. |
| deploy/polkit/org.servershield.policy | /usr/share/polkit-1/actions/ defines one administrative check with no retained authorization. |
| monitor state | /var/lib/servershield/history.db and SQLite sidecars remain private to the service account. |

The monitor samples available memory, root filesystem free bytes and one-minute load at startup and about once per minute. A missing reading is null. SERVERSHIELD_RETENTION_DAYS accepts 1–365, default 30. Each successful sample removes older rows and caps history at 1,440 rows per configured day. The database page ceiling is 16,384 pages. WAL checkpoints and a post-checkpoint size target reduce sidecar growth. No absolute sidecar limit has been verified. Below 128 MiB free, sample inserts pause and the service reports a storage failure. Failed writes retry at the next interval. There is no raw attack data in this database yet.

## Client protocol

Connect to /run/servershield/monitor.sock or /run/servershield/control.sock. For each request, open a fresh Unix stream, send hello, read the response, send one method and read its response. The server closes afterward. Frame JSON as UTF-8 preceded by a four-byte unsigned big-endian length. Maximum 262,144 bytes. Five seconds per inbound frame. There are two concurrent sessions per UID and eight per endpoint. Malformed frames and invalid sequencing close the connection.

Required fields are integer version 1, request_id containing 1–64 ASCII letters, digits, underscores or hyphens, method and params. Parameters are an empty object except for the optional positive signed-64-bit before cursor on history. A reply echoes version and request_id with result or error. Read-only hello returns the hostname, boot ID if available, time in Unix seconds and allowed methods. Hostname is informational. Remote identity verification remains separate.

| Endpoint | Method | Meaning |
| --- | --- | --- |
| monitor | health | Current observations, storage status and retention |
| monitor | history | Up to 100 stored samples in descending ID order. Pass the last ID as before for the next page. |
| monitor | inventory | Distribution, release, architecture, systemd presence and limitations |
| monitor | sources | Auth file readability and journal socket presence. Neither proves collection. |
| control | audit_log_metadata | After local session and polkit authorization, check only the default audit log path. Presence, size and modification time cannot establish audit coverage. |

Socket permissions and a fresh account membership check require servershield-view. The control method also requires a non-root peer in an active local logind session and a matching PID, start time and UID before and after pkcheck. Processes without a resolvable local session are denied. No remote control path exists. A successful check confers no persistent authority.

## Verification

From the project root on Linux with a non-root Python 3.12+ interpreter, run `PYTHONPATH=src python3 -B -W error -m unittest discover -s tests -v`. Windows restricted runner uses `$env:PYTHONPATH="$PWD\src"` and `python -B -W error tests/windows_sandbox.py` with the bundled interpreter. Its polling loop uses CPython internals for in-memory tests only. It rejects real socket registrations.

Before considering deployment, verify on both target architectures in isolated guests. Check actual unit loading, FD 3 identity, service UID and group permissions, denied and revoked membership, journal scope, logind classification, polkit prompt and cancellation, audit path permissions, startup without a desktop, restart and pressure behavior. The Linux transport test uses a real socket and substitutes group membership only. It does not start systemd services. Review the helper independently before adding any mutations.

Documentation consulted includes [Python streams](https://docs.python.org/3.12/library/asyncio-stream.html), [SQLite transaction control](https://docs.python.org/3.12/library/sqlite3.html), [systemd sockets](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html), [systemd execution](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html), [session identification](https://www.freedesktop.org/software/systemd/man/latest/sd_pid_get_session.html) and [pkcheck](https://polkit.pages.freedesktop.org/polkit/pkcheck.1.html).
