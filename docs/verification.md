# Verification plan

All nine acceptance cases are unrun. Use isolated disposable guests only, with a separate controller, second client, private dual-stack network, hypervisor console and clean snapshots. No firewall or SSH changes on developer machines or real servers. Deny public egress for simulations. Use controlled local notification sinks and test keys. Revert fixtures after each case.

## Platform coverage

Run each applicable case on both x86_64 and ARM64. Start with Ubuntu 22.04 and Debian 12. Expand to every supported Ubuntu and Debian release, RHEL, AlmaLinux and Rocky Linux from 9, current Fedora, openSUSE Leap from 16 and a dated Arch snapshot. Record exact image IDs, kernel, libc, Python, Qt plugins, package manager, systemd and firewall versions per architecture. Test Alpine and an unknown distribution for capability fallback. Exercise the remote wizard from Windows, macOS and Linux. Cover DEB, RPM, AppImage and native desktop install, upgrade, rollback and removal. Verify signed package integrity and dependency closure on clean offline guests.

Use separate snapshots for UFW, firewalld, nftables and iptables, each with Docker on and off where supported. Include no manager, competing managers, unavailable tools, missing permissions, restricted journal, fail2ban present and absent, and native IPv6. Record unsupported combinations with reasons. Never silently count skips as passes.

## Acceptance register

| ID | Exercise | Required evidence |
| --- | --- | --- |
| A1 | Generate 20 rejected SSH passwords from one controlled guest against the test VM within the rule window. Repeat with duplicate log sources. | One incident, count 20 within 10 seconds of last attempt, Allowed / Failed. Compare timestamps and source cursors. |
| A2 | Verify a responding test service externally, close its port and retest from guest two. Repeat TCP and UDP on both families. | External connection fails, listener remains, firewall counters or trace confirm the drop. UDP silence alone is inconclusive. Undo restores response. |
| A3 | Begin on Ports with an eligible row. Record switch, review approval and Keep. | At most three app clicks, keyboard equivalent and no hidden confirmation. Record any extra OS authentication separately. |
| A4 | Interrupt SSH immediately after apply. Repeat with UI exit, agent death and stalled helper. | Independent observer measures baseline restored within 60 seconds from arming, checks effective rules and a new connection. Capture timer and transaction records. |
| A5 | Force a VM restart after each durable transition including interrupted recovery. Repeat after commit. | Boot trace shows restoration before exposure, baseline survives a second reboot, committed change survives and stale timer cannot undo it. |
| A6 | Publish a container on an externally tested port, including UFW bypass. Close it, restart Docker and undo. | UI distinguishes forwarding, host and external probe agree, access remains blocked after restart until undo. |
| A7 | Close the desktop and trigger a critical test event. Interrupt delivery and resume. | Continuing cursors, immediate delivery attempt, one deduplicated remote notification, durable retry and external heartbeat failure when agent stops. |
| A8 | Replay 10,000 test failures in a minute and in a burst. Repeat with unique sources. Interact with search throughout. | One source totals exactly 10,000. Record peak RSS, queue depth, lost events, disk growth and input latency. Proposed p95 under 200 ms. Verify bounded memory across ten repetitions. |
| A9 | Uninstall twice from fresh snapshots, choosing each firewall retention option. Include pending transactions. | Resolve pending recovery first. Verify prompt, exact remaining policy, removed app, units, sockets, accounts created solely by app and secret references. Preserve unrelated rules. |

## Additional gates

- Phase 1 checks inspect contract edges, navigation and coverage only. Manually review the threat boundaries and confirm the timing budget before implementation.
- Phase 2 onward require typed Python 3.12+, lint, type checks, protocol fuzz cases with bounded inputs, migrations, denial paths T1–T10 and unit coverage for every adapter. Test cold start, missing permissions and unsupported hosts.
- Phase 3 inject low disk, complete disk, read-only filesystem, corrupt journal, timer failure, simultaneous edits, external policy drift, suspend, clock jumps and confirm/timeout races. Compare runtime and persistent rules. Record failed restores as failures. Measure each backend's worst restoration time under pressure.
- Phase 4 exercise journal, auth, firewall, Nginx, Apache, mail, database, fail2ban, audit and Suricata parsers with positive, negative, malformed, rotated, duplicated, oversized and hostile records. For each rule test just below, at and above threshold and at both time boundaries. Test mapped addresses and trusted proxy chains. Verify partial audit history, unavailable location and conflicting evidence remain explicit.
- Measure steady state over 30 minutes after warm-up. Proposed normal load is 10 records per second with one dashboard. Sample process tree CPU normalized to one core and total RSS each second. Require average below 2% and RSS below 150 MB. Report burst results separately.
- Phases 5–7 verify every optional wizard step and inverse, failed key login, alert consent, quiet hours, no unsolicited network traffic, package interruption, backup restore in isolation, signature failures, unsafe exports and multiple-server isolation. Include accessibility, translation expansion, keyboard focus, text at 200%, both themes and reduced motion.
- Archive per-run configuration, timestamps, sanitized evidence, expected and actual results, commit ID and failures. Require independent helper, remote and updater reviews before release. Re-run failed cases and regressions without weakening assertions.
