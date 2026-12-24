# Design decisions • 2026-12-24

The user authorized continuing across phases without further approval stops. The original safety and VM testing requirements remain in force.

## Current delivery boundary

The desktop, unprivileged monitor and SSH snapshot reader expose observations only. The helper has a separate experimental metadata check. No privileged policy changes are enabled. The development environment cannot exercise independent recovery, kernel filtering, Docker forwarding or genuine loss of SSH connectivity in a disposable Linux guest. No release claims depend on the design graph alone.

PySide6 6.11.1 is pinned to the locally exercised desktop version. The published Linux ARM64 wheel needs glibc 2.39. Earlier ARM64 desktops require a separate compatible build and validation. The service wheel excludes Qt dependencies unless the desktop extra is requested.

For off-host notifications, isolate network delivery in a separate unprivileged account using systemd encrypted credentials. Delivery is opt-in. Messages contain severity and an administrator-defined label. The queue is best effort and does not establish off-host availability.

## D1 • Recovery budget

Interpreted “Continue” as accepting recommended option A for planning. The time margin remains unverified.

A full 60 seconds to accept confirmation leaves zero time to complete a restore by second 60. Even a precise timer cannot guarantee completion on a stalled host. [systemd timer accuracy](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html) affects dispatch.

- Recommended option A gives the user up to 50 seconds from timer arming, reserving 10 seconds for recovery. Display the actual remaining time after verification. A4 still requires verified recovery by second 60. Validate the margin per backend. Disable writes where the margin cannot be met.
- Option B gives the full 60 seconds for confirmation and begins recovery at expiry. This requires changing A4 to allow completion later. No acceptance requirement has been changed.

Neither option guarantees a deadline during kernel failure, power loss or indefinite I/O stalls. Boot recovery remains mandatory. The graph models A for review only.

## D2 • Direct identity at each boundary

Use separate Unix endpoints for monitoring and changes. [Linux peer credentials](https://man7.org/linux/man-pages/man7/unix.7.html) identify the connecting process. They alone do not prove an SSH origin or the remote address. Require independent session provenance and fail closed. Use [polkit](https://polkit.pages.freedesktop.org/polkit/polkit.8.html) locally and a group-checked remote relay over [verified SSH](https://man.openbsd.org/ssh_config). The exact provenance mechanism needs a Linux VM proof before remote writes.

## D3 • Capabilities and compatible builds

Use [os-release](https://www.freedesktop.org/software/systemd/man/latest/os-release.html) for candidate adapters, then probe actual capabilities. [Qt platform guidance](https://doc.qt.io/qt-6/linux.html) distinguishes architecture and libc baselines. Test [PySide6](https://doc.qt.io/qtforpython-6/gettingstarted.html) and bundled CPython on each oldest target before claiming support or finalizing pins. Keep Qt off headless agents. No runtime dependencies installed in phase 1.

## D4 • Evidence and observability

Use local [SQLite WAL](https://sqlite.org/wal.html) with bounded readers and measured disk limits. Keep recovery separate. [Docker packet filtering](https://docs.docker.com/engine/network/packet-filtering-firewalls/) requires observing forwarding separately from host policy. Unknown stays visible. No external lookup, telemetry or alert delivery without explicit configuration.

## D5 • Design artifacts

Use a static linked HTML walkthrough so reviewers can navigate without installing a desktop toolkit. It contains design copy only. The application remains Python and PySide6. PowerShell checks run on this Windows workspace using [JSON conversion](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/convertfrom-json) and [language operators](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_comparison_operators). These checks are independent of product tests.
