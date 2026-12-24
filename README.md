# ServerShield

A desktop monitor for Linux sign-ins, security events, listening ports and host health. Use it on a Linux desktop or inspect a headless Linux server from Windows, macOS or Linux over OpenSSH.

**Development release · 0.1.0a1 · Read-only server access**

![ServerShield on Windows before a Linux host is connected](docs/desktop.png)

The desktop and collector are under development. Use disposable test machines. ServerShield does not block traffic, change SSH, install updates or replace your existing security tools. A quiet feed does not prove the host is safe. No new public port is needed.

| I want to… | Start here |
| --- | --- |
| Try it on a Linux desktop | [Desktop setup](#desktop-setup) |
| Watch a VPS from my PC | [Desktop setup](#desktop-setup), then [Linux collector](#linux-collector) and [Connect over SSH](#connect-over-ssh) |
| Check what works | [Features and limitations](#features-and-limitations) |
| Contribute | [Development and tests](#development-and-tests) |
| Remove the app | [Uninstall](#uninstall) |

## Get the code

Download **Code → Download ZIP** from this repository, extract it and open a terminal in the folder containing `pyproject.toml`. Alternatively, copy the HTTPS URL from **Code** and substitute it for `REPOSITORY_URL` below. The repository owner and address are not hardcoded.

```sh
git clone REPOSITORY_URL ServerShield
cd ServerShield
```

Use Python **3.12** for the documented setup. The source requires Python 3.12 or newer. Keep the desktop virtual environment separate from the system service. Use a normal user account to launch the GUI.

## Desktop setup

### Ubuntu 24.04 desktop

These commands use the distribution's Python 3.12 and common Qt desktop dependencies. A graphical session is required.

```bash
sudo apt update
sudo apt install git python3.12 python3.12-venv openssh-client libgl1 libegl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-keysyms1 libxcb-shape0 libxcb-xinerama0 libxcb-render-util0
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install ".[desktop]"
.venv/bin/python -m servershield.ui
```

On other Linux desktops, install a compatible Python 3.12 interpreter and its venv support before running the last four commands. Ubuntu 22.04 and Debian 12 need a newer interpreter than their original default. Do not replace the system Python. The pinned [Qt Essentials wheels](https://pypi.org/project/PySide6-Essentials/6.11.1/#files) require glibc 2.34+ on Linux x86_64 and 2.39+ on Linux ARM64. Older ARM64 systems cannot use this desktop wheel. The headless collector has no Qt dependency. See [Qt Linux requirements](https://doc.qt.io/qt-6/linux-requirements.html). Older platforms and ARM64 have not been validated.

On Linux, choose **This Linux computer**. Without an installed agent, the desktop reads only what your account can see and collects while open. Its private history lives in `~/.local/state/servershield/history.db`. With the monitor socket installed, the desktop uses the service instead.

### Windows desktop · PowerShell

Install [Python 3.12 for Windows](https://www.python.org/downloads/windows/) with the Python launcher. Enable [OpenSSH Client](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse) if missing. Open PowerShell in the extracted project.

```powershell
py -3.12 --version
ssh -V
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install ".[desktop]"
.\.venv\Scripts\python.exe -m servershield.ui
```

No PowerShell activation script is required. Use **Connect via SSH** after the Linux collector is set up.

### macOS desktop

Install [Python 3.12 for macOS](https://www.python.org/downloads/macos/). In Terminal, from the project directory, run the following.

```bash
python3.12 --version
ssh -V
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install ".[desktop]"
.venv/bin/python -m servershield.ui
```

For later launches use just the last command for your desktop platform. Run it from the same directory. The installed `servershield` shortcut also works inside the activated environment.

## Linux collector

**Optional for a Linux desktop. Required on a remote host.** The following is an unverified development procedure for a fresh, disposable Ubuntu 24.04 systemd VM. Review the source, wheel and units before using administrator privileges. Keep your existing firewall and SSH configuration. No SSH service is installed or reconfigured here.

The collector runs as the limited `servershield` account with access to the system journal. The `servershield-view` group can read sensitive log excerpts, account names and process information. Add only trusted users. The experimental privileged helper is unnecessary for this build and stays uninstalled.

1. Get the same repository revision on the VM. Enter the repository as the regular user who will connect. Check that the account names, groups, unit names and `/opt/servershield` are unused. Build a wheel without desktop dependencies.

```bash
sudo apt update
sudo apt install python3.12 python3.12-venv libsystemd0
python3.12 -m venv .build-env
.build-env/bin/python -m pip wheel --no-deps --wheel-dir dist .
```

2. Install the reviewed wheel into a new, root-owned environment. Stop if any command fails. The service uses an absolute interpreter path and isolated Python imports.

```bash
sudo /usr/bin/python3.12 -I -m venv /opt/servershield
sudo /opt/servershield/bin/python3 -I -m pip install --no-index --no-deps dist/servershield_desktop-0.1.0a1-py3-none-any.whl
sudo install -D -m 0644 deploy/sysusers.d/servershield.conf /etc/sysusers.d/servershield.conf
sudo systemd-sysusers /etc/sysusers.d/servershield.conf
sudo install -m 0644 deploy/systemd/servershield-monitor.socket deploy/systemd/servershield-monitor.service /etc/systemd/system/
sudo usermod -aG servershield-view "$USER"
sudo systemctl daemon-reload
sudo systemctl enable --now servershield-monitor.socket servershield-monitor.service
systemctl status servershield-monitor.service --no-pager
```

3. Sign out completely and sign back in to refresh your groups. As the viewer, run the following on the VM. This prints a real JSON snapshot, which can contain sensitive information. Do not paste it into a public issue.

```bash
/opt/servershield/bin/python3 -I -B -m servershield.client
```

The collector persists health about once a minute, checks journal batches about every three seconds and caches the inventory for 30 seconds. Its SQLite state is in `/var/lib/servershield/`. Closing the desktop leaves the installed collector running. Desktop notifications require the app to be open.

## Optional email and Telegram

This opt-in service is separate from the monitor. Use a disposable Ubuntu 24.04 VM with working [systemd encrypted credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html). Review the settings and recipient before enabling it. The worker sends severity and your chosen server label to the configured recipient using SMTP over TLS on port 465 or the Telegram Bot API. A provider will see connection and delivery metadata. Do not use real secrets for testing. Live delivery and encrypted credential loading are unverified.

After installing the monitor, run the following from the same checkout on the guest. The credential setup asks for channel details interactively. Enter passwords and bot tokens only at the hidden prompts. Never put them in Git, shell arguments or issue reports.

```bash
sudo install -D -m 0644 deploy/sysusers.d/servershield-notify.conf /etc/sysusers.d/servershield-notify.conf
sudo systemd-sysusers /etc/sysusers.d/servershield-notify.conf
sudo install -d -m 0700 /etc/credstore.encrypted
sudo /opt/servershield/bin/python3 -I -B -m servershield.credentials
sudo install -m 0644 deploy/systemd/servershield-notify.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now servershield-notify.service
systemctl status servershield-notify.service --no-pager
```

The worker checks the latest snapshot every five seconds. It ignores groups last seen ten minutes ago or earlier. The default threshold is Critical. Equal quiet-hour values disable quiet hours. Critical events bypass quiet hours. The local delivery queue retries failures after five minutes and expires after seven days. Events outside the latest snapshot can be missed. This is best-effort delivery. It does not detect a server outage.

## Connect over SSH

1. Use a non-root Linux viewer account with an existing working SSH key, a verified host fingerprint and permission to access the monitor socket. Check the host fingerprint through an independent channel such as the provider console. **Stop on an unexpected fingerprint.** Never disable host-key checking.
2. On your desktop, replace `viewer@server.example.org` with your actual account and DNS name or IPv4 address. Verify the host and confirm key-based access. The second command checks the same noninteractive connection profile used by the app.

```sh
ssh viewer@server.example.org
```

After signing out of the remote shell, run this from your desktop.

```sh
ssh -F none -T -a -x -o BatchMode=yes -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -o ConnectTimeout=6 -o UpdateHostKeys=no viewer@server.example.org /opt/servershield/bin/python3 -I -B -m servershield.client
```

3. In ServerShield choose **Connect via SSH**, enter the same destination and select the saved profile. The client refreshes the selected host approximately every five seconds.

The client uses the OpenSSH executable on PATH, the default SSH port, standard known-hosts files and normal key locations or your SSH agent. Custom SSH configuration, jump hosts, custom ports and IPv6 destination literals are not supported by this build. Each refresh starts a new SSH session, so monitoring can produce its own sign-in records. Password prompts are disabled. Only connect to trusted hosts.

## Features and limitations

| Screen | Current behavior |
| --- | --- |
| Home | Kernel check count, load history and CPU, RAM, disk, disk I/O and network trends. Save an on-demand PDF snapshot. |
| Attacks | Search grouped SSH failures and successes, UFW kernel drops, selected web probes, sudo requests and account creation. Inspect up to three recent excerpts and export a group to JSON. |
| Ports | TCP listeners and unconnected UDP sockets over IPv4 and IPv6 in the collector namespace. Process details depend on permissions. Service names are port-number hints. |
| Protection | Four local kernel checks and first-observation fingerprints of selected configuration files. A changed file needs review. A baseline can already be compromised. Optional local Linux desktop folder scans use an existing /usr/bin/clamscan and its local signatures. No files are quarantined or deleted. |
| Server | Up to 40 processes by resident memory, local account information, up to 100 loaded services and 50 timers, restart marker and Docker socket presence. |
| Backups | Create an unencrypted desktop ZIP, verify its contents and restore into a new directory. Use private, trusted, inactive folders. No live database consistency, remote copies, schedules, ACLs or permission preservation. |
| Alerts | Optional desktop notifications for newly observed critical sign-ins on the selected server while the desktop runs. Separate opt-in email and Telegram worker on Linux. |
| Settings | Light and dark themes and saved host profiles with last observed status. Only the selected host refreshes. |

**Visibility limits.** The journal reader starts ten minutes before its first run and follows the saved cursor. It only sees entries available to its account. Web matches require compatible access lines in the journal and use the directly logged address. A proxy can hide the real source. UFW events require logging to be enabled already. A failed password reaching SSH appears as Allowed / Failed. A matching UFW drop appears as Blocked / Unknown. The outcome column describes the latest observed event. An IP address does not identify a person.

Groups separate after more than ten minutes of inactivity. The database retains up to 2,000 groups. The UI requests up to 100 recent groups subject to a message-size limit. Raw excerpts are truncated and may contain personal information or secrets. Search covers the displayed subset. Keep exports private. No external reputation or location queries run.

**Missing capabilities.** There is no active firewall management or automatic recovery, ban enforcement, SSH hardening, external exposure verification, Docker control, full audit timeline, GeoIP map, server-side malware scanner, scheduled reporting, package management or native signed installer. Distro recognition does not establish support. See [progress](PROGRESS.md) and the [verification plan](docs/verification.md).

## Configuration and troubleshooting

The default source is `journal`. To choose one readable authentication file on a Linux desktop without a service, use this command.

```bash
SERVERSHIELD_SOURCE=auth.log .venv/bin/python -m servershield.ui
```

For the installed monitor use `sudo systemctl edit servershield-monitor.service`. This example retains seven days and selects the journal. The retention range is 1–365 days.

```ini
[Service]
Environment=SERVERSHIELD_RETENTION_DAYS=7
Environment=SERVERSHIELD_SOURCE=journal
```

Apply the change with `sudo systemctl restart servershield-monitor.service`. Other source values are `auth.log` and `secure` under `/var/log`. File mode reads SSH, sudo and account events only, starting up to 1 MiB from the end. It needs existing read permissions. Rotation can cause gaps. Do not make system logs world-readable. Changing sources can replay events. Detection thresholds are in [rules.toml](src/servershield/rules.toml). Rebuild and reinstall after editing packaged rules.

| Symptom | What to check |
| --- | --- |
| No matching records | Check source, permissions and the time window. Empty results do not imply no attacks. |
| Agent unavailable | Check `systemctl status servershield-monitor.socket servershield-monitor.service` and `journalctl -u servershield-monitor.service -n 50 --no-pager` on the VM. |
| Permission denied | Confirm viewer membership and start a new login session. Never run the GUI with sudo. |
| SSH refresh fails | Check the strict SSH command above, key agent, verified fingerprint, port 22 and installed collector. |
| Qt cannot load xcb | Check desktop libraries and graphical login. Use remote mode for headless servers. |
| Storage pauses | Check database permissions and free space. The collector reserves 128 MiB of free disk for other work. |

## Development and tests

GitHub Actions includes a test matrix and a separate [manual collector workflow](.github/workflows/collector.yml). After reviewing the code on a trusted branch, open **Actions → Disposable Ubuntu collector verification → Run workflow**. This workflow installs the service in disposable Ubuntu x86_64 and ARM64 guests with administrator privileges. It checks socket access before and after viewer authorization, a real snapshot and a service restart. It does not change SSH or firewall policy. ARM runner availability depends on your GitHub plan.

From a Linux checkout with the desktop environment created above, run the following as a regular user.

```bash
.venv/bin/python -m pip install -e ".[desktop,dev]"
.venv/bin/python -m ruff check src tests
QT_QPA_PLATFORM=offscreen .venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m pip wheel --no-deps --wheel-dir dist .
```

On Windows use `.\.venv\Scripts\python.exe -m unittest discover -s tests -v`. The optional design checks run with `& .\tests\design.ps1` in PowerShell. The Python suite uses temporary data and skips Linux-only tests on other platforms. Never run firewall, SSH modification or attack simulations against real machines. Use isolated disposable guests for the [acceptance cases](docs/verification.md).

## Uninstall

Close the app. From the project folder run `.venv/bin/python -m pip uninstall servershield-desktop` on Linux or macOS, or `.\.venv\Scripts\python.exe -m pip uninstall servershield-desktop` on Windows. Remove the dedicated virtual environment folder if you no longer need its dependencies. Saved preferences, local history, PDFs and backups are retained. Use Settings to forget remote profiles before uninstalling.

If you enabled off-host notifications, stop them first. Revoke dedicated tokens and passwords with the provider. The last command deletes the encrypted delivery settings.

```bash
sudo systemctl disable --now servershield-notify.service
sudo rm -f /etc/systemd/system/servershield-notify.service /etc/sysusers.d/servershield-notify.conf
sudo rm -f /etc/credstore.encrypted/servershield-delivery
```

For the optional monitor on the disposable guest, stop and remove only the units installed above.

```bash
sudo systemctl disable --now servershield-monitor.socket servershield-monitor.service
sudo rm -f /etc/systemd/system/servershield-monitor.socket /etc/systemd/system/servershield-monitor.service /etc/sysusers.d/servershield.conf
sudo systemctl daemon-reload
sudo /opt/servershield/bin/python3 -I -m pip uninstall servershield-desktop
sudo gpasswd -d "$USER" servershield-view
```

Remove any service drop-ins you created. Keep the service identity while retaining its database. For complete cleanup on a dedicated disposable guest, discard the VM after saving any evidence you need. The procedure above retains the environment, service account, groups and history. No firewall rules are created by this build.
