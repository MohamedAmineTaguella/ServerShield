# ServerShield • 2026-12-24

**0.1.0a1 • read-only development build.** The user requested continuous work across phases. No production release or acceptance sign-off. See the [setup guide](README.md).

| Phase | Current implementation | Outstanding work |
| --- | --- | --- |
| 1 | Architecture, threat model, interaction design and test plan | Independent review |
| 2 | Python services, socket protocol, SQLite, deployment units, read-only helper | Real peer authorization, polkit, recovery from disk failures on guests |
| 3 | Linux listener inventory, scopes, active unit hints, risk advice | Effective firewall policy, container forwarding, safe changes, independent rollback, boot recovery and undo |
| 4 | Journal and auth files, SSH, sudo, account creation, selected UFW and web logs, bounded incident groups, desktop and optional server notifications | More sources, audit correlation, enrichment, map, proxy handling, heartbeat and live alert tests |
| 5 | Eight desktop screens, health trends, first-run guidance, file baselines, accounts, processes, service and timer listing | Reversible hardening and administration, updates, websites, lockdown, accessibility and localization |
| 6 | Strict existing-key OpenSSH snapshot reader and saved profiles, candidate distro detection | Installation wizard, concurrent live host view, platform and architecture verification, remote administration |
| 7 | Manual local ZIP copy/restore, optional desktop ClamAV, PDF snapshot, Python wheel, GitHub workflows and README | Server backups, restore drills, scheduled reports, rootkit checks, native installers, signed updates and rollback |

- [Phase 2 service and testing notes](docs/phase2.md)

- [System design and folder ownership](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Offline screen walkthrough](docs/screens.html) and [interaction specification](docs/interaction.md)
- [Proposed recovery model](contracts/change.json)
- [VM test plan and acceptance register](docs/verification.md)
- [Decisions and timing options](DECISIONS.md)

## Results

Windows PowerShell 5.1, run from the workspace with `& .\tests\design.ps1`. Five design check groups passed. They cover the ordered change path, recovery edges, links to 11 screen designs, registration of nine acceptance cases and ten threats, and local Markdown link targets.

The restricted Windows runner used CPython 3.12.16, SQLite 3.55.0 and locally available PySide6 6.11.1. **56 passed, 2 skipped** for both source and a fresh installation of the built wheel. Kernel peer credentials and Linux Unix socket integration were skipped. A project-specific AST lint check ran. Network restrictions prevented Ruff installation. No external type checker ran. Windows blocked the default asyncio wakeup socket, so the restricted runner exercised in-memory streams using a polling event loop.

The Qt offscreen test covers all sidebar destinations, plain-text log rendering, filtering, PDF creation, shutdown and a synthetic pipeline through parsing, SQLite and Qt at counts 20 and 10,000. Only the readings needed to exercise these tests were supplied by test fixtures. The disconnected desktop was visually inspected. ClamAV, credential creation and notification providers were mocked. No emails, bot messages or SSH connections were sent.

WSL access was denied. No disposable Linux guest was available. No live systemd, logind, polkit, journal, SSH, firewall, distribution matrix, ARM64, accessibility, performance or native packaging tests ran. Both GitHub workflows remain unexecuted. **Zero of nine VM acceptance cases executed.** No server changes.

## Next gate

Run the [manual Ubuntu collector workflow](.github/workflows/collector.yml) on a reviewed branch. Extend the guest matrix, exercise the actual authorization boundary and review peer provenance. Keep all firewall and SSH modification testing confined to disposable guests. Do not treat the rollback design contract as a working recovery service.
