"""ServerShield desktop client."""
import json
import os
import sys
import time
from pathlib import Path
from html import escape
from typing import Any

from PySide6.QtCore import QObject, QSettings, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QCloseEvent, QFont, QFontDatabase, QPdfWriter, QTextDocument
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QFileDialog, QHBoxLayout,
    QHeaderView, QInputDialog, QLabel, QLineEdit, QListWidget, QMainWindow, QMessageBox,
    QPlainTextEdit, QPushButton, QStackedWidget, QStyle, QSystemTrayIcon, QTableWidget,
    QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget, QWizard, QWizardPage,
)

from .backup import backup, restore
from .client import Connection, ssh_command
from .findings import firewall_hint, port_risk, recommendations
from .scan import scan


def clean(value: object) -> str:
    return "".join(c if c.isprintable() else " " for c in str(value))[:2048]


def stamp(value: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(value))


def chart(history: list[dict[str, float]], name: str) -> str:
    values = [row.get(name) for row in history[-24:]]
    if not values or values[-1] is None:
        return name + "   ·   Waiting for samples"
    percent = name in ("RAM", "CPU", "Disk")
    peak = 100 if percent else max(1, max(v for v in values if v is not None))
    bars = "".join(" " if v is None else "▁▂▃▄▅▆▇█"[max(0, min(7, int(7 * v / peak)))]
                   for v in values)
    return f"{name}    {values[-1]:.1f}{'%' if percent else ' KiB/s'}\n{bars}"


def label(text: str, name: str = "") -> QLabel:
    item = QLabel(text)
    item.setObjectName(name)
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setWordWrap(True)
    return item


def table(headers: str) -> QTableWidget:
    names = headers.split("|")
    view = QTableWidget(0, len(names))
    view.setHorizontalHeaderLabels(names)
    view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    view.verticalHeader().hide()
    view.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    view.horizontalHeader().setStretchLastSection(True)
    view.horizontalHeader().setMaximumSectionSize(330)
    view.setShowGrid(False)
    return view


def fill(view: QTableWidget, rows: list[list[Any]]) -> None:
    view.setUpdatesEnabled(False)
    try:
        view.setRowCount(len(rows))
        for i, row in enumerate(rows):
            for j, value in enumerate(row):
                text = clean(value)
                old = view.item(i, j)
                if not old or old.text() != text:
                    item = QTableWidgetItem(text)
                    item.setToolTip("<p>" + escape(text) + "</p>")
                    view.setItem(i, j, item)
    finally:
        view.setUpdatesEnabled(True)


class Worker(QObject):
    finished = Signal(str, object)

    def __init__(self) -> None:
        super().__init__()
        self.connection = Connection()

    @Slot(str, str, str)
    def execute(self, job: str, first: str, second: str) -> None:
        try:
            if job == "stop":
                self.connection.close()
                QThread.currentThread().quit()
                return
            if job == "snapshot":
                result = self.connection.snapshot(first)
            elif job == "backup":
                result = backup(Path(first), Path(second))
            elif job == "restore":
                result = restore(Path(first), Path(second))
            elif job == "scan":
                result = scan(Path(first))
            else:
                raise ValueError("Unknown desktop operation")
            self.finished.emit(job, result)
        except Exception as exc:
            self.finished.emit(job, exc)


class Window(QMainWindow):
    request = Signal(str, str, str)

    def __init__(self, start: bool = True) -> None:
        super().__init__()
        if sys.platform == "win32" and not QFontDatabase.families():
            fonts = Path(os.environ.get("SystemRoot", "C:/Windows")) / "Fonts"
            for font in ("segoeui.ttf", "segoeuib.ttf", "seguisym.ttf"):
                QFontDatabase.addApplicationFont(str(fonts / font))
            QApplication.setFont(QFont("Segoe UI", 11))
        self.setWindowTitle("ServerShield")
        self.resize(1120, 760)
        self.settings = QSettings("ServerShield", "Desktop")
        self.busy = False
        self.closing = False
        self.data: dict[str, Any] = {}
        self.visible: list[dict[str, Any]] = []
        self.seen: set[tuple[Any, ...]] = set()
        self.profile_status: dict[str, list[str]] = {}
        self.thread = QThread(self)
        self.worker = Worker()
        self.worker.moveToThread(self.thread)
        self.request.connect(self.worker.execute)
        self.worker.finished.connect(self.complete)
        self.thread.finished.connect(self.worker.deleteLater)
        self.thread.finished.connect(self.close)
        self.thread.start()
        base = QWidget()
        self.setCentralWidget(base)
        layout = QHBoxLayout(base)
        layout.setContentsMargins(16, 16, 24, 16)
        layout.setSpacing(24)
        rail = QVBoxLayout()
        layout.addLayout(rail)
        rail.addWidget(label("ServerShield", "brand"))
        self.nav = QListWidget()
        self.nav.setFixedWidth(176)
        rail.addWidget(self.nav)
        rail.addWidget(label("READ ONLY\nNo firewall changes", "muted"))
        right = QVBoxLayout()
        layout.addLayout(right, 1)
        bar = QHBoxLayout()
        right.addLayout(bar)
        self.host = QComboBox()
        self.host.addItem("This Linux computer" if sys.platform == "linux" else "Choose a server", "")
        for target in self.settings.value("hosts", [], type=list):
            self.host.addItem(target, target)
        self.host.setCurrentIndex(max(0, self.host.findData(self.settings.value("current", ""))))
        bar.addWidget(self.host, 1)
        self.add = QPushButton("Connect via SSH")
        self.add.clicked.connect(self.connect_host)
        self.reload = QPushButton("Refresh")
        self.reload.clicked.connect(self.refresh)
        bar.addWidget(self.add)
        bar.addWidget(self.reload)
        self.status = label("Choose a server to begin.", "muted")
        right.addWidget(self.status)
        self.pages = QStackedWidget()
        right.addWidget(self.pages, 1)
        self.nav.currentRowChanged.connect(self.pages.setCurrentIndex)

        home = self.page("Home", "Server overview")
        self.banner = label("Waiting for a server reading", "hero")
        home.addWidget(self.banner)
        self.summary = label("No readings yet.", "card")
        home.addWidget(self.summary)
        self.guide = QWidget()
        guide = QVBoxLayout(self.guide)
        guide.setContentsMargins(0, 0, 0, 0)
        guide.setSpacing(16)
        for step in ("01    Install the collector on a Linux test server",
                     "02    Verify the server fingerprint and your SSH key",
                     "03    Connect and review what the collector can see"):
            guide.addWidget(label(step, "step"))
        self.begin = QPushButton("Connect via SSH")
        self.begin.setObjectName("primary")
        self.begin.clicked.connect(self.connect_host)
        guide.addWidget(self.begin, 0, Qt.AlignmentFlag.AlignLeft)
        guide.addStretch()
        home.addWidget(self.guide, 1)
        self.guide.hide()
        metrics = QHBoxLayout()
        self.charts = {}
        for name in ("CPU", "RAM", "Disk", "Disk I/O", "Network"):
            self.charts[name] = label(name, "card")
            metrics.addWidget(self.charts[name], 1)
        home.addLayout(metrics)
        self.trend = table("Sample time|1 min load|Available RAM (GiB)|Disk free (GiB)")
        home.addWidget(self.trend)
        self.report = QPushButton("Save snapshot as PDF")
        self.report.clicked.connect(self.pdf)
        self.report.setEnabled(False)
        home.addWidget(self.report)

        attacks = self.page("Attacks", "Sign-ins and security events")
        self.coverage = label("Waiting for journal coverage", "muted")
        attacks.addWidget(self.coverage)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter by address, service, severity, result or user")
        self.search.textChanged.connect(self.filter_events)
        attacks.addWidget(self.search)
        self.feed = table("Last seen|Level|Source|Service|Count|Latest firewall|Latest outcome")
        self.feed.itemSelectionChanged.connect(self.detail)
        attacks.addWidget(self.feed, 2)
        self.evidence = QPlainTextEdit()
        self.evidence.setReadOnly(True)
        self.evidence.setPlaceholderText("Select a group to inspect its latest evidence.")
        attacks.addWidget(self.evidence, 1)
        self.export = QPushButton("Export selected evidence as JSON")
        self.export.setEnabled(False)
        self.export.clicked.connect(self.save_evidence)
        attacks.addWidget(self.export)

        ports = self.page("Ports", "Listening sockets")
        self.scope = label("Waiting for socket inventory", "muted")
        ports.addWidget(self.scope)
        self.listeners = table("Port|Protocol|Address|Service hint|Process|User|Scope|Advice")
        ports.addWidget(self.listeners)

        protect = self.page("Protection", "Local safeguards")
        protect.addWidget(label("Checks read kernel settings. File comparisons begin at first observation. "
                                "An update can legitimately change these files.", "muted"))
        self.checks = table("Check|Status|Observed|Recommendation")
        self.files = table("Configuration file|Comparison")
        protect.addWidget(self.checks)
        protect.addWidget(self.files)
        self.scan_status = label("Local folder scans require a Linux desktop with ClamAV.", "muted")
        protect.addWidget(self.scan_status)
        self.scan_button = QPushButton("Scan a local folder with ClamAV")
        self.scan_button.clicked.connect(self.scan_folder)
        self.scan_button.setVisible(sys.platform == "linux")
        protect.addWidget(self.scan_button)

        server = self.page("Server", "Server inventory")
        self.system = label("Waiting for inventory", "muted")
        server.addWidget(self.system)
        self.tasks = table("PID|Name|User ID|Resident memory (KiB)")
        self.users = table("Local account|User ID|Configured shell")
        self.services = table("Service|State|Detail|Description")
        self.timers = table("Timer|State|Detail|Description")
        tabs = QTabWidget()
        tabs.addTab(self.tasks, "Top memory users")
        tabs.addTab(self.users, "Accounts with login shells")
        tabs.addTab(self.services, "Services")
        tabs.addTab(self.timers, "Scheduled timers")
        server.addWidget(tabs)

        copies = self.page("Backups", "Desktop folder backups")
        copies.addWidget(label("These actions use this computer, even when viewing a remote server. "
                               "ZIP files are unencrypted. Choose a private destination. "
                               "Use trusted folders without links. Permissions are not preserved.", "card"))
        self.copy_button = QPushButton("Back up a local folder")
        self.copy_button.clicked.connect(lambda: self.copy_folder(False))
        self.restore_button = QPushButton("Restore ZIP into a new folder")
        self.restore_button.clicked.connect(lambda: self.copy_folder(True))
        copies.addWidget(self.copy_button)
        copies.addWidget(self.restore_button)
        self.copy_status = label("No backup task in this session.")
        copies.addWidget(self.copy_status)
        copies.addStretch()

        alerts = self.page("Alerts", "Desktop notifications")
        self.tray = QSystemTrayIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_MessageBoxInformation), self)
        self.notify = QCheckBox("Notify me about new critical sign-ins while this window runs")
        self.notify.setChecked(self.settings.value("notify", False, type=bool))
        self.notify.toggled.connect(lambda value: self.settings.setValue("notify", value))
        alerts.addWidget(self.notify)
        alerts.addWidget(label("Server delivery is configured separately on Linux. The desktop "
                               "cannot confirm whether email or Telegram is enabled.", "muted"))
        if QSystemTrayIcon.isSystemTrayAvailable() and QSystemTrayIcon.supportsMessages():
            self.tray.show()
            test = QPushButton("Send test notification")
            test.clicked.connect(lambda: self.tray.showMessage("ServerShield", "Desktop notification test"))
            alerts.addWidget(test)
        else:
            self.notify.setEnabled(False)
            alerts.addWidget(label("System tray notifications unavailable on this desktop."))
        alerts.addWidget(label("Notifications apply to the selected host after the first refresh. "
                               "The collector does not send messages when this desktop closes.", "muted"))
        alerts.addStretch()

        prefs = self.page("Settings", "Preferences")
        self.theme = QComboBox()
        self.theme.addItems(["Light", "Dark"])
        self.theme.setCurrentText(self.settings.value("theme", "Light"))
        self.theme.currentTextChanged.connect(self.palette_mode)
        prefs.addWidget(label("Appearance"))
        prefs.addWidget(self.theme)
        self.profiles = table("Host|Last check|Status|Critical groups")
        prefs.addWidget(self.profiles)
        self.refresh_profiles()
        prefs.addWidget(label("Remote profiles save only the username and host. OpenSSH verifies host keys "
                              "and uses your existing key or SSH agent. No password is saved.", "card"))
        forget = QPushButton("Forget selected remote profile")
        forget.clicked.connect(self.forget)
        prefs.addWidget(forget)
        prefs.addStretch()
        self.palette_mode(self.theme.currentText())
        self.nav.setCurrentRow(0)
        self.host.currentIndexChanged.connect(self.changed)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        if start:
            QTimer.singleShot(0, self.welcome)

    def welcome(self) -> None:
        if not self.settings.value("introduced", False, type=bool) and not self.closing:
            wizard = QWizard(self)
            wizard.setWindowTitle("Set up ServerShield")
            first = QWizardPage()
            first.setTitle("Choose a Linux server")
            layout = QVBoxLayout(first)
            choice = QComboBox()
            if sys.platform == "linux":
                choice.addItem("This computer", "local")
            choice.addItem("Remote Linux server", "remote")
            layout.addWidget(choice)
            layout.addWidget(label("Local collection uses your existing permissions. A remote "
                                   "connection requires the agent and a verified SSH host key."))
            wizard.addPage(first)
            second = QWizardPage()
            second.setTitle("What the first check covers")
            QVBoxLayout(second).addWidget(label(
                "ServerShield reads health, listening sockets, visible logs and selected settings. "
                "Your first file checks establish a comparison baseline. The server remains "
                "read-only. Review the coverage message on Home before interpreting an empty feed."))
            wizard.addPage(second)
            if wizard.exec():
                self.settings.setValue("introduced", True)
                if choice.currentData() == "remote":
                    self.connect_host()
                else:
                    self.host.setCurrentIndex(0)
        if not self.closing:
            self.timer.start(5000)
            self.refresh()

    def refresh_profiles(self) -> None:
        rows = []
        for idx in range(self.host.count()):
            name = self.host.itemText(idx)
            rows.append([name, *self.profile_status.get(name, ["—", "Not checked", "—"])])
        fill(self.profiles, rows)

    def page(self, name: str, title: str) -> QVBoxLayout:
        self.nav.addItem(name)
        page = QWidget()
        self.pages.addWidget(page)
        body = QVBoxLayout(page)
        body.setContentsMargins(0, 16, 0, 0)
        body.setSpacing(16)
        body.addWidget(label(title, "title"))
        return body

    def palette_mode(self, theme: str) -> None:
        self.settings.setValue("theme", theme)
        bg, panel, ink, muted, edge, accent = (
            ("#101724", "#192434", "#edf4ff", "#b3c3d9", "#34445b", "#214eb8")
            if theme == "Dark" else
            ("#f1f5fb", "#ffffff", "#102239", "#455975", "#dae3ef", "#2053be"))
        self.setStyleSheet(f"""
        QWidget {{ color:{ink}; background:{bg}; font-size:11pt; }}
        QLabel#title {{ font-size:20pt; font-weight:700; }}
        QLabel#brand {{ font-size:14pt; font-weight:700; padding:8px; }}
        QLabel#muted {{ color:{muted}; padding:8px; }}
        QLabel#hero {{ background:{accent}; color:white; font-size:15pt; padding:24px; border-radius:16px; }}
        QLabel#card, QListWidget, QTableWidget, QPlainTextEdit, QLineEdit, QComboBox, QPushButton {{
            background:{panel}; border:1px solid {edge}; border-radius:8px; padding:8px; }}
        QHeaderView::section {{ background:{panel}; color:{muted}; padding:8px; border:none; }}
        QListWidget::item {{ padding:12px; border-radius:8px; }}
        QLabel#step {{ font-size:12pt; padding:16px; border-bottom:1px solid {edge}; }}
        QPushButton#primary {{ padding:12px 24px; font-weight:600; }}
        QListWidget::item:selected, QTableWidget::item:selected, QPushButton:hover, QPushButton#primary {{
            background:{accent}; color:white; }}
        QPushButton:disabled {{ color:{muted}; background:{bg}; }}
        QPushButton:focus, QLineEdit:focus, QComboBox:focus {{ border:2px solid {accent}; }}
        """)

    def connect_host(self) -> None:
        target, ok = QInputDialog.getText(self, "Add a verified host",
            "Use username@hostname. Verify its key with OpenSSH first.\nThe server needs the ServerShield agent.")
        if ok:
            try:
                ssh_command(target)
            except ValueError as exc:
                self.status.setText(str(exc))
                return
            if self.host.findData(target) < 0:
                self.host.addItem(target, target)
            self.host.setCurrentIndex(self.host.findData(target))

    def forget(self) -> None:
        if not self.busy and self.host.currentIndex() > 0:
            self.host.removeItem(self.host.currentIndex())
            self.save_hosts()

    def save_hosts(self) -> None:
        self.settings.setValue("hosts", [self.host.itemData(i) for i in range(1, self.host.count())])
        self.settings.setValue("current", self.host.currentData())
        self.refresh_profiles()

    def changed(self) -> None:
        self.save_hosts()
        self.data = {}
        self.seen.clear()
        for view in self.findChildren(QTableWidget):
            view.setRowCount(0)
        self.refresh_profiles()
        for item in (self.summary, self.banner, self.scope, self.system, self.coverage):
            item.setText("Waiting for this server")
        for name, item in self.charts.items():
            item.setText(name)
        self.filter_events()
        self.report.setEnabled(False)
        self.refresh()

    def launch(self, job: str, first: str, second: str = "") -> None:
        self.busy = True
        self.scan_button.setEnabled(False)
        for widget in (self.host, self.add, self.reload, self.copy_button, self.restore_button):
            widget.setEnabled(False)
        self.request.emit(job, first, second)

    def refresh(self) -> None:
        if self.busy or self.closing:
            return
        guide = not self.host.currentData() and sys.platform != "linux"
        self.guide.setVisible(guide)
        for item in (self.trend, self.report, self.reload, *self.charts.values()):
            item.setVisible(not guide)
        if guide:
            self.status.setText("Remote mode   ·   No server selected")
            self.banner.setText("Connect your first Linux server")
            self.summary.setText("Use your existing SSH connection to see sign-ins, listening ports and "
                                 "server health. No public monitoring port is needed. See the README for setup.")
            return
        if not self.data:
            self.status.setText("Reading server observations…")
        self.launch("snapshot", self.host.currentData())

    @Slot(str, object)
    def complete(self, job: str, result: object) -> None:
        self.busy = False
        self.scan_button.setEnabled(True)
        for widget in (self.host, self.add, self.reload, self.copy_button, self.restore_button):
            widget.setEnabled(True)
        if job == "scan":
            self.scan_status.setText(clean(result))
            return
        if job != "snapshot":
            self.copy_status.setText(("Failed. Check for partial output. " if isinstance(result, Exception)
                                      else "") + clean(result))
            return
        if isinstance(result, Exception):
            self.profile_status[self.host.currentText()] = [stamp(int(time.time())), "Unavailable", "—"]
            self.refresh_profiles()
            self.status.setText("Refresh failed. Previous readings may be stale. " + clean(result))
            return
        try:
            if not isinstance(result, dict):
                raise TypeError
            self.display(result)
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, IndexError, OSError):
            self.status.setText("Unexpected response. Check that both versions match.")
            self.report.setEnabled(False)

    def display(self, data: dict[str, Any]) -> None:
        inv, info, port = data["inventory"], data["overview"], data["ports"]
        first = not self.data
        self.data = data
        for name, item in self.charts.items():
            item.setText(chart(data.get("metrics", []), name))
        passed = sum(row[1] == "Pass" for row in info["checks"])
        self.banner.setText(f"{clean(inv['distribution'])} {clean(inv['release'] or '')}   ·   "
                            f"{passed} of {len(info['checks'])} kernel checks passed")
        self.summary.setText(f"{len(data['incidents'])} recent event groups    •    "
                             f"{len(port['rows'])} sockets listed    •    {clean(inv['machine'])}\n"
                             + clean(data["journal"])
                             + "".join("\n• " + fix for fix in recommendations(data)))
        self.coverage.setText(clean(data["journal"]) + " · Latest groups only. Addresses do not identify people."
                              + (" Some rows omitted." if data.get("truncated") else ""))
        fill(self.trend, [[stamp(r["observed"]), r["load_one"] if r["load_one"] is not None else "Unknown",
                           *[round(r[k] / 2**30, 2) if r[k] is not None else "Unknown"
                             for k in ("available_bytes", "free_disk_bytes")]] for r in data["history"]])
        self.scope.setText(firewall_hint(info.get("services", [])) +
                           " Provider policy, Docker forwarding and firewall rules are unverified. "
                           "A listener does not prove internet access. " + " ".join(port["warnings"]))
        fill(self.listeners, [[r[k] for k in ("port", "transport", "address", "service",
                                              "process", "owner", "scope")] + [port_risk(r)]
                              for r in port["rows"]])
        self.system.setText(("Restart marker present. " if info["restart_marker"] else "No restart marker seen. ")
                            + ("Docker socket detected. " if info["docker_socket"] else "Docker not confirmed. ")
                            + clean(info.get("units_status", "")))
        fill(self.services, info.get("services", []))
        fill(self.timers, info.get("timers", []))
        for view, key in ((self.checks, "checks"), (self.files, "files"),
                          (self.tasks, "processes"), (self.users, "users")):
            fill(view, info[key])
        critical = {(r["ip"], r["last_success"]) for r in data["incidents"] if r["level"] == "Critical"}
        if not first and critical - self.seen and self.notify.isChecked() and self.tray.isVisible():
            self.tray.showMessage("ServerShield", "Review a successful sign-in after repeated failures.")
        self.seen = critical
        self.profile_status[self.host.currentText()] = [stamp(data["observed"]), "Connected", str(len(critical))]
        self.refresh_profiles()
        self.filter_events()
        self.report.setEnabled(True)
        self.status.setText(("Desktop-only collection" if data.get("direct") else "Agent connected")
                            + "   ·   " + stamp(data["observed"]) + "   ·   Inventory cached for 30 seconds")

    def filter_events(self) -> None:
        idx = self.feed.currentRow()
        previous = self.visible[idx] if 0 <= idx < len(self.visible) else None
        query = self.search.text().casefold()
        self.visible = [row for row in self.data.get("incidents", [])
                        if query in str(row).casefold()]
        fill(self.feed, [[stamp(row["last"]), row["level"], row["ip"], row["service"],
                          row["count"], row["firewall"], row["outcome"]] for row in self.visible])
        self.feed.clearSelection()
        self.feed.setCurrentCell(-1, -1)
        if previous:
            for i, row in enumerate(self.visible):
                if all(row[k] == previous[k] for k in ("ip", "service", "first")):
                    self.feed.selectRow(i)
                    break
        self.detail()

    def detail(self) -> None:
        idx = self.feed.currentRow()
        self.export.setEnabled(0 <= idx < len(self.visible))
        if not self.export.isEnabled():
            self.evidence.setPlainText("" if self.visible else "No matching events in the displayed records.")
            return
        row = self.visible[idx]
        text = [clean(row["reason"]), "First seen " + stamp(row["first"]) + " · Target " + clean(row["target"]),
                "Verify this sign-in immediately." if row["level"] == "Critical"
                else "Review the source and target before taking action.", "Latest log excerpts"]
        text.extend(f"{stamp(t)}  {fw} / {out}  {clean(msg)}" for t, fw, out, msg in row["evidence"])
        self.evidence.setPlainText("\n".join(text))

    def save_evidence(self) -> None:
        selected = self.visible[self.feed.currentRow()]
        name, _ = QFileDialog.getSaveFileName(self, "Save sensitive log excerpts", "evidence.json")
        if name:
            try:
                Path(name).write_text(json.dumps(selected, indent=2), encoding="utf8")
            except OSError as exc:
                self.status.setText(clean(exc))

    def pdf(self) -> None:
        name, _ = QFileDialog.getSaveFileName(self, "Save current report", "servershield.pdf")
        if name:
            doc = QTextDocument()
            doc.setPlainText("\n\n".join(["ServerShield  /  " + self.host.currentText(), self.status.text(),
                self.banner.text(), self.summary.text(), self.system.text(),
                *["  ·  ".join(map(clean, r)) for r in self.data["overview"]["checks"]],
                *["  ·  ".join(map(clean, r)) for r in self.data["overview"]["files"]]]))
            doc.print_(QPdfWriter(name))

    def scan_folder(self) -> None:
        source = QFileDialog.getExistingDirectory(self, "Choose a local folder to scan")
        if source and not self.busy:
            self.scan_status.setText("Scanning on this desktop. Refresh pauses for up to three minutes.")
            self.launch("scan", source)

    def copy_folder(self, restoring: bool) -> None:
        if restoring:
            source, _ = QFileDialog.getOpenFileName(self, "Select a trusted ZIP archive")
            if not source:
                return
            base = QFileDialog.getExistingDirectory(self, "Choose a private restore location")
            if not base:
                return
            dest = str(Path(base) / ("Restored-" + str(int(time.time()))))
        else:
            source = QFileDialog.getExistingDirectory(self, "Choose a trusted desktop folder")
            if not source:
                return
            dest, _ = QFileDialog.getSaveFileName(self, "New unencrypted archive", "backup.zip")
        if dest and QMessageBox.question(self, "Confirm desktop copy", f"Copy {source}\nto {dest}?") == QMessageBox.StandardButton.Yes:
            self.copy_status.setText("Copy in progress…")
            self.launch("restore" if restoring else "backup", source, dest)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.thread.isRunning():
            event.ignore()
            if not self.closing:
                self.closing = True
                self.timer.stop()
                self.setEnabled(False)
                self.status.setText("Finishing current work before closing…")
                self.request.emit("stop", "", "")
        else:
            event.accept()


def main() -> int:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise SystemExit("Start ServerShield as a regular desktop user")
    app = QApplication(sys.argv)
    window = Window()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
