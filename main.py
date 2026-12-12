import sys, os, csv, sqlite3, threading, ctypes, platform, time
from pathlib import Path
from datetime import datetime

import psutil
try:
    import winsound
except ImportError:  # non-Windows
    winsound = None
from PySide6.QtCore import Qt, QTimer, QRectF, QPointF
from PySide6.QtGui import QFont, QPainter, QPen, QColor, QAction
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QScrollArea, QStackedWidget, QTableWidget, QTableWidgetItem,
    QTextEdit, QMessageBox, QFileDialog, QGridLayout, QCheckBox, QSystemTrayIcon,
    QMenu, QDialog, QDialogButtonBox, QHeaderView, QProgressBar, QLineEdit
)

STARTUP_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
STARTUP_NAME = "CYBERGUARD"
BASELINE_RISK = 8
FRIENDLY_APPS = {
    "chrome.exe": "Google Chrome", "msedge.exe": "Microsoft Edge", "firefox.exe": "Mozilla Firefox",
    "brave.exe": "Brave Browser", "opera.exe": "Opera", "notepad.exe": "Notepad",
    "code.exe": "Visual Studio Code", "winword.exe": "Microsoft Word", "excel.exe": "Microsoft Excel",
    "powerpnt.exe": "Microsoft PowerPoint", "outlook.exe": "Microsoft Outlook", "teams.exe": "Microsoft Teams",
    "explorer.exe": "File Explorer", "cmd.exe": "Command Prompt", "powershell.exe": "PowerShell",
    "whatsapp.exe": "WhatsApp", "discord.exe": "Discord", "slack.exe": "Slack", "telegram.exe": "Telegram",
    "spotify.exe": "Spotify", "python.exe": "Python", "pythonw.exe": "Python",
}
RISKY_DIRS = ("\\appdata\\local\\temp", "\\temp\\", "\\downloads\\", "\\appdata\\roaming", "\\users\\public")
LEVEL_SCORE = {"LOW": 30, "MEDIUM": 62, "CRITICAL": 95}


def friendly_name(proc_name):
    return FRIENDLY_APPS.get((proc_name or "").lower(), proc_name or "Unknown application")


def level_for_score(score):
    return "CRITICAL" if score >= 80 else "HIGH" if score >= 55 else "MODERATE" if score >= 25 else "LOW"


def play_alert_sound(level):
    """Plays the user's actual Windows alert sound (async, never blocks the UI).
    winsound.Beep() drives the legacy PC-speaker tone generator, which is silent on most
    modern laptops with no physical speaker wired to the motherboard - MessageBeep instead
    plays a real sound through the sound card, the same way Windows' own warning popups do."""
    try:
        if winsound:
            icon = {"LOW": winsound.MB_ICONASTERISK, "MEDIUM": winsound.MB_ICONEXCLAMATION,
                    "CRITICAL": winsound.MB_ICONHAND}.get(level, winsound.MB_OK)
            winsound.MessageBeep(icon)
        else:
            QApplication.beep()
    except Exception:
        pass

APP_DIR = Path(__file__).resolve().parent
DB_PATH = APP_DIR / "cyberguard.db"
APP_NAME = "CYBERGUARD"
SUSPICIOUS_TERMS = ("keylogger", "keylog", "logkeys", "spyagent", "hookkey", "pynput")


def now():
    return datetime.now().isoformat(timespec="seconds")


def db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("""CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
        category TEXT NOT NULL, detail TEXT NOT NULL, severity TEXT NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS key_totals (
        app TEXT NOT NULL, category TEXT NOT NULL, total INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(app, category))""")
    con.execute("""CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)""")
    con.commit()
    return con


def get_setting(key, default=""):
    with db() as con:
        row = con.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_setting(key, value):
    with db() as con:
        con.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def startup_enabled():
    if platform.system() != "Windows": return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, STARTUP_KEY) as k:
            winreg.QueryValueEx(k, STARTUP_NAME); return True
    except OSError:
        return False


def set_startup(enabled):
    """Opt-in only. Writes/removes a per-user Run entry; the tray icon stays visible."""
    if platform.system() != "Windows": return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, STARTUP_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if enabled:
                exe = sys.executable
                if exe.lower().endswith("python.exe"): exe = exe[:-10] + "pythonw.exe"
                winreg.SetValueEx(k, STARTUP_NAME, 0, winreg.REG_SZ, f'"{exe}" "{Path(__file__).resolve()}"')
            else:
                try: winreg.DeleteValue(k, STARTUP_NAME)
                except FileNotFoundError: pass
        return True
    except OSError:
        return False


def log_event(category, detail, severity="INFO"):
    with db() as con:
        con.execute("INSERT INTO events(timestamp,category,detail,severity) VALUES(?,?,?,?)",
                    (now(), category, detail, severity))


def foreground_app():
    if platform.system() != "Windows":
        return "Foreground app unavailable"
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value == os.getpid():
            return "CYBERGUARD"
        if pid.value:
            return friendly_name(psutil.Process(pid.value).name()) or f"PID {pid.value}"
    except Exception:
        pass
    return "Unknown application"


def is_password_field_focused():
    """Best-effort: detects classic Win32 password-masked Edit controls (desktop app
    login dialogs, many native forms). Browsers render password fields themselves, so
    this cannot see into Chrome/Edge - that would need deeper accessibility integration."""
    if platform.system() != "Windows":
        return False
    try:
        user32 = ctypes.windll.user32
        fg = user32.GetForegroundWindow()
        if not fg: return False
        pid = ctypes.c_ulong(); fg_thread = user32.GetWindowThreadProcessId(fg, ctypes.byref(pid))
        cur_thread = ctypes.windll.kernel32.GetCurrentThreadId()
        user32.AttachThreadInput(cur_thread, fg_thread, True)
        focused = user32.GetFocus()
        user32.AttachThreadInput(cur_thread, fg_thread, False)
        if not focused: return False
        EM_GETPASSWORDCHAR = 0x0075
        return bool(user32.SendMessageW(focused, EM_GETPASSWORDCHAR, 0, 0))
    except Exception:
        return False


def classify_vk(vk):
    """Classify virtual-key codes only. Never read or retain the typed character."""
    if vk is None:
        return "Special"
    if 0x41 <= vk <= 0x5A:
        return "Letters"
    if 0x30 <= vk <= 0x39 or 0x60 <= vk <= 0x69:
        return "Numbers"
    if vk in (0x20, 0x09, 0x0D):
        return "Whitespace"
    return "Special"


def key_label_from_vk(vk):
    """Map a virtual-key code to a keycap label without reading typed text."""
    if vk is None: return "Other"
    vk = int(vk)
    if 0x41 <= vk <= 0x5A: return chr(vk)
    if 0x30 <= vk <= 0x39: return chr(vk)
    names = {
        0x08:"Backspace",0x09:"Tab",0x0D:"Enter",0x10:"Shift",0x11:"Ctrl",0x12:"Alt",
        0x14:"Other",0x1B:"Esc",0x20:"Space",0x21:"Other",0x22:"Other",0x23:"Other",0x24:"Other",
        0x25:"Other",0x26:"Other",0x27:"Other",0x28:"Other",0x2D:"Other",0x2E:"Other",
        0x5B:"Win",0x5C:"Win",0x5D:"Menu",0x60:"0",0x61:"1",0x62:"2",0x63:"3",
        0x64:"4",0x65:"5",0x66:"6",0x67:"7",0x68:"8",0x69:"9",0x6A:"Other",
        0x6B:"Other",0x6D:"Other",0x6E:".",0x6F:"Other",0x70:"F1",0x71:"F2",
        0x72:"F3",0x73:"F4",0x74:"F5",0x75:"F6",0x76:"F7",0x77:"F8",
        0x78:"F9",0x79:"F10",0x7A:"F11",0x7B:"F12",0xBA:";",0xBB:"=",
        0xBC:",",0xBD:"-",0xBE:".",0xBF:"/",0xC0:"`",0xDB:"[",0xDC:"\\",
        0xDD:"]",0xDE:"'",0xA0:"Shift",0xA1:"Shift",0xA2:"Ctrl",0xA3:"Ctrl",
        0xA4:"Alt",0xA5:"Alt"
    }
    return names.get(vk, "Other")


def scan_processes():
    """Read-only heuristics. Findings are indicators, never proof of keylogging."""
    findings = []
    me = os.getpid()
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            if proc.info.get("pid") in (me, os.getppid()):
                continue
            name = proc.info.get("name") or "Unknown"
            exe = proc.info.get("exe") or "Unavailable"
            # Also check the command line, not just the program name - a script run via a trusted
            # interpreter (python.exe, pythonw.exe, node.exe...) would otherwise slip through untouched.
            cmdline = " ".join(proc.info.get("cmdline") or [])
            haystack = f"{name} {exe} {cmdline}".lower()
            hits = [term for term in SUSPICIOUS_TERMS if term in haystack]
            risky_path = any(d in exe.lower() for d in RISKY_DIRS) and name.lower() not in FRIENDLY_APPS
            if not hits and not risky_path:
                continue
            try:
                net_count = sum(1 for c in proc.net_connections(kind="inet") if c.raddr)
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                net_count = -1
            reasons = []
            if hits: reasons.append("Name/path indicator: " + ", ".join(hits))
            if risky_path: reasons.append("Runs from a user-writable/temporary location")
            if net_count == -1 and hits:
                reasons.append("Network activity could not be confirmed - run CYBERGUARD as Administrator to verify")
            if hits and net_count != 0: severity = "MEDIUM"   # net_count>0 (confirmed) or -1 (unconfirmed, can't be ruled out)
            elif hits: severity = "LOW"
            elif net_count > 0: severity = "LOW"   # unusual location alone + network = low, needs review
            else: continue                          # unusual location alone is too noisy to report
            findings.append({"pid": proc.info.get("pid"), "name": name, "app": friendly_name(name), "path": exe,
                             "connections": net_count, "severity": severity, "reason": "; ".join(reasons)})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return findings


class BarChart(QWidget):
    """Simple horizontal bar chart: items = [(label, value, '#hex')]."""
    def __init__(self, title="", max_value=None):
        super().__init__(); self.title = title; self.items = []; self.max_value = max_value
        self.setMinimumHeight(190)

    def set_items(self, items):
        self.items = items[:8]; self.setMinimumHeight(60 + 28 * max(1, len(self.items))); self.update()

    def paintEvent(self, event):
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QColor("#475569")); p.drawText(4, 16, self.title)
        if not self.items:
            p.setPen(QColor("#94a3b8")); p.drawText(4, 44, "No data yet"); return
        top = self.max_value or max(v for _, v, _ in self.items) or 1
        left, bar_w = 170, max(40, self.width() - 170 - 70)
        for i, (label, value, color) in enumerate(self.items):
            y = 30 + i * 28
            p.setPen(QColor("#475569")); p.drawText(QRectF(4, y, left - 10, 20), Qt.AlignmentFlag.AlignVCenter, str(label)[:24])
            p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor("#eef2f4")); p.drawRoundedRect(QRectF(left, y + 2, bar_w, 16), 4, 4)
            p.setBrush(QColor(color)); p.drawRoundedRect(QRectF(left, y + 2, bar_w * min(1, value / top), 16), 4, 4)
            p.setPen(QColor("#1f2937")); p.drawText(QRectF(left + bar_w + 8, y, 62, 20), Qt.AlignmentFlag.AlignVCenter, f"{value:,}")


class RiskGraph(QWidget):
    def __init__(self):
        super().__init__()
        self.values = [8, 10, 9, 12, 10, 11]
        self.setMinimumHeight(210)

    def set_values(self, values):
        self.values = (values or [0])[-24:]
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = self.rect().adjusted(38, 12, -16, -28)
        p.setPen(QPen(QColor("#e3e8ee"), 1))
        for i in range(5):
            y = r.top() + r.height() * i / 4
            p.drawLine(QPointF(r.left(), y), QPointF(r.right(), y))
            p.setPen(QColor("#64748b")); p.drawText(4, int(y + 4), str(100 - i * 25)); p.setPen(QPen(QColor("#e3e8ee"), 1))
        pts = []
        vals = self.values if len(self.values) > 1 else self.values * 2
        for i, v in enumerate(vals):
            x = r.left() + r.width() * i / max(1, len(vals) - 1)
            y = r.bottom() - r.height() * max(0, min(100, v)) / 100
            pts.append(QPointF(x, y))
        p.setPen(QPen(QColor("#0d9488"), 3))
        for a, b in zip(pts, pts[1:]): p.drawLine(a, b)
        p.setBrush(QColor("#0d9488")); p.setPen(Qt.PenStyle.NoPen)
        for pt in pts: p.drawEllipse(pt, 4, 4)
        p.setPen(QColor("#64748b")); p.drawText(r.left(), self.height() - 5, "Recent risk readings  •  0–100")


class ConsentDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CYBERGUARD — Monitoring permission")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        title = QLabel("Before monitoring starts")
        title.setStyleSheet("font-size:22px;font-weight:700;color:#0d9488")
        layout.addWidget(title)
        info = QLabel(
            "CYBERGUARD requests permission to count global keyboard activity while it is active.\n\n"
            "• It classifies virtual-key events into broad categories only.\n"
            "• It does NOT read, display, save, or transmit typed characters.\n"
            "• It cannot identify password fields reliably; therefore it never captures key text at all.\n"
            "• It records the foreground application name and aggregate counts.\n"
            "• A visible system-tray icon remains while background monitoring is active.\n"
            "• You can pause or stop monitoring at any time. Closing the window minimizes to tray.\n"
            "• Threat findings are heuristic; simulations are clearly labelled."
        )
        info.setWordWrap(True)
        layout.addWidget(info)
        self.accept_box = QCheckBox("I understand and consent to aggregate keyboard activity monitoring on this device.")
        layout.addWidget(self.accept_box)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Grant permission")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.accept_box.stateChanged.connect(lambda _: buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(self.accept_box.isChecked()))
        buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(False)


class StatCard(QFrame):
    def __init__(self, title, value="0"):
        super().__init__(); self.setObjectName("statCard")
        lay = QVBoxLayout(self); self.title = QLabel(title); self.value = QLabel(value); self.value.setObjectName("statValue")
        lay.addWidget(self.title); lay.addWidget(self.value)
    def set_value(self, value): self.value.setText(str(value))


class CyberGuard(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CYBERGUARD | Keystroke Security PoC")
        self.resize(1280, 820)
        self.consent = False
        self.monitoring = False
        self.listener = None
        self.lock = threading.Lock()
        self.pending = {}
        self.pending_visual_keys = []  # transient virtual-key labels; never persisted
        self.key_flash_times = {}
        self.key_buttons = {}
        self.app_totals = {}
        self.category_totals = {"Letters": 0, "Numbers": 0, "Whitespace": 0, "Special": 0}
        self.risk_history = [BASELINE_RISK]
        self.current_risk = BASELINE_RISK
        self.app_risk = {}   # app name -> (score, reason, timestamp)
        self.last_alert = "No active threat alert."
        self.alarm_timer = QTimer(self); self.alarm_timer.timeout.connect(lambda: play_alert_sound("CRITICAL"))
        self.last_keystroke_time = 0.0; self.typing_correlation = {}  # app -> last correlated-alert time, to avoid spamming
        self.build_ui()
        self.setup_tray()
        self.flush_timer = QTimer(self); self.flush_timer.timeout.connect(self.flush_counts); self.flush_timer.start(1000)
        self.key_visual_timer = QTimer(self); self.key_visual_timer.timeout.connect(self.refresh_keyboard_visual); self.key_visual_timer.start(60)
        self.scan_timer = QTimer(self); self.scan_timer.timeout.connect(self.refresh_processes); self.scan_timer.setInterval(10000)  # check every 10s so a live correlation is caught while it's happening
        self.risk_timer = QTimer(self); self.risk_timer.timeout.connect(self.risk_tick); self.risk_timer.start(5000)
        self.in_password_field = False
        self.password_timer = QTimer(self); self.password_timer.timeout.connect(self.check_password_field); self.password_timer.setInterval(500)
        self.net_prev = None
        self.net_timer = QTimer(self); self.net_timer.timeout.connect(self.refresh_network); self.net_timer.start(2000)
        self.update_status()
        if get_setting("consent") and get_setting("monitoring", "on") == "on":
            self.consent = True
            QTimer.singleShot(600, self.resume_monitoring)   # consent was granted earlier and has not been revoked
        else:
            QTimer.singleShot(350, self.request_consent)
        self.refresh_dashboard()

    def page_shell(self, title, subtitle):
        page = QWidget(); layout = QVBoxLayout(page); layout.setContentsMargins(28, 24, 28, 24)
        h = QLabel(title); h.setObjectName("pageTitle"); s = QLabel(subtitle); s.setObjectName("subtitle")
        layout.addWidget(h); layout.addWidget(s); return page, layout

    def build_ui(self):
        root = QWidget(); outer = QHBoxLayout(root); outer.setContentsMargins(0, 0, 0, 0); outer.setSpacing(0)
        sidebar = QFrame(); sidebar.setObjectName("sidebar"); sidebar.setFixedWidth(225); side = QVBoxLayout(sidebar)
        brand = QLabel("⬡ CYBERGUARD"); brand.setObjectName("brand"); side.addWidget(brand)
        side.addWidget(QLabel("KEYSTROKE SECURITY PoC")); side.addSpacing(22)
        self.stack = QStackedWidget(); self.nav_buttons = []; self.ai_unread = False
        self.nav_names = ["📊 Dashboard", "⌨️ Keystroke Monitor", "🛡️ Threat Detection", "🚨 Threat Alerts", "🤖 AI Assistant", "📄 Security Reports", "🌐 Network Activity", "⚙️ Settings"]
        names = self.nav_names
        for i, name in enumerate(names):
            b = QPushButton(name); b.setObjectName("navButton"); b.setProperty("active", i == 0); b.clicked.connect(lambda checked=False, idx=i: self.navigate(idx)); side.addWidget(b); self.nav_buttons.append(b)
        side.addStretch(); self.side_status = QLabel("● MONITORING OFF"); self.side_status.setObjectName("sideStatus"); side.addWidget(self.side_status)
        content = QWidget(); content_col = QVBoxLayout(content); content_col.setContentsMargins(0, 0, 0, 0); content_col.setSpacing(0)
        self.banner = QFrame(); self.banner.setObjectName("alertBanner"); self.banner.setVisible(False)
        brow = QHBoxLayout(self.banner); brow.setContentsMargins(22, 12, 22, 12)
        self.banner_label = QLabel(""); self.banner_label.setWordWrap(True); self.banner_label.setObjectName("bannerLabel"); brow.addWidget(self.banner_label, 1)
        banner_ack = QPushButton("Acknowledge"); banner_ack.setObjectName("bannerAck"); banner_ack.clicked.connect(self.stop_alarm); brow.addWidget(banner_ack)
        content_col.addWidget(self.banner); content_col.addWidget(self.stack, 1)
        outer.addWidget(sidebar); outer.addWidget(content, 1); self.setCentralWidget(root)
        self.pages = [self.dashboard_page(), self.monitor_page(), self.scanner_page(), self.alerts_page(), self.ai_page(), self.reports_page(), self.network_page(), self.settings_page()]
        for p in self.pages: self.stack.addWidget(p)

    def dashboard_page(self):
        page, lay = self.page_shell("Security overview", "Live privacy-preserving keyboard activity and local threat indicators.")
        cards = QGridLayout(); self.card_risk = StatCard("System risk score", "8 / 100"); self.card_keys = StatCard("Keyboard events", "0")
        self.card_apps = StatCard("Applications observed", "0"); self.card_status = StatCard("Monitoring", "OFF")
        for i, c in enumerate([self.card_risk, self.card_keys, self.card_apps, self.card_status]): cards.addWidget(c, 0, i)
        lay.addLayout(cards)
        panel = QFrame(); panel.setObjectName("panel"); pl = QVBoxLayout(panel)
        pl.addWidget(QLabel("Risk detector")); self.graph = RiskGraph(); pl.addWidget(self.graph)
        lay.addWidget(panel)
        cpanel = QFrame(); cpanel.setObjectName("panel"); cl = QVBoxLayout(cpanel)
        self.dash_cat_chart = BarChart("Keystroke status by category (counts only, no content)"); cl.addWidget(self.dash_cat_chart); lay.addWidget(cpanel)
        self.dashboard_message = QLabel("Grant permission to begin aggregate monitoring."); self.dashboard_message.setObjectName("notice"); lay.addWidget(self.dashboard_message)
        row = QHBoxLayout(); self.dashboard_start = QPushButton("Grant permission / Start monitoring"); self.dashboard_start.clicked.connect(self.request_consent)
        self.dashboard_stop = QPushButton("Pause monitoring"); self.dashboard_stop.clicked.connect(self.stop_monitoring)
        row.addWidget(self.dashboard_start); row.addWidget(self.dashboard_stop); row.addStretch(); lay.addLayout(row); lay.addStretch()
        return page

    def monitor_page(self):
        page, lay = self.page_shell("Keystroke activity monitor", "System-wide aggregate counts. Typed content is never captured or stored.")
        note = QLabel("PRIVACY GUARANTEE: CYBERGUARD reads only virtual-key category codes transiently. It never reads key characters."); note.setObjectName("notice"); lay.addWidget(note)
        cards = QGridLayout(); self.cat_cards = {}
        for i, k in enumerate(self.category_totals):
            c = StatCard(k, "0"); self.cat_cards[k] = c; cards.addWidget(c, 0, i)
        lay.addLayout(cards)
        # Live keyboard map: pressed-key labels are shown briefly in the UI only.
        key_panel = QFrame(); key_panel.setObjectName("panel"); key_layout = QVBoxLayout(key_panel)
        key_layout.addWidget(QLabel("Live keyboard activity — pressed keys flash briefly"))
        privacy = QLabel("Live visual only: key labels are not logged, saved, exported or transmitted.")
        privacy.setObjectName("notice"); key_layout.addWidget(privacy)
        board = QGridLayout(); board.setSpacing(6)
        rows = [
            [("Esc",0,0),("F1",0,2),("F2",0,3),("F3",0,4),("F4",0,5),("F5",0,7),("F6",0,8),("F7",0,9),("F8",0,10),("F9",0,12),("F10",0,13),("F11",0,14),("F12",0,15)],
            [("`",1,0),("1",1,1),("2",1,2),("3",1,3),("4",1,4),("5",1,5),("6",1,6),("7",1,7),("8",1,8),("9",1,9),("0",1,10),("-",1,11),("=",1,12),("Backspace",1,13,2)],
            [("Tab",2,0,2),("Q",2,2),("W",2,3),("E",2,4),("R",2,5),("T",2,6),("Y",2,7),("U",2,8),("I",2,9),("O",2,10),("P",2,11),("[",2,12),( "]",2,13),("\\",2,14,2)],
            [("Caps",3,0,2),("A",3,2),("S",3,3),("D",3,4),("F",3,5),("G",3,6),("H",3,7),("J",3,8),("K",3,9),("L",3,10),(";",3,11),("'",3,12),("Enter",3,13,3)],
            [("Shift",4,0,2),("Z",4,2),("X",4,3),("C",4,4),("V",4,5),("B",4,6),("N",4,7),("M",4,8),(",",4,9),(".",4,10),("/",4,11),("Shift",4,12,4)],
            [("Ctrl",5,0,2),("Win",5,2),("Alt",5,4),("Space",5,6,6),("Alt",5,12),("Menu",5,13),("Ctrl",5,14,2)]
        ]
        for row_items in rows:
            for item in row_items:
                label, rr, cc, *span = item; width = span[0] if span else 1
                key = QPushButton(label); key.setFixedHeight(38); key.setMinimumWidth(34)
                key.setEnabled(False); key.setProperty("liveKey", True)
                key.setStyleSheet("QPushButton:disabled { background:#263449; color:#dbeafe; border:1px solid #475569; border-radius:5px; padding:0px; }")
                board.addWidget(key, rr, cc, 1, width); self.key_buttons.setdefault(label, []).append(key)
        key_layout.addLayout(board); lay.addWidget(key_panel)
        self.last_key_label = QLabel("Waiting for keyboard activity…"); self.last_key_label.setObjectName("subtitle"); lay.addWidget(self.last_key_label)
        self.app_table = QTableWidget(0, 6); self.app_table.setHorizontalHeaderLabels(["Application", "Letters", "Numbers", "Whitespace", "Special", "Total"])
        self.app_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); self.app_table.setMinimumHeight(180); lay.addWidget(self.app_table)
        row = QHBoxLayout(); self.monitor_state = QLabel("Monitoring is not active."); row.addWidget(self.monitor_state); row.addStretch()
        self.monitor_button = QPushButton("Start monitoring"); self.monitor_button.clicked.connect(self.request_consent); row.addWidget(self.monitor_button)
        self.pause_button = QPushButton("Pause"); self.pause_button.clicked.connect(self.stop_monitoring); row.addWidget(self.pause_button); lay.addLayout(row)
        # Scroll instead of squashing the keyboard when the window is short.
        scroll = QScrollArea(); scroll.setWidgetResizable(True); scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(page)
        return scroll

    def scanner_page(self):
        page, lay = self.page_shell("Suspicious activity detection", "Read-only heuristic checks of process names and observable network connections.")
        note = QLabel("A process-name match is only an indicator—not proof of a keylogger or data theft."); note.setObjectName("notice"); lay.addWidget(note)
        row = QHBoxLayout(); scan = QPushButton("Scan running processes"); scan.clicked.connect(self.refresh_processes); row.addWidget(scan)
        sim_low = QPushButton("Demo: low risk"); sim_low.clicked.connect(lambda: self.raise_alert("LOW", "DEMO SCENARIO: Potentially unwanted application indicator.", app="DemoApp (simulated)")); row.addWidget(sim_low)
        sim_med = QPushButton("Demo: possible theft"); sim_med.clicked.connect(lambda: self.raise_alert("MEDIUM", "DEMO SCENARIO: Simulated suspicious collection and outbound activity.", app="DemoApp (simulated)")); row.addWidget(sim_med)
        sim_high = QPushButton("Demo: critical event"); sim_high.clicked.connect(lambda: self.raise_alert("CRITICAL", "DEMO SCENARIO: Simulated confirmed exfiltration event; no real data was accessed.", app="DemoApp (simulated)")); row.addWidget(sim_high); row.addStretch(); lay.addLayout(row)
        self.scan_summary = QLabel("No scan performed yet."); lay.addWidget(self.scan_summary)
        self.process_table = QTableWidget(0, 6); self.process_table.setHorizontalHeaderLabels(["PID", "Process", "Executable path", "Outbound connections", "Indicator", "Level"])
        self.process_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); lay.addWidget(self.process_table)
        return page

    def network_page(self):
        page, lay = self.page_shell("Network activity", "A live look at your system's network traffic - which apps are talking to the internet right now.")
        note = QLabel("This only shows connection metadata (app, address, speed) - never the content of what's sent."); note.setObjectName("notice"); lay.addWidget(note)
        cards = QGridLayout()
        self.net_upload = StatCard("Upload speed", "0 KB/s"); self.net_download = StatCard("Download speed", "0 KB/s")
        self.net_sent = StatCard("Total sent", "0 MB"); self.net_recv = StatCard("Total received", "0 MB")
        for i, c in enumerate([self.net_upload, self.net_download, self.net_sent, self.net_recv]): cards.addWidget(c, 0, i)
        lay.addLayout(cards)
        lay.addWidget(QLabel("Applications with an active connection right now"))
        self.net_table = QTableWidget(0, 4); self.net_table.setHorizontalHeaderLabels(["Application", "Remote address", "Port", "State"])
        self.net_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); lay.addWidget(self.net_table)
        return page

    def refresh_network(self):
        if not hasattr(self, "net_upload"): return
        try:
            io = psutil.net_io_counters()
        except Exception:
            return
        tnow = time.time()
        if self.net_prev:
            p_sent, p_recv, p_t = self.net_prev
            dt = max(0.5, tnow - p_t)
            up_kbs = max(0, (io.bytes_sent - p_sent) / dt / 1024)
            down_kbs = max(0, (io.bytes_recv - p_recv) / dt / 1024)
            self.net_upload.set_value(f"{up_kbs:,.1f} KB/s"); self.net_download.set_value(f"{down_kbs:,.1f} KB/s")
        self.net_prev = (io.bytes_sent, io.bytes_recv, tnow)
        self.net_sent.set_value(f"{io.bytes_sent / (1024 * 1024):,.1f} MB"); self.net_recv.set_value(f"{io.bytes_recv / (1024 * 1024):,.1f} MB")
        rows = []
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.raddr and c.status == "ESTABLISHED":
                    try:
                        app = friendly_name(psutil.Process(c.pid).name()) if c.pid else "Unknown"
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        app = "Unknown"
                    rows.append((app, c.raddr.ip, c.raddr.port, c.status))
        except Exception:
            pass
        rows.sort(key=lambda r: r[0])
        self.net_table.setRowCount(len(rows))
        for r, vals in enumerate(rows[:200]):
            for col, v in enumerate(vals): self.net_table.setItem(r, col, QTableWidgetItem(str(v)))

    def alerts_page(self):
        page, lay = self.page_shell("Threat alerts", "Visual and audio warnings for observed indicators and labelled demonstrations.")
        self.alert_status = QLabel("No active alert."); self.alert_status.setObjectName("notice"); lay.addWidget(self.alert_status)
        self.alert_detail = QTextEdit(); self.alert_detail.setReadOnly(True); self.alert_detail.setPlaceholderText("Alert details and recommended next steps will appear here."); lay.addWidget(self.alert_detail)
        row = QHBoxLayout(); ack = QPushButton("Acknowledge / Stop alarm"); ack.clicked.connect(self.stop_alarm); row.addWidget(ack)
        demo = QPushButton("Run critical alert demonstration"); demo.clicked.connect(lambda: self.raise_alert("CRITICAL", "DEMO SCENARIO: Simulated information exfiltration. No real keyboard content was captured or transmitted.", app="DemoApp (simulated)")); row.addWidget(demo); row.addStretch(); lay.addLayout(row)
        self.alert_history = QTableWidget(0, 4); self.alert_history.setHorizontalHeaderLabels(["Time", "Level", "Alert", "Source"]); self.alert_history.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); lay.addWidget(self.alert_history)
        self.refresh_alerts(); return page

    def ai_page(self):
        page, lay = self.page_shell("AI security assistant", "")
        header = QFrame(); header.setObjectName("chatHeader"); hl = QHBoxLayout(header); hl.setContentsMargins(12, 8, 12, 8)
        avatar = QLabel("🛡️"); avatar.setObjectName("chatAvatar"); avatar.setFixedSize(40, 40); avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hl.addWidget(avatar)
        names_col = QVBoxLayout(); names_col.setSpacing(0)
        name_lbl = QLabel("CYBERGUARD Assistant"); name_lbl.setStyleSheet("font-weight:700; font-size:14px; color:#111827;")
        status_lbl = QLabel("🟢 Online - watching in the background"); status_lbl.setStyleSheet("color:#16a34a; font-size:11px;")
        names_col.addWidget(name_lbl); names_col.addWidget(status_lbl)
        hl.addLayout(names_col); hl.addStretch(); lay.addWidget(header)

        self.ai_transcript = QTextEdit(); self.ai_transcript.setReadOnly(True)
        self.ai_transcript.setPlaceholderText("I'll jump in here on my own if CYBERGUARD spots something. You can also ask me anything below."); lay.addWidget(self.ai_transcript, 1)

        self.ai_suggest_panel = QFrame(); spl = QVBoxLayout(self.ai_suggest_panel); spl.setContentsMargins(0, 4, 0, 4)
        hint = QLabel("Not sure what to ask? Try one of these:"); hint.setObjectName("subtitle"); spl.addWidget(hint)
        grid = QGridLayout(); grid.setSpacing(8)
        for i, chip_text in enumerate(["💬 What happened?", "⚠️ Is this serious?", "✅ What should I do?", "🔒 How do I protect myself?"]):
            cb = QPushButton(chip_text); cb.setObjectName("chipButton")
            cb.clicked.connect(lambda checked=False, t=chip_text.split(" ", 1)[1]: self.send_chat_message(t))
            grid.addWidget(cb, i // 2, i % 2)
        spl.addLayout(grid); lay.addWidget(self.ai_suggest_panel)

        input_row = QHBoxLayout()
        self.ai_input = QLineEdit(); self.ai_input.setPlaceholderText("Write a message...")
        self.ai_input.returnPressed.connect(lambda: self.send_chat_message(self.ai_input.text()))
        input_row.addWidget(self.ai_input, 1)
        send = QPushButton("➤"); send.setObjectName("sendButton"); send.setFixedWidth(44)
        send.clicked.connect(lambda: self.send_chat_message(self.ai_input.text())); input_row.addWidget(send)
        lay.addLayout(input_row)
        self.ai_say("Hi, I'm your CYBERGUARD assistant. I'll speak up on my own the moment something looks suspicious, and you can ask me anything here too - try one of the suggestions below.")
        return page

    def ai_say(self, text):
        # Assistant bubble: small avatar circle + left-aligned teal-tinted bubble, with a
        # spacer column on the right so it never stretches the full width.
        self.ai_transcript.append(
            '<table width="100%" cellspacing="0" style="margin:6px 0;"><tr>'
            '<td width="34" valign="top"><table cellspacing="0"><tr><td style="background-color:#0d9488; color:#ffffff; '
            'border-radius:16px; padding:6px 8px; font-size:13px;">🤖</td></tr></table></td>'
            f'<td style="background-color:#e6f5f3; color:#0f172a; padding:9px 13px; border-radius:12px; max-width:68%;">'
            f'<b style="color:#0d9488; font-size:11px;">CYBERGUARD</b><br>{text}</td>'
            '<td width="14%"></td></tr></table>'
        )
        self.ai_transcript.moveCursor(self.ai_transcript.textCursor().MoveOperation.End)
        if hasattr(self, "ai_suggest_panel"): self.ai_suggest_panel.setVisible(False)

    def ai_say_user(self, text):
        # User bubble: right side, teal, white text, with a spacer column on the left.
        self.ai_transcript.append(
            '<table width="100%" cellspacing="0" style="margin:6px 0;"><tr>'
            '<td width="18%"></td>'
            f'<td align="right" style="background-color:#0d9488; color:#ffffff; padding:9px 13px; border-radius:12px;">{text}</td>'
            '</tr></table>'
        )
        self.ai_transcript.moveCursor(self.ai_transcript.textCursor().MoveOperation.End)
        if hasattr(self, "ai_suggest_panel"): self.ai_suggest_panel.setVisible(False)

    def send_chat_message(self, q):
        q = (q or "").strip()
        if not q: return
        self.ai_say_user(q); self.ai_input.clear()
        self.ai_say(self.chat_reply(q))

    def notify_ai(self, level, message):
        """Called automatically whenever a threat is detected, no question needed - the assistant speaks up on its own."""
        opener = {"LOW": "Heads up - I noticed something worth a look.", "MEDIUM": "I want to flag something before it becomes a bigger problem.",
                  "CRITICAL": "I need your attention right now, but let's handle this calmly."}[level]
        self.ai_say(f"{opener}<br><br>{self.guidance_for(level, message).replace(chr(10), '<br>')}")
        if self.stack.currentIndex() != 4:
            self.ai_unread = True; self.nav_buttons[4].setText(self.nav_names[4] + "  🔴")

    def reports_page(self):
        page, lay = self.page_shell("Security reports", "Aggregate keyboard totals, application usage counts and threat history.")
        row = QHBoxLayout(); refresh = QPushButton("Refresh report"); refresh.clicked.connect(self.refresh_reports); export = QPushButton("Export CSV"); export.clicked.connect(self.export_csv)
        row.addWidget(refresh); row.addWidget(export); row.addStretch(); lay.addLayout(row)
        self.report_summary = QLabel("No activity recorded yet."); lay.addWidget(self.report_summary)
        charts = QHBoxLayout()
        self.report_risk_graph = RiskGraph(); self.report_risk_graph.setMinimumHeight(190)
        self.report_app_chart = BarChart("Application risk score (0-100)", max_value=100)
        for w in (self.report_risk_graph, self.report_app_chart):
            f = QFrame(); f.setObjectName("panel"); fl = QVBoxLayout(f); fl.addWidget(w); charts.addWidget(f)
        lay.addLayout(charts)
        lay.addWidget(QLabel("Per-application risk scores"))
        self.risk_table = QTableWidget(0, 5); self.risk_table.setHorizontalHeaderLabels(["Application", "Keys recorded", "Risk score", "Level", "Why / last flagged"])
        self.risk_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); self.risk_table.setMaximumHeight(190); lay.addWidget(self.risk_table)
        lay.addWidget(QLabel("Threat and activity history"))
        self.report_table = QTableWidget(0, 4); self.report_table.setHorizontalHeaderLabels(["Timestamp", "Category", "Details", "Severity"]); self.report_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); lay.addWidget(self.report_table)
        return page

    def settings_page(self):
        page, lay = self.page_shell("Settings & privacy", "Control consent, background behaviour and locally stored report data.")
        panel = QFrame(); panel.setObjectName("panel"); pl = QVBoxLayout(panel)
        pl.addWidget(QLabel("Privacy controls")); pl.addWidget(QLabel(
            "• Only aggregate key categories are counted; no key text is read or saved.\n"
            "• The foreground application name is associated with aggregate counts.\n"
            "• Your permission is remembered until you revoke it; monitoring resumes with a visible tray icon.\n"
            "• Closing the window minimizes to the visible tray icon; choose Exit to stop.\n"
            "• Start-with-Windows is OFF unless you tick the box below; revoking permission removes it.\n"
            "• Heuristic alerts can be wrong; use a trusted endpoint security tool for remediation."))
        self.tray_checkbox = QCheckBox("Closing the window minimizes to the system tray while monitoring is active")
        self.tray_checkbox.setChecked(True); pl.addWidget(self.tray_checkbox)
        self.startup_checkbox = QCheckBox("Start CYBERGUARD (with visible tray icon) when I sign in to Windows")
        self.startup_checkbox.setChecked(startup_enabled()); self.startup_checkbox.toggled.connect(self.toggle_startup); pl.addWidget(self.startup_checkbox)
        revoke = QPushButton("Revoke permission and stop monitoring"); revoke.clicked.connect(self.revoke_consent); pl.addWidget(revoke)
        clear = QPushButton("Clear local activity and report history"); clear.clicked.connect(self.clear_history); pl.addWidget(clear)
        lay.addWidget(panel); lay.addStretch(); return page

    def toggle_startup(self, checked):
        if checked and not self.consent:
            QMessageBox.information(self, "Permission needed", "Grant monitoring permission first.")
            self.startup_checkbox.blockSignals(True); self.startup_checkbox.setChecked(False); self.startup_checkbox.blockSignals(False); return
        if not set_startup(checked):
            QMessageBox.warning(self, "Could not change startup", "Start-with-Windows could not be changed on this system.")
            self.startup_checkbox.blockSignals(True); self.startup_checkbox.setChecked(not checked); self.startup_checkbox.blockSignals(False); return
        log_event("Settings", "Start with Windows " + ("enabled" if checked else "disabled"))

    def setup_tray(self):
        self.tray = QSystemTrayIcon(self)
        self.tray.setToolTip("CYBERGUARD — Monitoring off")
        menu = QMenu()
        open_action = QAction("Open CYBERGUARD", self); open_action.triggered.connect(self.show_from_tray); menu.addAction(open_action)
        self.tray_toggle = QAction("Start monitoring", self); self.tray_toggle.triggered.connect(self.tray_monitor_action); menu.addAction(self.tray_toggle)
        menu.addSeparator(); exit_action = QAction("Exit completely", self); exit_action.triggered.connect(self.exit_app); menu.addAction(exit_action)
        self.tray.setContextMenu(menu); self.tray.activated.connect(lambda reason: self.show_from_tray() if reason == QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.show()

    def request_consent(self):
        if self.monitoring: return
        dlg = ConsentDialog()
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.accept_box.isChecked():
            self.consent = True; set_setting("consent", now()); set_setting("monitoring", "on")
            self.start_monitoring()
        else:
            self.consent = False; self.update_status(); self.dashboard_message.setText("Permission not granted. Monitoring remains OFF.")
            log_event("Consent", "User declined monitoring permission")

    def resume_monitoring(self):
        self.start_monitoring()
        if self.monitoring:
            self.tray.showMessage("CYBERGUARD is monitoring", "Resumed using the permission you granted earlier. Open Settings to revoke it.",
                                  QSystemTrayIcon.MessageIcon.Information, 4000)
            log_event("Consent", "Monitoring resumed automatically from stored user consent")

    def start_monitoring(self):
        if not self.consent: return
        if platform.system() != "Windows":
            QMessageBox.warning(self, "Windows required", "System-wide aggregate keyboard monitoring is supported on Windows 10/11 only.")
            return
        try:
            from pynput import keyboard
            self.listener = keyboard.Listener(on_press=self.on_global_key)
            self.listener.start(); self.monitoring = True; set_setting("monitoring", "on")
            self.scan_timer.start(); self.password_timer.start()
            QTimer.singleShot(500, self.refresh_processes)
            log_event("Consent", "User granted consent; aggregate global keyboard monitoring started")
            self.dashboard_message.setText("Monitoring is active. Only category totals and foreground app names are retained.")
            self.monitor_state.setText("System-wide aggregate monitoring is ACTIVE.")
            self.update_status(); self.refresh_dashboard()
        except Exception as e:
            self.monitoring = False
            QMessageBox.critical(self, "Monitor could not start", f"Install dependencies and run in a normal desktop session.\n\n{e}")

    def on_global_key(self, key):
        if not self.monitoring or self.in_password_field: return
        try:
            vk = getattr(key, "vk", None)  # Never access key.char or stringify the key.
            if vk is None:
                value = getattr(key, "value", None)
                vk = getattr(value, "vk", None)
            category = classify_vk(int(vk)) if vk is not None else "Special"
            app = foreground_app()
            self.last_keystroke_time = time.time()
            label = key_label_from_vk(vk)
            with self.lock:
                self.category_totals[category] += 1
                if app not in self.app_totals:
                    self.app_totals[app] = {k: 0 for k in self.category_totals}
                self.app_totals[app][category] += 1
                self.pending[(app, category)] = self.pending.get((app, category), 0) + 1
                if label:
                    self.pending_visual_keys.append(label)
        except Exception:
            return

    def refresh_keyboard_visual(self):
        """Render a short-lived key highlight. This visual state is memory-only."""
        with self.lock:
            pressed = self.pending_visual_keys
            self.pending_visual_keys = []
        current = time.monotonic()
        for label in pressed:
            self.key_flash_times[label] = current
            self.last_key_label.setText(f"Last key detected: {label}  •  visual only; not recorded")
        for label, buttons in self.key_buttons.items():
            active = current - self.key_flash_times.get(label, 0) < 0.42
            for button in buttons:
                if active:
                    button.setStyleSheet("QPushButton:disabled { background:#0f9d8a; color:white; border:2px solid #5eead4; border-radius:5px; padding:0px; }")
                else:
                    button.setStyleSheet("QPushButton:disabled { background:#263449; color:#dbeafe; border:1px solid #475569; border-radius:5px; padding:0px; }")

    def check_password_field(self):
        is_pwd = is_password_field_focused()
        if is_pwd and not self.in_password_field:
            self.in_password_field = True
            app_name = foreground_app()
            log_event("Privacy", f"Password field detected in {app_name} - that field is skipped entirely, not counted", "INFO")
            if hasattr(self, "ai_transcript"):
                self.ai_say(f"🔒 Just letting you know — you're typing into a password field in <b>{app_name}</b>. "
                            f"CYBERGUARD skips that field completely; nothing you type there is counted, read or stored.")
                if self.stack.currentIndex() != 4:
                    self.ai_unread = True; self.nav_buttons[4].setText(self.nav_names[4] + "  🔴")
            if hasattr(self, "tray"):
                self.tray.showMessage("Password field detected", f"CYBERGUARD is not monitoring this field in {app_name}.",
                                      QSystemTrayIcon.MessageIcon.Information, 3000)
        elif not is_pwd and self.in_password_field:
            self.in_password_field = False

    def flush_counts(self):
        with self.lock:
            batch = self.pending; self.pending = {}
        if batch:
            with db() as con:
                for (app, cat), n in batch.items():
                    con.execute("INSERT INTO key_totals(app,category,total) VALUES(?,?,?) ON CONFLICT(app,category) DO UPDATE SET total=total+excluded.total", (app, cat, n))
            self.update_monitor_table(); self.refresh_dashboard()

    def update_monitor_table(self):
        if not hasattr(self, "app_table"): return
        with self.lock: rows = [(a, dict(v)) for a, v in self.app_totals.items()]
        self.app_table.setRowCount(len(rows))
        for r, (app, vals) in enumerate(sorted(rows, key=lambda x: sum(x[1].values()), reverse=True)):
            values = [app] + [vals[k] for k in ("Letters", "Numbers", "Whitespace", "Special")] + [sum(vals.values())]
            for c, val in enumerate(values): self.app_table.setItem(r, c, QTableWidgetItem(str(val)))
        for k, card in self.cat_cards.items(): card.set_value(self.category_totals[k])

    def stop_monitoring(self):
        was = self.monitoring
        self.monitoring = False
        if self.listener:
            try: self.listener.stop()
            except Exception: pass
            self.listener = None
        self.scan_timer.stop(); self.password_timer.stop(); self.in_password_field = False
        with self.lock: self.pending_visual_keys.clear()
        self.key_flash_times.clear()
        self.flush_counts(); self.update_status()
        if was: log_event("Monitor", "Aggregate keyboard monitoring paused"); set_setting("monitoring", "off")
        if hasattr(self, "monitor_state"): self.monitor_state.setText("Monitoring is PAUSED.")
        self.dashboard_message.setText("Monitoring is paused. Start again only with your permission.")

    def revoke_consent(self):
        self.stop_monitoring(); self.consent = False
        set_setting("consent", ""); set_setting("monitoring", "off"); set_startup(False)
        if hasattr(self, "startup_checkbox"): self.startup_checkbox.setChecked(False)
        log_event("Consent", "User revoked monitoring permission")
        QMessageBox.information(self, "Permission revoked", "Monitoring has stopped, stored permission was deleted and start-with-Windows was turned off.")

    def update_status(self):
        state = "ON" if self.monitoring else "OFF"
        self.side_status.setText("● MONITORING " + state)
        self.card_status.set_value(state)
        self.tray.setToolTip("CYBERGUARD — Monitoring " + state)
        self.tray_toggle.setText("Pause monitoring" if self.monitoring else "Start monitoring")
        self.dashboard_start.setEnabled(not self.monitoring); self.dashboard_stop.setEnabled(self.monitoring)
        self.monitor_button.setEnabled(not self.monitoring); self.pause_button.setEnabled(self.monitoring)

    def refresh_dashboard(self):
        if not hasattr(self, "card_risk"): return
        with self.lock: total = sum(self.category_totals.values()); apps = len(self.app_totals)
        self.card_keys.set_value(total); self.card_apps.set_value(apps)
        self.card_risk.set_value(f"{self.current_risk} / 100  ({level_for_score(self.current_risk)})")
        self.graph.set_values(self.risk_history)
        colors = {"Letters": "#0d9488", "Numbers": "#2563eb", "Whitespace": "#7c3aed", "Special": "#d97706"}
        with self.lock: cats = dict(self.category_totals)
        self.dash_cat_chart.set_items([(k, v, colors[k]) for k, v in cats.items()])

    def refresh_processes(self):
        if not hasattr(self, "process_table"): return
        if not self.monitoring:
            self.scan_summary.setText("Grant monitoring permission before scanning running processes.")
            return
        findings = scan_processes(); self.process_table.setRowCount(len(findings))
        typing_now = (time.time() - self.last_keystroke_time) < 20  # keys pressed in the last 20s
        for r, item in enumerate(findings):
            if typing_now and item["connections"] != 0:   # confirmed (>0) or unconfirmed (-1, likely no admin rights) connection
                item["severity"] = "CRITICAL" if item["severity"] == "MEDIUM" else "MEDIUM"
                item["reason"] += "; possible network activity WHILE you were actively typing"
            vals = [item["pid"], item["name"], item["path"], "Unavailable" if item["connections"] < 0 else item["connections"], item["reason"], item["severity"]]
            for c, v in enumerate(vals): self.process_table.setItem(r, c, QTableWidgetItem(str(v)))
        self.scan_summary.setText(f"Scan complete: {len(findings)} possible indicator(s). Findings require verification.")
        if findings:
            order = {"CRITICAL": 3, "MEDIUM": 2, "LOW": 1}
            worst = max(findings, key=lambda x: order[x["severity"]])
            level = worst["severity"]
            for x in findings:
                self.app_risk[x["app"]] = (max(LEVEL_SCORE[x["severity"]], self.app_risk.get(x["app"], (0,))[0]), x["reason"], now())
            names = ", ".join(sorted({x["app"] for x in findings})[:3])
            if level == "CRITICAL":
                msg = (f"{worst['app']} is sending network traffic while you are actively typing - this matches the pattern "
                      f"of your keystrokes being read and sent elsewhere right now. Treat it as a live threat until checked.")
            else:
                msg = f"{len(findings)} indicator(s) found in: {names}. This is not proof of keylogging or data theft, but worth checking."
            self.raise_alert(level, msg, source=f"Process scan ({worst['name']}, PID {worst['pid']})", app=worst["app"])
        else:
            log_event("Process scan", "No suspicious indicators found")
        self.refresh_dashboard()

    def risk_tick(self):
        """Every 5 s: decay risk toward baseline once the alarm is acknowledged, and plot a reading."""
        if not self.alarm_timer.isActive() and self.current_risk > BASELINE_RISK:
            self.current_risk = max(BASELINE_RISK, self.current_risk - 3)
        self.risk_history.append(self.current_risk); self.risk_history = self.risk_history[-60:]
        self.refresh_dashboard()

    def raise_alert(self, level, message, source="PoC simulation", app=None):
        self.last_alert = message
        self.current_risk = max(self.current_risk if self.alarm_timer.isActive() else 0, LEVEL_SCORE.get(level, BASELINE_RISK))
        if app: self.app_risk[app] = (max(LEVEL_SCORE.get(level, 0), self.app_risk.get(app, (0,))[0]), message, now())
        self.risk_history.append(self.current_risk); self.risk_history = self.risk_history[-60:]
        log_event("Threat alert", f"{level}: {message} | Source: {source}", "WARNING" if level != "LOW" else "INFO")
        self.dashboard_message.setText(f"⚠ {level} RISK — {message}")
        self.dashboard_message.setStyleSheet("color:#ffffff;background:%s;padding:12px;border-radius:7px;font-weight:700;" % {"LOW": "#d97706", "MEDIUM": "#ea580c", "CRITICAL": "#dc2626"}.get(level, "#d97706"))
        self.alert_status.setText(f"{level} RISK — {message}")
        self.alert_detail.setPlainText(self.guidance_for(level, message))
        self.alarm_timer.stop()
        if level == "LOW": play_alert_sound("LOW")                                   # harmful/unwanted application: 1 beep
        elif level == "MEDIUM":                                                      # information may be stolen: 3 beeps
            for delay in (0, 450, 900): QTimer.singleShot(delay, lambda: play_alert_sound("MEDIUM"))
        else:                                                                        # information being stolen: continuous
            self.alarm_timer.start(900); play_alert_sound("CRITICAL")
        if level != "LOW": self.show_from_tray()
        self.show_banner(level, message)
        if hasattr(self, "ai_transcript"): self.notify_ai(level, message)
        self.refresh_alerts(); self.refresh_dashboard()
        self.tray.showMessage(f"CYBERGUARD {level} alert", message, QSystemTrayIcon.MessageIcon.Warning, 6000)

    def stop_alarm(self):
        self.alarm_timer.stop(); log_event("Alert", "User acknowledged alert and stopped alarm")
        self.alert_status.setText("Alert acknowledged. Review the event details and security report.")
        self.dashboard_message.setStyleSheet(""); self.dashboard_message.setObjectName("notice")
        self.dashboard_message.setText("Alert acknowledged. Monitoring continues.")
        self.hide_banner()

    def guidance_for(self, level, message):
        opener = {
            "LOW": "Hey, nothing to panic about, but let's take a quick look together.",
            "MEDIUM": "I want to flag something before it becomes a bigger problem.",
            "CRITICAL": "I know this looks scary, but let's handle it calmly, one step at a time.",
        }[level]
        why = {
            "LOW": ("an app showed up that matched a weak warning sign (its name, or the folder it runs from). "
                    "Lots of perfectly normal programs trigger this, so think of it as \"worth a quick check\", not a verdict."),
            "MEDIUM": ("a flagged program is also talking to the internet right now. That combination - something that "
                       "looks suspicious AND is sending data out - is exactly how keyloggers quietly leak what you type."),
            "CRITICAL": ("the pattern I'm seeing lines up with something actively reading and sending your keystrokes "
                         "elsewhere while you type, usually a keylogger or spyware installed without your knowledge "
                         "(often through a cracked app, a shady download, or a phishing attachment)."),
        }[level]
        steps = {
            "LOW": ["Check who publishes the app and where it was installed from.",
                    "If you don't recognise it, uninstall it from Settings > Apps.",
                    "Run a quick Windows Security (Defender) scan when you get a chance.",
                    "You're fine to keep working - just maybe hold off on passwords in that app until you've checked."],
            "MEDIUM": ["Stop typing passwords, card numbers or anything personal for now.",
                       "Open Task Manager and look at the flagged process - where does it run from, is it using the network?",
                       "If you can't explain it, disconnect from Wi-Fi for a minute while you check.",
                       "Run a full Defender scan, then change your important passwords from another device once it's clear."],
            "CRITICAL": ["First: unplug the network cable or turn off Wi-Fi on this device, right now.",
                         "Don't type any passwords or banking details on it until it's checked.",
                         "On a different, clean device, change your email, banking and social passwords and turn on two-factor authentication.",
                         "Run a Defender Offline scan here, or get a trusted technician to look at it - a factory reset is reasonable if malware is confirmed.",
                         "If you typed banking details recently, give your bank a call too, just to be safe."],
        }[level]
        protect = ["Only install software from official sources - skip cracked apps and random downloads.",
                   "Keep Windows, your browser and Defender updated.",
                   "Use a password manager with autofill, so you're not typing secrets by hand, plus two-factor authentication everywhere you can.",
                   "Don't open email attachments or links you weren't expecting.",
                   "Every so often, glance at Task Manager > Startup and your installed apps for anything you don't recognise."]
        lines = [opener, "", f"**What's going on:** {message}", "", f"**Why it matters:** {why}", "", "**Here's what I'd do next:**"]
        lines += [f"  {i+1}. {st}" for i, st in enumerate(steps)]
        lines += ["", "**A few habits that help going forward:**"] + [f"  • {p}" for p in protect]
        lines += ["", ("One honest note: I can't *prove* keystrokes were stolen from process names and network activity alone - "
                       "that's always a strong hint, not certainty. And just so you know, CYBERGUARD itself never saves what "
                       "you actually type, so nothing you typed is sitting in a log file. I'm here if you want to talk through any of this.")]
        return "\n".join(lines)

    def refresh_alerts(self):
        if not hasattr(self, "alert_history"): return
        with db() as con: rows = con.execute("SELECT timestamp,detail,severity FROM events WHERE category='Threat alert' ORDER BY id DESC LIMIT 100").fetchall()
        self.alert_history.setRowCount(len(rows))
        for r, (ts, detail, sev) in enumerate(rows):
            level = "CRITICAL" if "CRITICAL:" in detail else ("MEDIUM" if "MEDIUM:" in detail else "LOW")
            vals = [ts, level, detail.split(" | Source:")[0], detail.split(" | Source:")[-1]]
            for c, v in enumerate(vals): self.alert_history.setItem(r, c, QTableWidgetItem(str(v)))

    def chat_reply(self, q):
        text = q.lower()
        if any(w in text for w in ("thank", "thanks")):
            return "You're welcome - that's what I'm here for. Ping me any time something looks off, even if you're not sure it's a big deal."
        if any(w in text for w in ("hi", "hello", "hey")) and len(text) < 20:
            return "Hey! I'm watching things in the background. Ask me anything, or wait - I'll speak up myself if something looks wrong."
        if any(w in text for w in ("critical", "steal", "stolen", "being stolen", "leak", "hack")):
            level = "CRITICAL"
        elif any(w in text for w in ("suspicious", "keylogger", "spy", "might", "chance", "risk")):
            level = "MEDIUM"
        elif any(w in text for w in ("unknown", "process", "harmful", "app", "safe")):
            level = "LOW"
        else:
            level = self.alert_level_now()
        reply = self.guidance_for(level, self.last_alert)
        if any(w in text for w in ("password", "credential", "login", "bank")):
            reply += ("\n\nSince you asked about passwords: CYBERGUARD never captures them in the first place. "
                      "If you're worried a keylogger got to them anyway, change them from a different, trusted device, "
                      "and turn on two-factor authentication while you're at it.")
        if any(w in text for w in ("protect", "prevent", "safe", "avoid")):
            reply += ("\n\nIf you want the short version for staying safe generally: official software only, "
                      "keep things updated, use a password manager, and turn on two-factor authentication everywhere.")
        return reply.replace(chr(10), "<br>")

    def alert_level_now(self):
        return "CRITICAL" if self.current_risk >= 80 else "MEDIUM" if self.current_risk >= 55 else "LOW"

    def refresh_reports(self):
        if not hasattr(self, "report_table"): return
        with db() as con:
            rows = con.execute("SELECT timestamp,category,detail,severity FROM events ORDER BY id DESC LIMIT 500").fetchall()
            totals = con.execute("SELECT app,category,total FROM key_totals ORDER BY app,category").fetchall()
        self.report_table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, v in enumerate(row): self.report_table.setItem(r, c, QTableWidgetItem(str(v)))
        per_app = {}
        for app, cat, n in totals: per_app[app] = per_app.get(app, 0) + n
        names = set(per_app) | set(self.app_risk)
        table = []
        for app in names:
            score, why, when = self.app_risk.get(app, (BASELINE_RISK, "No indicators observed", ""))
            table.append((app, per_app.get(app, 0), score, level_for_score(score), (why + (f"  [{when}]" if when else ""))))
        table.sort(key=lambda r: (-r[2], -r[1]))
        self.risk_table.setRowCount(len(table))
        for r, row in enumerate(table):
            for c, v in enumerate(row): self.risk_table.setItem(r, c, QTableWidgetItem(str(v)))
        shade = lambda sc: "#dc2626" if sc >= 80 else "#ea580c" if sc >= 55 else "#d97706" if sc >= 25 else "#16a34a"
        self.report_app_chart.set_items([(a, sc, shade(sc)) for a, _, sc, _, _ in table])
        self.report_risk_graph.set_values(self.risk_history)
        total_keys = sum(x[2] for x in totals)
        self.report_summary.setText(f"Stored aggregate keyboard events: {total_keys:,}  |  Applications with recorded activity: {len(set(x[0] for x in totals))}  |  Current risk score: {self.current_risk}/100")

    def export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export security report", "cyberguard_report.csv", "CSV Files (*.csv)")
        if not path: return
        with db() as con:
            events = con.execute("SELECT timestamp,category,detail,severity FROM events ORDER BY id DESC").fetchall()
            totals = con.execute("SELECT app,category,total FROM key_totals ORDER BY app,category").fetchall()
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f); w.writerow(["EVENT HISTORY"]); w.writerow(["Timestamp", "Category", "Details", "Severity"]); w.writerows(events)
            w.writerow([]); w.writerow(["AGGREGATE KEY COUNTS (NO KEY CONTENT)"]); w.writerow(["Application", "Category", "Count"]); w.writerows(totals)
        QMessageBox.information(self, "Export complete", "Privacy-safe report exported successfully.")

    def clear_history(self):
        if QMessageBox.question(self, "Confirm deletion", "Delete local event history and aggregate totals?") != QMessageBox.StandardButton.Yes: return
        with db() as con: con.execute("DELETE FROM events"); con.execute("DELETE FROM key_totals")
        with self.lock:
            self.app_totals.clear(); self.pending.clear()
            for k in self.category_totals: self.category_totals[k] = 0
        log_event("Settings", "Local report history cleared")
        self.update_monitor_table(); self.refresh_reports(); self.refresh_dashboard(); self.refresh_alerts()

    def show_banner(self, level, message):
        color = {"LOW": "#d97706", "MEDIUM": "#ea580c", "CRITICAL": "#dc2626"}.get(level, "#d97706")
        self.banner.setStyleSheet(
            f"#alertBanner {{ background:{color}; }} "
            f"#alertBanner QLabel {{ color:#ffffff; font-weight:700; font-size:14px; background:transparent; }} "
            f"#alertBanner QPushButton {{ background:rgba(255,255,255,0.25); border:1px solid rgba(255,255,255,0.65); color:#ffffff; }} "
            f"#alertBanner QPushButton:hover {{ background:rgba(255,255,255,0.4); }}"
        )
        self.banner_label.setText(f"⚠ {level} RISK  —  {message}")
        self.banner.setVisible(True)

    def hide_banner(self):
        self.banner.setVisible(False)

    def navigate(self, index):
        for i, b in enumerate(self.nav_buttons):
            b.setProperty("active", i == index); b.style().unpolish(b); b.style().polish(b)
        self.stack.setCurrentIndex(index)
        if index == 4 and self.ai_unread:
            self.ai_unread = False; self.nav_buttons[4].setText(self.nav_names[4])
        if index == 2: self.refresh_processes()
        elif index == 3: self.refresh_alerts()
        elif index == 5: self.refresh_reports()
        elif index == 0: self.refresh_dashboard()

    def tray_monitor_action(self):
        if self.monitoring: self.stop_monitoring()
        else: self.request_consent()

    def show_from_tray(self): self.showNormal(); self.raise_(); self.activateWindow()

    def closeEvent(self, event):
        if self.tray_checkbox.isChecked() and self.tray.isVisible():
            event.ignore(); self.hide()
            self.tray.showMessage("CYBERGUARD is running", "The visible tray icon indicates background status. Choose Exit to stop the application.", QSystemTrayIcon.MessageIcon.Information, 3500)
        else:
            self.exit_app(); event.accept()

    def exit_app(self):
        self.stop_monitoring(); self.alarm_timer.stop(); self.tray.hide(); QApplication.quit()


def main():
    app = QApplication(sys.argv); app.setQuitOnLastWindowClosed(False); app.setStyle("Fusion")
    app.setStyleSheet("""
        QWidget { background:#f6f8fa; color:#1f2937; font-family:'Segoe UI'; font-size:13px; }
        #sidebar { background:#ffffff; border-right:1px solid #e3e8ee; }
        #brand { color:#0d9488; font-size:22px; font-weight:800; padding:14px 6px 2px 6px; letter-spacing:1px; }
        #navButton { text-align:left; padding:13px 16px; border:0; border-radius:8px; color:#475569; font-weight:500; }
        #navButton:hover { background:#f0f5f4; color:#0d9488; }
        #navButton[active="true"] { background:#e6f5f3; color:#0d9488; font-weight:700; border-left:3px solid #0d9488; }
        #pageTitle { font-size:27px; font-weight:700; color:#111827; }
        #subtitle { color:#64748b; padding-bottom:10px; }
        #statCard, #panel { background:#ffffff; border:1px solid #e3e8ee; border-radius:14px; padding:14px; }
        #statCard:hover { border:1px solid #99d8d0; }
        #statValue { color:#0d9488; font-size:26px; font-weight:700; }
        #notice { color:#92600a; background:#fff7e6; padding:12px; border-radius:8px; border:1px solid #f3dca3; }
        #sideStatus { color:#0d9488; padding:14px 6px; font-weight:700; }
        #alertBanner { border-bottom:2px solid rgba(0,0,0,0.08); }
        #bannerLabel { color:#ffffff; font-weight:700; font-size:14px; }
        #bannerAck { background:rgba(255,255,255,0.25); border:1px solid rgba(255,255,255,0.6); color:#ffffff; }
        #bannerAck:hover { background:rgba(255,255,255,0.4); }
        #chipButton { background:#eef2f4; color:#0d9488; border:1px solid #dbe4e2; padding:7px 12px; border-radius:16px; font-weight:500; font-size:12px; }
        #chipButton:hover { background:#e2f3f0; }
        #chatHeader { background:#ffffff; border:1px solid #e3e8ee; border-radius:14px; }
        #chatAvatar { background:#0d9488; color:#ffffff; border-radius:20px; font-size:18px; }
        #sendButton { background:#0d9488; border-radius:22px; font-size:16px; padding:0; }
        #sendButton:hover { background:#0b7d72; }
        QPushButton { background:#0d9488; color:#ffffff; border:0; padding:10px 15px; border-radius:8px; font-weight:600; }
        QPushButton:hover { background:#0b7d72; }
        QPushButton:disabled { background:#e2e8f0; color:#94a3b8; }
        QLineEdit, QTextEdit { background:#ffffff; color:#1f2937; border:1px solid #d8dee5; border-radius:8px; padding:9px; selection-background-color:#0d9488; selection-color:#ffffff; }
        QTableWidget { background:#ffffff; color:#1f2937; gridline-color:#e3e8ee; border:1px solid #e3e8ee; alternate-background-color:#f6f8fa; }
        QHeaderView::section { background:#eef2f4; color:#475569; padding:8px; border:0; font-weight:600; }
        QCheckBox { spacing:8px; }
        QScrollBar:vertical { background:#f6f8fa; width:10px; } QScrollBar::handle:vertical { background:#cbd5e1; border-radius:5px; }
    """)
    win = CyberGuard(); win.show(); sys.exit(app.exec())

if __name__ == "__main__": main()
