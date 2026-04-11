"""
ThreatMindDesktop.py
--------------------
ThreatMind Security — Full desktop AV application for Windows.
Kaspersky-style full window UI with dark theme.

Pages:
  - Dashboard   : Protection status, recent alerts, quick stats
  - Scan        : Quick / Full / Custom scan with hash-based detection
  - Realtime    : Watchdog folder monitoring (FIM-style)
  - Threats     : Quarantine / Deleted / Ignored log with undo
  - Settings    : Wazuh connection, scan paths, VT API key

Detection engines (works standalone, enhanced with Wazuh if available):
  - Bloom filter signatures from ThreatMind EC2 (MD5 / SHA1 / SHA256)
  - VirusTotal API (optional, requires API key)
  - Watchdog real-time folder monitoring
  - Wazuh alert polling (auto-detected, optional)

Dependencies:
    pip install requests urllib3 watchdog pillow

Build to EXE:
    pyinstaller ThreatMindWindowsAV.spec
"""

import os
import sys
import time
import json
import hashlib
import shutil
import struct
import logging
import threading
import subprocess
import webbrowser
import configparser
import urllib.request
from datetime import datetime
from pathlib import Path

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import tkinter.font as tkfont

try:
    from PIL import Image, ImageTk
    PIL_OK = True
except ImportError:
    PIL_OK = False

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_OK = True
except ImportError:
    WATCHDOG_OK = False

# ─── Config ────────────────────────────────────────────────────────────────────
APP_NAME             = "ThreatMind"
VERSION              = "1.0"
BASE_DIR             = r"C:\ThreatMind"
LOG_FILE             = os.path.join(BASE_DIR, "desktop.log")
QUARANTINE_DIR       = os.path.join(BASE_DIR, "Quarantine")
DELETED_DIR          = os.path.join(BASE_DIR, "Deleted")
IGNORED_DIR          = os.path.join(BASE_DIR, "Ignored")
MANIFEST_FILE        = os.path.join(BASE_DIR, "manifest.json")
DB_DIR               = os.path.join(BASE_DIR, "signatures")
SETTINGS_FILE        = os.path.join(BASE_DIR, "settings.json")

SIG_SERVER           = "http://65.0.90.54/signatures/"
SIG_FILES            = ["hypatia-md5-bloom.bin", "hypatia-sha1-bloom.bin", "hypatia-sha256-bloom.bin"]

WAZUH_IP             = "65.0.90.54"
WAZUH_API_PORT       = 55000
WAZUH_USER           = "wazuh"
WAZUH_PASS           = "ThreatMind2026!"

# ─── Colors ────────────────────────────────────────────────────────────────────
BG_DARK       = "#f0f4f8"
BG_CARD       = "#ffffff"
BG_SIDEBAR    = "#ffffff"
BG_HOVER      = "#f0f4f8"
ACCENT        = "#0066cc"
ACCENT2       = "#0052a3"
SUCCESS       = "#00875a"
WARNING       = "#b86800"
DANGER        = "#cc1f3a"
TEXT_PRIMARY  = "#0d1117"
TEXT_MUTED    = "#5a6a7a"
TEXT_DIM      = "#8a9baa"
BORDER        = "#c8d4de"

# ─── Logging ───────────────────────────────────────────────────────────────────
def setup_logging():
    os.makedirs(BASE_DIR, exist_ok=True)
    logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

def log(msg):
    logging.info(msg)

# ─── Settings ──────────────────────────────────────────────────────────────────
DEFAULT_SETTINGS = {
    "vt_api_key": "",
    "wazuh_ip": WAZUH_IP,
    "wazuh_user": WAZUH_USER,
    "wazuh_pass": WAZUH_PASS,
    "realtime_paths": [r"C:\Users\Public", r"C:\Users"],
    "scan_paths": [r"C:\Users"],
    "auto_quarantine": False,
}

def load_settings():
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE) as f:
                s = json.load(f)
            for k, v in DEFAULT_SETTINGS.items():
                s.setdefault(k, v)
            return s
        except:
            pass
    return dict(DEFAULT_SETTINGS)

def save_settings(s):
    with open(SETTINGS_FILE, "w") as f:
        json.dump(s, f, indent=2)

# ─── Manifest ──────────────────────────────────────────────────────────────────
def load_manifest():
    if os.path.exists(MANIFEST_FILE):
        try:
            with open(MANIFEST_FILE) as f:
                return json.load(f)
        except:
            pass
    return []

def save_manifest(entries):
    with open(MANIFEST_FILE, "w") as f:
        json.dump(entries, f, indent=2)

def add_manifest(original, action, new_path):
    entries = load_manifest()
    entries.append({
        "timestamp": datetime.now().isoformat(),
        "original":  original,
        "action":    action,
        "new_path":  new_path,
        "filename":  os.path.basename(original),
    })
    save_manifest(entries)

# ─── Hash helpers ───────────────────────────────────────────────────────────────
def file_hashes(path):
    md5  = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
        return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()
    except:
        return None, None, None

# ─── Bloom filter (minimal reader, no pybloom dependency) ──────────────────────
class SimpleBloom:
    """Minimal bloom filter reader compatible with Hypatia .bin files."""
    def __init__(self, path):
        self.bitarray = None
        self.m = 0
        self.k = 0
        self._load(path)

    def _load(self, path):
        try:
            with open(path, "rb") as f:
                data = f.read()
            if len(data) < 12:
                return
            self.m = struct.unpack_from(">Q", data, 0)[0]
            self.k = struct.unpack_from(">I", data, 8)[0]
            self.bitarray = bytearray(data[12:])
        except Exception as e:
            log(f"Bloom load error: {e}")

    def _get_bit(self, idx):
        byte_idx = idx // 8
        bit_idx  = idx % 8
        if byte_idx >= len(self.bitarray):
            return False
        return bool(self.bitarray[byte_idx] & (1 << bit_idx))

    def check(self, value: str) -> bool:
        if self.bitarray is None or self.m == 0:
            return False
        h1 = int(hashlib.md5(value.encode()).hexdigest(), 16)
        h2 = int(hashlib.sha1(value.encode()).hexdigest(), 16)
        for i in range(self.k):
            idx = (h1 + i * h2) % self.m
            if not self._get_bit(idx):
                return False
        return True

    def ready(self):
        return self.bitarray is not None


class SignatureDB:
    def __init__(self):
        self.blooms = {}
        self.loaded = False

    def load(self, db_dir):
        count = 0
        for fname in SIG_FILES:
            path = os.path.join(db_dir, fname)
            if os.path.exists(path):
                key = fname.replace("hypatia-", "").replace("-bloom.bin", "")
                self.blooms[key] = SimpleBloom(path)
                if self.blooms[key].ready():
                    count += 1
                    log(f"Loaded bloom filter: {fname}")
        self.loaded = count > 0
        return count

    def check(self, md5, sha1, sha256):
        if not self.loaded:
            return False
        checks = [
            ("md5",    md5),
            ("sha1",   sha1),
            ("sha256", sha256),
        ]
        for key, val in checks:
            if key in self.blooms and val and self.blooms[key].check(val):
                return True
        return False

sig_db = SignatureDB()

# ─── Wazuh API ─────────────────────────────────────────────────────────────────
class WazuhClient:
    def __init__(self):
        self.token      = None
        self.token_time = None
        self.connected  = False
        self.settings   = load_settings()

    def refresh(self):
        self.settings = load_settings()

    def _expired(self):
        if not self.token or not self.token_time:
            return True
        return (datetime.now() - self.token_time).total_seconds() > 1500

    def connect(self):
        if not REQUESTS_OK:
            return False
        self.refresh()
        ip   = self.settings.get("wazuh_ip", WAZUH_IP)
        user = self.settings.get("wazuh_user", WAZUH_USER)
        pw   = self.settings.get("wazuh_pass", WAZUH_PASS)
        try:
            r = requests.get(
                f"https://{ip}:{WAZUH_API_PORT}/security/user/authenticate?raw=true",
                auth=(user, pw), verify=False, timeout=8
            )
            if r.status_code == 200:
                self.token      = r.text.strip()
                self.token_time = datetime.now()
                self.connected  = True
                log("Wazuh connected")
                return True
        except:
            pass
        self.connected = False
        return False

    def get_token(self):
        if self._expired():
            self.connect()
        return self.token

    def get_alerts(self, limit=20):
        t = self.get_token()
        if not t:
            return []
        ip = self.settings.get("wazuh_ip", WAZUH_IP)
        try:
            headers = {"Authorization": f"Bearer {t}"}
            r = requests.get(
                f"https://{ip}:{WAZUH_API_PORT}/manager/logs",
                headers=headers, verify=False, timeout=8,
                params={"limit": limit, "sort": "-timestamp", "level": "warning"}
            )
            if r.status_code == 200:
                return r.json().get("data", {}).get("affected_items", [])
        except:
            pass
        return []

    def get_agent_summary(self):
        t = self.get_token()
        if not t:
            return {}
        ip = self.settings.get("wazuh_ip", WAZUH_IP)
        try:
            headers = {"Authorization": f"Bearer {t}"}
            r = requests.get(
                f"https://{ip}:{WAZUH_API_PORT}/agents/summary/status",
                headers=headers, verify=False, timeout=8
            )
            if r.status_code == 200:
                return r.json().get("data", {})
        except:
            pass
        return {}

wazuh = WazuhClient()

# ─── VT check ──────────────────────────────────────────────────────────────────
def vt_check(sha256, api_key):
    if not api_key or not REQUESTS_OK:
        return None
    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": api_key}, timeout=10
        )
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0)
            total     = sum(stats.values())
            return malicious, total
    except:
        pass
    return None

# ─── File actions ───────────────────────────────────────────────────────────────
def quarantine_file(path):
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    dest = os.path.join(QUARANTINE_DIR, os.path.basename(path))
    try:
        shutil.move(path, dest)
        add_manifest(path, "quarantine", dest)
        return True, dest
    except Exception as e:
        return False, str(e)

def delete_file(path):
    os.makedirs(DELETED_DIR, exist_ok=True)
    dest = os.path.join(DELETED_DIR, os.path.basename(path))
    try:
        shutil.move(path, dest)
        add_manifest(path, "delete", dest)
        return True, dest
    except Exception as e:
        return False, str(e)

def ignore_file(path):
    add_manifest(path, "ignore", path)
    return True

def undo_last():
    entries = load_manifest()
    if not entries:
        return False, "Nothing to undo"
    last = entries[-1]
    src  = last.get("new_path")
    dst  = last.get("original")
    try:
        if src and os.path.exists(src) and last["action"] != "ignore":
            shutil.move(src, dst)
        entries.pop()
        save_manifest(entries)
        return True, os.path.basename(dst)
    except Exception as e:
        return False, str(e)

# ─── Download signatures ────────────────────────────────────────────────────────
def download_signatures(progress_cb=None):
    os.makedirs(DB_DIR, exist_ok=True)
    for i, fname in enumerate(SIG_FILES):
        url  = SIG_SERVER + fname
        dest = os.path.join(DB_DIR, fname)
        if progress_cb:
            progress_cb(f"Downloading {fname}...", i / len(SIG_FILES))
        try:
            urllib.request.urlretrieve(url, dest)
            log(f"Downloaded {fname}")
        except Exception as e:
            log(f"Download failed {fname}: {e}")
    if progress_cb:
        progress_cb("Loading signatures...", 0.9)
    count = sig_db.load(DB_DIR)
    if progress_cb:
        progress_cb("Done", 1.0)
    return count

# ─── UI Helpers ────────────────────────────────────────────────────────────────
def styled_button(parent, text, cmd, color=ACCENT2, fg="white", width=None):
    kw = dict(bg=color, fg=fg, font=("Consolas", 10, "bold"),
              relief="flat", cursor="hand2", activebackground=color,
              activeforeground=fg, bd=0, padx=16, pady=8, command=cmd)
    if width:
        kw["width"] = width
    btn = tk.Button(parent, text=text, **kw)
    btn.bind("<Enter>", lambda e: btn.config(bg=ACCENT))
    btn.bind("<Leave>", lambda e: btn.config(bg=color))
    return btn

def card(parent, **kw):
    kw.setdefault("bg", BG_CARD)
    kw.setdefault("relief", "flat")
    kw.setdefault("bd", 0)
    f = tk.Frame(parent, **kw)
    return f

def label(parent, text, size=10, bold=False, color=TEXT_PRIMARY, **kw):
    font = ("Consolas", size, "bold" if bold else "normal")
    return tk.Label(parent, text=text, font=font, fg=color, bg=kw.pop("bg", BG_CARD), **kw)

# ═══════════════════════════════════════════════════════════════════════════════
# MAIN APP
# ═══════════════════════════════════════════════════════════════════════════════

class ThreatMindApp:
    def __init__(self, root):
        self.root     = root
        self.settings = load_settings()
        self.threats  = []
        self.scanning = False
        self.realtime_observer = None
        self.wazuh_connected   = False
        self.logo_img          = None
        self.current_page      = "dashboard"

        self._load_logo()
        self._setup_window()
        self._build_layout()
        self._show_page("dashboard")
        self._start_background()

    # ── Logo ───────────────────────────────────────────────────────────────────
    def _load_logo(self):
        if not PIL_OK:
            return
        candidates = [
            os.path.join(getattr(sys, '_MEIPASS', ''), 'favicon.ico'),
            os.path.join(os.path.dirname(sys.executable), 'favicon.ico'),
            os.path.join(os.path.dirname(os.path.abspath(__file__)), 'favicon.ico'),
            'favicon.ico',
        ]
        for path in candidates:
            if os.path.exists(path):
                try:
                    img = Image.open(path).resize((28, 28), Image.LANCZOS)
                    self.logo_img = ImageTk.PhotoImage(img)
                    log(f"Logo loaded: {path}")
                    return
                except Exception as e:
                    log(f"Logo load failed {path}: {e}")

    # ── Window ─────────────────────────────────────────────────────────────────
    def _setup_window(self):
        self.root.title(f"{APP_NAME} Security")
        self.root.geometry("1100x680")
        self.root.minsize(900, 600)
        self.root.configure(bg=BG_DARK)
        self.root.resizable(True, True)
        for candidate in [
            os.path.join(getattr(sys, '_MEIPASS', ''), 'favicon.ico'),
            os.path.join(os.path.dirname(sys.executable), 'favicon.ico'),
            'favicon.ico',
        ]:
            if os.path.exists(candidate):
                try:
                    self.root.iconbitmap(candidate)
                    break
                except:
                    pass

    # ── Layout ─────────────────────────────────────────────────────────────────
    def _build_layout(self):
        self._build_titlebar()
        body = tk.Frame(self.root, bg=BG_DARK)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        self.content = tk.Frame(body, bg=BG_DARK)
        self.content.pack(side="left", fill="both", expand=True, padx=0, pady=0)
        self._build_statusbar()

    def _build_titlebar(self):
        bar = tk.Frame(self.root, bg=BG_SIDEBAR, height=52)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        logo_frame = tk.Frame(bar, bg=BG_SIDEBAR)
        logo_frame.pack(side="left", padx=20, pady=10)

        # Use actual logo if loaded, else emoji fallback
        if self.logo_img:
            tk.Label(logo_frame, image=self.logo_img, bg=BG_SIDEBAR).pack(side="left")
        else:
            tk.Label(logo_frame, text="🛡", font=("Segoe UI Emoji", 20),
                     fg=ACCENT, bg=BG_SIDEBAR).pack(side="left")

        tk.Label(logo_frame, text=f" {APP_NAME.upper()}", font=("Consolas", 15, "bold"),
                 fg=TEXT_PRIMARY, bg=BG_SIDEBAR).pack(side="left")
        tk.Label(logo_frame, text=f" SECURITY v{VERSION}", font=("Consolas", 9),
                 fg=TEXT_MUTED, bg=BG_SIDEBAR).pack(side="left", padx=(4, 0))

        self.status_pill = tk.Label(bar, text="● PROTECTED", font=("Consolas", 9, "bold"),
                                    fg=SUCCESS, bg=BG_SIDEBAR)
        self.status_pill.pack(side="right", padx=20)

    def _build_sidebar(self, parent):
        sb = tk.Frame(parent, bg=BG_SIDEBAR, width=200)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)

        tk.Frame(sb, bg=BORDER, width=1).pack(side="right", fill="y")

        pages = [
            ("⬡  DASHBOARD",  "dashboard"),
            ("◈  SCAN",       "scan"),
            ("◉  REALTIME",   "realtime"),
            ("☣  THREATS",    "threats"),
            ("⚙  SETTINGS",   "settings"),
        ]

        tk.Frame(sb, bg=BG_SIDEBAR, height=20).pack()

        self.nav_buttons = {}
        for label_text, page_id in pages:
            btn = tk.Button(
                sb, text=label_text,
                font=("Consolas", 10, "bold"),
                fg=TEXT_MUTED, bg=BG_SIDEBAR,
                relief="flat", bd=0, anchor="w",
                padx=24, pady=12, cursor="hand2",
                activebackground=BG_HOVER,
                activeforeground=TEXT_PRIMARY,
                command=lambda p=page_id: self._show_page(p)
            )
            btn.pack(fill="x")
            btn.bind("<Enter>", lambda e, b=btn: b.config(bg=BG_HOVER, fg=TEXT_PRIMARY))
            btn.bind("<Leave>", lambda e, b=btn, p=page_id: self._nav_leave(b, p))
            self.nav_buttons[page_id] = btn

        tk.Frame(sb, bg=BG_SIDEBAR).pack(fill="y", expand=True)
        self.wazuh_label = tk.Label(sb, text="◌ ThreatMind Live: Checking...",
                                    font=("Consolas", 8), fg=TEXT_MUTED, bg=BG_SIDEBAR)
        self.wazuh_label.pack(pady=(0, 20))

    def _nav_leave(self, btn, page_id):
        if self.current_page == page_id:
            btn.config(bg=BG_HOVER, fg=ACCENT)
        else:
            btn.config(bg=BG_SIDEBAR, fg=TEXT_MUTED)

    def _build_statusbar(self):
        bar = tk.Frame(self.root, bg=BG_SIDEBAR, height=28)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        tk.Frame(bar, bg=BORDER, height=1).pack(fill="x", side="top")
        self.status_bar_var = tk.StringVar(value="Ready")
        tk.Label(bar, textvariable=self.status_bar_var, font=("Consolas", 8),
                 fg=TEXT_MUTED, bg=BG_SIDEBAR, anchor="w").pack(side="left", padx=16)
        tk.Label(bar, text=f"ThreatMind Security v{VERSION}",
                 font=("Consolas", 8), fg=TEXT_DIM, bg=BG_SIDEBAR).pack(side="right", padx=16)

    def set_status(self, msg):
        self.status_bar_var.set(msg)

    # ── Page routing ────────────────────────────────────────────────────────────
    def _show_page(self, page_id):
        self.current_page = page_id
        for widget in self.content.winfo_children():
            widget.destroy()
        for pid, btn in self.nav_buttons.items():
            if pid == page_id:
                btn.config(bg=BG_HOVER, fg=ACCENT)
            else:
                btn.config(bg=BG_SIDEBAR, fg=TEXT_MUTED)

        pages = {
            "dashboard": self._page_dashboard,
            "scan":      self._page_scan,
            "realtime":  self._page_realtime,
            "threats":   self._page_threats,
            "settings":  self._page_settings,
        }
        pages.get(page_id, self._page_dashboard)()

    # ══════════════════════════════════════════════════════════════
    # DASHBOARD PAGE
    # ══════════════════════════════════════════════════════════════
    def _page_dashboard(self):
        p = self.content
        canvas = tk.Canvas(p, bg=BG_DARK, highlightthickness=0)
        scrollbar = ttk.Scrollbar(p, orient="vertical", command=canvas.yview)
        frame = tk.Frame(canvas, bg=BG_DARK)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        win = canvas.create_window((0, 0), window=frame, anchor="nw")
        frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win, width=e.width))

        hdr = tk.Frame(frame, bg=BG_DARK)
        hdr.pack(fill="x", padx=30, pady=(30, 0))
        tk.Label(hdr, text="SECURITY DASHBOARD", font=("Consolas", 18, "bold"),
                 fg=TEXT_PRIMARY, bg=BG_DARK).pack(side="left")
        tk.Label(hdr, text=datetime.now().strftime("  %b %d, %Y  %H:%M"),
                 font=("Consolas", 10), fg=TEXT_MUTED, bg=BG_DARK).pack(side="left")

        threats_found = len([t for t in self.threats if t.get("action") not in ("ignore",)])
        banner_color  = SUCCESS if threats_found == 0 else DANGER
        banner_text   = "YOUR DEVICE IS PROTECTED" if threats_found == 0 else f"ACTION REQUIRED — {threats_found} THREAT(S) FOUND"

        banner = tk.Frame(frame, bg=banner_color, height=60)
        banner.pack(fill="x", padx=30, pady=(20, 0))
        banner.pack_propagate(False)

        tk.Label(banner, text=f"  {banner_text}", font=("Consolas", 12, "bold"),
                 fg="white", bg=banner_color).pack(side="left", padx=16)

        manifest = load_manifest()
        quarantined = len([e for e in manifest if e.get("action") == "quarantine"])
        deleted_c   = len([e for e in manifest if e.get("action") == "delete"])
        ignored_c   = len([e for e in manifest if e.get("action") == "ignore"])

        stats_row = tk.Frame(frame, bg=BG_DARK)
        stats_row.pack(fill="x", padx=30, pady=20)

        def stat_card(parent, number, label_text, color):
            c = tk.Frame(parent, bg=BG_CARD, padx=24, pady=18)
            c.pack(side="left", padx=(0, 12), ipadx=10)
            tk.Label(c, text=str(number), font=("Consolas", 28, "bold"),
                     fg=color, bg=BG_CARD).pack()
            tk.Label(c, text=label_text, font=("Consolas", 9),
                     fg=TEXT_MUTED, bg=BG_CARD).pack()

        stat_card(stats_row, len(self.threats),  "THREATS FOUND",  DANGER if self.threats else SUCCESS)
        stat_card(stats_row, quarantined,         "QUARANTINED",    WARNING)
        stat_card(stats_row, deleted_c,           "DELETED",        DANGER)
        stat_card(stats_row, ignored_c,           "IGNORED",        TEXT_MUTED)

        sig_row = tk.Frame(frame, bg=BG_DARK)
        sig_row.pack(fill="x", padx=30, pady=(0, 10))
        db_ok    = sig_db.loaded
        db_color = SUCCESS if db_ok else WARNING
        db_text  = f"Signature DB: {'Loaded ✓' if db_ok else 'Not loaded — go to Settings to download'}"
        tk.Label(sig_row, text=db_text, font=("Consolas", 9),
                 fg=db_color, bg=BG_DARK).pack(side="left")

        qa = tk.Frame(frame, bg=BG_DARK)
        qa.pack(fill="x", padx=30, pady=(10, 0))
        tk.Label(qa, text="QUICK ACTIONS", font=("Consolas", 10, "bold"),
                 fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w", pady=(0, 8))

        btn_row = tk.Frame(qa, bg=BG_DARK)
        btn_row.pack(anchor="w")
        styled_button(btn_row, "⚡ QUICK SCAN",
                      lambda: self._show_page("scan")).pack(side="left", padx=(0, 10))
        styled_button(btn_row, "☣ VIEW THREATS",
                      lambda: self._show_page("threats"), color="#4a1a2a").pack(side="left", padx=(0, 10))
        styled_button(btn_row, "↩ UNDO LAST",
                      self._undo_action, color="#1a2a1a").pack(side="left")

        tk.Frame(frame, bg=BORDER, height=1).pack(fill="x", padx=30, pady=20)
        tk.Label(frame, text="RECENT EVENTS", font=("Consolas", 10, "bold"),
                 fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w", padx=30, pady=(0, 10))

        events_frame = tk.Frame(frame, bg=BG_DARK)
        events_frame.pack(fill="x", padx=30)

        recent = list(reversed(manifest[-8:]))
        if not recent:
            tk.Label(events_frame, text="No events recorded yet.",
                     font=("Consolas", 9), fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w")
        else:
            for entry in recent:
                row     = tk.Frame(events_frame, bg=BG_CARD, pady=8, padx=12)
                row.pack(fill="x", pady=2)
                action  = entry.get("action", "")
                fname   = entry.get("filename", "unknown")
                ts      = entry.get("timestamp", "")[:16].replace("T", " ")
                color   = {"quarantine": WARNING, "delete": DANGER, "ignore": TEXT_MUTED}.get(action, TEXT_PRIMARY)
                icon    = {"quarantine": "⚠", "delete": "✕", "ignore": "○"}.get(action, "●")
                tk.Label(row, text=f"{icon}  {fname}", font=("Consolas", 9, "bold"),
                         fg=color, bg=BG_CARD, width=40, anchor="w").pack(side="left")
                tk.Label(row, text=action.upper(), font=("Consolas", 8),
                         fg=color, bg=BG_CARD, width=12).pack(side="left")
                tk.Label(row, text=ts, font=("Consolas", 8),
                         fg=TEXT_MUTED, bg=BG_CARD).pack(side="right")

        tk.Frame(frame, bg=BG_DARK, height=30).pack()

    # ══════════════════════════════════════════════════════════════
    # SCAN PAGE
    # ══════════════════════════════════════════════════════════════
    def _page_scan(self):
        p = self.content
        tk.Label(p, text="FILE SCANNER", font=("Consolas", 18, "bold"),
                 fg=TEXT_PRIMARY, bg=BG_DARK).pack(anchor="w", padx=30, pady=(30, 0))
        tk.Label(p, text="Hash-based detection using ThreatMind signatures + VirusTotal",
                 font=("Consolas", 9), fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w", padx=30, pady=(2, 20))

        scan_type_frame = tk.Frame(p, bg=BG_DARK)
        scan_type_frame.pack(fill="x", padx=30, pady=(0, 16))
        self.scan_type = tk.StringVar(value="quick")

        for val, text, desc in [
            ("quick",  "⚡ QUICK SCAN",  "Downloads + Desktop + Temp folders"),
            ("full",   "◎ FULL SCAN",   "All user folders (slower)"),
            ("custom", "⊞ CUSTOM SCAN", "Choose your own folder"),
        ]:
            f = tk.Frame(scan_type_frame, bg=BG_CARD, padx=16, pady=12)
            f.pack(side="left", padx=(0, 10))
            rb = tk.Radiobutton(f, text=text, variable=self.scan_type, value=val,
                                font=("Consolas", 10, "bold"), fg=TEXT_PRIMARY, bg=BG_CARD,
                                selectcolor=BG_DARK, activebackground=BG_CARD,
                                activeforeground=ACCENT, cursor="hand2")
            rb.pack(anchor="w")
            tk.Label(f, text=desc, font=("Consolas", 8), fg=TEXT_MUTED, bg=BG_CARD).pack(anchor="w")

        prog_frame = tk.Frame(p, bg=BG_CARD, padx=20, pady=16)
        prog_frame.pack(fill="x", padx=30, pady=(0, 16))

        self.scan_status_var = tk.StringVar(value="Ready to scan")
        tk.Label(prog_frame, textvariable=self.scan_status_var,
                 font=("Consolas", 9), fg=TEXT_PRIMARY, bg=BG_CARD).pack(anchor="w")

        self.scan_progress = ttk.Progressbar(prog_frame, mode="determinate", length=600)
        self.scan_progress.pack(fill="x", pady=(8, 0))

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TProgressbar", troughcolor=BG_DARK, background=ACCENT, thickness=6)

        self.scan_stats_var = tk.StringVar(value="")
        tk.Label(prog_frame, textvariable=self.scan_stats_var,
                 font=("Consolas", 8), fg=TEXT_MUTED, bg=BG_CARD).pack(anchor="w", pady=(4, 0))

        btn_row = tk.Frame(p, bg=BG_DARK)
        btn_row.pack(anchor="w", padx=30, pady=(0, 16))
        self.scan_btn = styled_button(btn_row, "▶  START SCAN", self._start_scan)
        self.scan_btn.pack(side="left", padx=(0, 10))
        styled_button(btn_row, "■  STOP", self._stop_scan, color="#2a1a1a").pack(side="left")

        tk.Frame(p, bg=BORDER, height=1).pack(fill="x", padx=30, pady=8)
        tk.Label(p, text="SCAN RESULTS", font=("Consolas", 10, "bold"),
                 fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w", padx=30, pady=(0, 8))

        results_frame = tk.Frame(p, bg=BG_DARK)
        results_frame.pack(fill="both", expand=True, padx=30)

        cols = ("File", "Threat", "Size", "Action")
        self.scan_tree = ttk.Treeview(results_frame, columns=cols, show="headings", height=10)
        style.configure("Treeview", background=BG_CARD, foreground=TEXT_PRIMARY,
                        fieldbackground=BG_CARD, rowheight=26)
        style.configure("Treeview.Heading", background=BG_SIDEBAR, foreground=TEXT_MUTED,
                        font=("Consolas", 9, "bold"))
        style.map("Treeview", background=[("selected", ACCENT2)])

        for col, w in zip(cols, [400, 160, 80, 100]):
            self.scan_tree.heading(col, text=col)
            self.scan_tree.column(col, width=w)

        vsb = ttk.Scrollbar(results_frame, orient="vertical", command=self.scan_tree.yview)
        self.scan_tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self.scan_tree.pack(fill="both", expand=True)

        self.scan_ctx = tk.Menu(self.root, tearoff=0, bg=BG_CARD, fg=TEXT_PRIMARY,
                                activebackground=ACCENT2, activeforeground="white")
        self.scan_ctx.add_command(label="⚠  Quarantine", command=lambda: self._scan_action("quarantine"))
        self.scan_ctx.add_command(label="✕  Delete",     command=lambda: self._scan_action("delete"))
        self.scan_ctx.add_command(label="○  Ignore",     command=lambda: self._scan_action("ignore"))
        self.scan_tree.bind("<Button-3>", lambda e: self._show_scan_ctx(e))

    def _show_scan_ctx(self, event):
        row = self.scan_tree.identify_row(event.y)
        if row:
            self.scan_tree.selection_set(row)
            self.scan_ctx.post(event.x_root, event.y_root)

    def _scan_action(self, action):
        sel = self.scan_tree.selection()
        if not sel:
            return
        values = self.scan_tree.item(sel[0])["values"]
        path   = values[0]
        if action == "quarantine":
            ok, _ = quarantine_file(path)
        elif action == "delete":
            ok, _ = delete_file(path)
        elif action == "ignore":
            ok = ignore_file(path)
            ok = True
        if ok:
            self.scan_tree.item(sel[0], values=(values[0], values[1], values[2], action.upper()))

    def _get_scan_paths(self):
        stype = self.scan_type.get()
        if stype == "quick":
            home = os.path.expanduser("~")
            return [
                os.path.join(home, "Downloads"),
                os.path.join(home, "Desktop"),
                os.environ.get("TEMP", r"C:\Windows\Temp"),
            ]
        elif stype == "full":
            return [os.path.expanduser("~")]
        else:
            path = filedialog.askdirectory(title="Choose folder to scan")
            return [path] if path else []

    def _start_scan(self):
        if self.scanning:
            return
        if not sig_db.loaded:
            messagebox.showwarning("No Signatures",
                "Signature database not loaded.\nGo to Settings → Download Signatures first.")
            return
        paths = self._get_scan_paths()
        if not paths:
            return
        self.scanning = True
        self.scan_btn.config(state="disabled")
        for item in self.scan_tree.get_children():
            self.scan_tree.delete(item)
        self.threats.clear()
        threading.Thread(target=self._run_scan, args=(paths,), daemon=True).start()

    def _stop_scan(self):
        self.scanning = False

    def _run_scan(self, paths):
        settings = load_settings()
        vt_key   = settings.get("vt_api_key", "")
        scanned  = 0
        found    = 0

        all_files = []
        for base in paths:
            if os.path.isdir(base):
                for root, dirs, files in os.walk(base):
                    dirs[:] = [d for d in dirs if d not in
                                ("Windows", "System32", "SysWOW64", "$Recycle.Bin", "ThreatMind")]
                    for f in files:
                        all_files.append(os.path.join(root, f))
            elif os.path.isfile(base):
                all_files.append(base)

        total = len(all_files) or 1

        for i, fpath in enumerate(all_files):
            if not self.scanning:
                break
            try:
                size = os.path.getsize(fpath)
                if size == 0 or size > 500 * 1024 * 1024:
                    continue
                md5, sha1, sha256 = file_hashes(fpath)
                scanned += 1
                pct = int((i / total) * 100)

                self.root.after(0, lambda f=fpath, pct=pct: (
                    self.scan_status_var.set(f"Scanning: {os.path.basename(f)}"),
                    self.scan_progress.configure(value=pct),
                    self.scan_stats_var.set(f"Scanned: {scanned}  Threats: {found}  Total: {total}"),
                ))

                detected = sig_db.check(md5, sha1, sha256)
                vt_result = None
                if not detected and vt_key and sha256:
                    vt_result = vt_check(sha256, vt_key)
                    if vt_result and vt_result[0] > 2:
                        detected = True

                if detected:
                    found += 1
                    threat_label = "Malware (Signature)"
                    if vt_result:
                        threat_label = f"Malware ({vt_result[0]}/{vt_result[1]} VT)"
                    size_str = f"{size // 1024}KB"
                    t = {"path": fpath, "threat": threat_label, "size": size_str, "action": "pending"}
                    self.threats.append(t)
                    action = "PENDING"
                    if load_settings().get("auto_quarantine"):
                        quarantine_file(fpath)
                        action = "QUARANTINED"
                        t["action"] = "quarantine"
                    self.root.after(0, lambda fp=fpath, tl=threat_label, ss=size_str, a=action:
                        self.scan_tree.insert("", "end", values=(fp, tl, ss, a),
                                             tags=("threat",)))

            except Exception:
                pass

        self.root.after(0, lambda: (
            self.scan_status_var.set(f"Scan complete — {found} threat(s) found in {scanned} files"),
            self.scan_progress.configure(value=100),
            self.scan_btn.config(state="normal"),
        ))
        self.scanning = False
        self.scan_tree.tag_configure("threat", foreground=DANGER)

    # ══════════════════════════════════════════════════════════════
    # REALTIME PAGE
    # ══════════════════════════════════════════════════════════════
    def _page_realtime(self):
        p = self.content
        tk.Label(p, text="REALTIME PROTECTION", font=("Consolas", 18, "bold"),
                 fg=TEXT_PRIMARY, bg=BG_DARK).pack(anchor="w", padx=30, pady=(30, 0))
        tk.Label(p, text="Watchdog-based folder monitoring — detects new/modified files in realtime",
                 font=("Consolas", 9), fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w", padx=30, pady=(2, 20))

        if not WATCHDOG_OK:
            tk.Label(p, text="⚠  watchdog library not installed.\nRun: pip install watchdog",
                     font=("Consolas", 11), fg=WARNING, bg=BG_DARK).pack(padx=30, pady=30)
            return

        status_frame = tk.Frame(p, bg=BG_CARD, padx=20, pady=16)
        status_frame.pack(fill="x", padx=30, pady=(0, 16))

        self.rt_status_var = tk.StringVar(
            value="● ACTIVE" if self.realtime_observer else "○ INACTIVE"
        )
        self.rt_status_color = SUCCESS if self.realtime_observer else TEXT_MUTED

        self.rt_status_label = tk.Label(status_frame, textvariable=self.rt_status_var,
                                        font=("Consolas", 12, "bold"),
                                        fg=self.rt_status_color, bg=BG_CARD)
        self.rt_status_label.pack(side="left")

        btn_row = tk.Frame(p, bg=BG_DARK)
        btn_row.pack(anchor="w", padx=30, pady=(0, 16))
        styled_button(btn_row, "▶  START MONITORING", self._start_realtime).pack(side="left", padx=(0, 10))
        styled_button(btn_row, "■  STOP",             self._stop_realtime, color="#2a1a1a").pack(side="left")

        tk.Label(p, text="MONITORED PATHS", font=("Consolas", 10, "bold"),
                 fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w", padx=30, pady=(8, 4))

        settings = load_settings()
        for path in settings.get("realtime_paths", []):
            row = tk.Frame(p, bg=BG_CARD, padx=16, pady=10)
            row.pack(fill="x", padx=30, pady=2)
            tk.Label(row, text=f"◎  {path}", font=("Consolas", 9),
                     fg=TEXT_PRIMARY, bg=BG_CARD).pack(side="left")

        tk.Frame(p, bg=BORDER, height=1).pack(fill="x", padx=30, pady=12)
        tk.Label(p, text="REALTIME EVENTS", font=("Consolas", 10, "bold"),
                 fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w", padx=30, pady=(0, 8))

        self.rt_log = tk.Text(p, bg=BG_CARD, fg=TEXT_PRIMARY, font=("Consolas", 9),
                              relief="flat", height=14, state="disabled",
                              insertbackground=ACCENT)
        self.rt_log.pack(fill="both", expand=True, padx=30, pady=(0, 20))
        self._rt_log("Realtime monitor ready. Press START to begin.")

    def _rt_log(self, msg):
        try:
            self.rt_log.config(state="normal")
            self.rt_log.insert("end", f"[{datetime.now().strftime('%H:%M:%S')}]  {msg}\n")
            self.rt_log.see("end")
            self.rt_log.config(state="disabled")
        except:
            pass

    def _start_realtime(self):
        if self.realtime_observer:
            return
        if not sig_db.loaded:
            messagebox.showwarning("No Signatures",
                "Load signature DB first via Settings → Download Signatures.")
            return
        settings = load_settings()
        paths    = settings.get("realtime_paths", [])
        app_ref  = self

        class Handler(FileSystemEventHandler):
            def on_created(self, event):
                if event.is_directory:
                    return
                app_ref._check_realtime_file(event.src_path)

            def on_modified(self, event):
                if event.is_directory:
                    return
                app_ref._check_realtime_file(event.src_path)

        self.realtime_observer = Observer()
        for path in paths:
            if os.path.isdir(path):
                self.realtime_observer.schedule(Handler(), path, recursive=True)
                self._rt_log(f"Watching: {path}")
        self.realtime_observer.start()
        try:
            self.rt_status_var.set("● ACTIVE")
            self.rt_status_label.config(fg=SUCCESS)
        except:
            pass
        self._rt_log("Realtime protection STARTED")

    def _stop_realtime(self):
        if self.realtime_observer:
            self.realtime_observer.stop()
            self.realtime_observer.join()
            self.realtime_observer = None
        try:
            self.rt_status_var.set("○ INACTIVE")
            self.rt_status_label.config(fg=TEXT_MUTED)
        except:
            pass
        self._rt_log("Realtime protection STOPPED")

    def _check_realtime_file(self, path):
        try:
            time.sleep(0.5)
            if not os.path.exists(path):
                return
            size = os.path.getsize(path)
            if size == 0 or size > 200 * 1024 * 1024:
                return
            md5, sha1, sha256 = file_hashes(path)
            detected = sig_db.check(md5, sha1, sha256)
            if detected:
                fname = os.path.basename(path)
                self.root.after(0, lambda: self._rt_log(f"⚠  THREAT DETECTED: {fname}"))
                self.root.after(0, lambda: self._rt_log(f"   Path: {path}"))
                if load_settings().get("auto_quarantine"):
                    quarantine_file(path)
                    self.root.after(0, lambda: self._rt_log(f"   → Auto-quarantined"))
                else:
                    self.root.after(0, lambda: self._rt_log(f"   → Right-click in Threats to take action"))
                self.threats.append({"path": path, "threat": "Malware (Realtime)", "action": "pending"})
            else:
                fname = os.path.basename(path)
                self.root.after(0, lambda: self._rt_log(f"✓  Clean: {fname}"))
        except:
            pass

    # ══════════════════════════════════════════════════════════════
    # THREATS PAGE
    # ══════════════════════════════════════════════════════════════
    def _page_threats(self):
        p = self.content
        tk.Label(p, text="THREAT MANAGEMENT", font=("Consolas", 18, "bold"),
                 fg=TEXT_PRIMARY, bg=BG_DARK).pack(anchor="w", padx=30, pady=(30, 0))
        tk.Label(p, text="Manage quarantined, deleted, and ignored files",
                 font=("Consolas", 9), fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w", padx=30, pady=(2, 16))

        tab_frame = tk.Frame(p, bg=BG_DARK)
        tab_frame.pack(fill="x", padx=30, pady=(0, 12))

        self.threats_tab = tk.StringVar(value="quarantine")
        for val, text in [("quarantine", "⚠  QUARANTINE"), ("deleted", "✕  DELETED"), ("ignored", "○  IGNORED")]:
            btn = tk.Button(tab_frame, text=text, font=("Consolas", 9, "bold"),
                            fg=TEXT_MUTED, bg=BG_SIDEBAR, relief="flat", padx=16, pady=8,
                            cursor="hand2", command=lambda v=val: self._load_threats_tab(v))
            btn.pack(side="left", padx=(0, 4))

        self.threats_frame = tk.Frame(p, bg=BG_DARK)
        self.threats_frame.pack(fill="both", expand=True, padx=30)
        self._load_threats_tab("quarantine")

        btn_row = tk.Frame(p, bg=BG_DARK)
        btn_row.pack(anchor="w", padx=30, pady=10)
        styled_button(btn_row, "↩  UNDO LAST ACTION", self._undo_action, color="#1a2a1a").pack(side="left")
        styled_button(btn_row, "⊞  OPEN FOLDER",
                      lambda: subprocess.Popen(f'explorer "{BASE_DIR}"'),
                      color=BG_SIDEBAR).pack(side="left", padx=(10, 0))

    def _load_threats_tab(self, tab):
        for w in self.threats_frame.winfo_children():
            w.destroy()
        manifest = load_manifest()
        entries  = [e for e in manifest if e.get("action") == tab]

        if not entries:
            tk.Label(self.threats_frame, text=f"No {tab} entries.",
                     font=("Consolas", 10), fg=TEXT_MUTED, bg=BG_DARK).pack(pady=30)
            return

        cols = ("Filename", "Original Path", "Date")
        tree = ttk.Treeview(self.threats_frame, columns=cols, show="headings", height=16)
        for col, w in zip(cols, [220, 420, 140]):
            tree.heading(col, text=col)
            tree.column(col, width=w)
        for entry in reversed(entries):
            ts = entry.get("timestamp", "")[:16].replace("T", " ")
            tree.insert("", "end", values=(entry.get("filename",""), entry.get("original",""), ts))
        vsb = ttk.Scrollbar(self.threats_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)

    def _undo_action(self):
        ok, msg = undo_last()
        if ok:
            messagebox.showinfo("Undone", f"Restored: {msg}")
        else:
            messagebox.showwarning("Undo Failed", msg)

    # ══════════════════════════════════════════════════════════════
    # SETTINGS PAGE
    # ══════════════════════════════════════════════════════════════
    def _page_settings(self):
        p = self.content
        canvas = tk.Canvas(p, bg=BG_DARK, highlightthickness=0)
        scrollbar = ttk.Scrollbar(p, orient="vertical", command=canvas.yview)
        frame = tk.Frame(canvas, bg=BG_DARK)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        win = canvas.create_window((0, 0), window=frame, anchor="nw")
        frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win, width=e.width))

        settings = load_settings()

        tk.Label(frame, text="SETTINGS", font=("Consolas", 18, "bold"),
                 fg=TEXT_PRIMARY, bg=BG_DARK).pack(anchor="w", padx=30, pady=(30, 20))

        def section(title):
            tk.Frame(frame, bg=BORDER, height=1).pack(fill="x", padx=30, pady=(12, 8))
            tk.Label(frame, text=title, font=("Consolas", 10, "bold"),
                     fg=ACCENT, bg=BG_DARK).pack(anchor="w", padx=30, pady=(0, 8))

        def row_entry(parent, label_text, default="", show=""):
            r = tk.Frame(parent, bg=BG_DARK)
            r.pack(fill="x", padx=30, pady=3)
            tk.Label(r, text=label_text, font=("Consolas", 9), fg=TEXT_MUTED,
                     bg=BG_DARK, width=22, anchor="w").pack(side="left")
            var = tk.StringVar(value=default)
            e = tk.Entry(r, textvariable=var, font=("Consolas", 9), bg=BG_CARD,
                         fg=TEXT_PRIMARY, insertbackground=ACCENT, relief="flat",
                         show=show, width=40)
            e.pack(side="left", ipady=6, padx=(0, 10))
            return var

        section("SIGNATURE DATABASE")
        sig_status = "Loaded ✓" if sig_db.loaded else "Not loaded"
        sig_color  = SUCCESS if sig_db.loaded else WARNING
        tk.Label(frame, text=f"Status: {sig_status}", font=("Consolas", 9),
                 fg=sig_color, bg=BG_DARK).pack(anchor="w", padx=30, pady=(0, 8))

        self.sig_progress_var = tk.StringVar(value="")
        tk.Label(frame, textvariable=self.sig_progress_var, font=("Consolas", 8),
                 fg=TEXT_MUTED, bg=BG_DARK).pack(anchor="w", padx=30)
        self.sig_progress_bar = ttk.Progressbar(frame, mode="determinate", length=400)
        self.sig_progress_bar.pack(anchor="w", padx=30, pady=(4, 8))

        styled_button(frame, "⬇  DOWNLOAD / UPDATE SIGNATURES",
                      self._download_sigs).pack(anchor="w", padx=30, pady=(0, 8))

        section("VIRUSTOTAL API (OPTIONAL)")
        vt_var = row_entry(frame, "API Key", settings.get("vt_api_key", ""), show="*")

        section("THREATMIND LIVE (OPTIONAL)")
        wazuh_ip_var   = row_entry(frame, "Manager IP",  settings.get("wazuh_ip", WAZUH_IP))
        wazuh_user_var = row_entry(frame, "API User",    settings.get("wazuh_user", WAZUH_USER))
        wazuh_pass_var = row_entry(frame, "API Password",settings.get("wazuh_pass", WAZUH_PASS), show="*")

        def test_wazuh():
            s = load_settings()
            s["wazuh_ip"]   = wazuh_ip_var.get()
            s["wazuh_user"] = wazuh_user_var.get()
            s["wazuh_pass"] = wazuh_pass_var.get()
            save_settings(s)
            wazuh.settings = s
            ok = wazuh.connect()
            if ok:
                messagebox.showinfo("Wazuh", "Connected successfully ✓")
            else:
                messagebox.showwarning("Wazuh", "Could not connect. Check IP / credentials.")

        styled_button(frame, "⟳  TEST CONNECTION", test_wazuh, color="#1a2a3a").pack(anchor="w", padx=30, pady=(0, 8))

        section("SCAN BEHAVIOUR")
        auto_q_var = tk.BooleanVar(value=settings.get("auto_quarantine", False))
        cb = tk.Checkbutton(frame, text="Auto-quarantine detected threats",
                            variable=auto_q_var, font=("Consolas", 9),
                            fg=TEXT_PRIMARY, bg=BG_DARK, selectcolor=BG_CARD,
                            activebackground=BG_DARK, activeforeground=ACCENT)
        cb.pack(anchor="w", padx=30, pady=4)

        tk.Frame(frame, bg=BG_DARK, height=20).pack()
        def save_all():
            s = load_settings()
            s["vt_api_key"]      = vt_var.get()
            s["wazuh_ip"]        = wazuh_ip_var.get()
            s["wazuh_user"]      = wazuh_user_var.get()
            s["wazuh_pass"]      = wazuh_pass_var.get()
            s["auto_quarantine"] = auto_q_var.get()
            save_settings(s)
            self.settings = s
            messagebox.showinfo("Settings", "Settings saved ✓")

        styled_button(frame, "💾  SAVE SETTINGS", save_all).pack(anchor="w", padx=30, pady=(0, 40))

    def _download_sigs(self):
        def run():
            def progress(msg, pct):
                self.root.after(0, lambda: (
                    self.sig_progress_var.set(msg),
                    self.sig_progress_bar.configure(value=int(pct * 100))
                ))
            count = download_signatures(progress)
            self.root.after(0, lambda: self.sig_progress_var.set(
                f"Loaded {count} signature database(s) ✓" if count else "Download failed — check network"
            ))
        threading.Thread(target=run, daemon=True).start()

    # ── Background tasks ────────────────────────────────────────────────────────
    def _start_background(self):
        threading.Thread(target=self._bg_wazuh, daemon=True).start()
        threading.Thread(target=self._bg_load_sigs, daemon=True).start()

    def _bg_wazuh(self):
        ok = wazuh.connect()
        self.wazuh_connected = ok
        color = SUCCESS if ok else TEXT_MUTED
        text  = f"◎ ThreatMind Live: {'Connected ✓' if ok else 'Offline'}"
        self.root.after(0, lambda: (
            self.wazuh_label.config(text=text, fg=color),
            self.set_status(f"ThreatMind Live: {'Connected' if ok else 'Not available — standalone mode'}")
        ))

    def _bg_load_sigs(self):
        count = sig_db.load(DB_DIR)
        if count:
            self.root.after(0, lambda: self.set_status(f"Signature DB loaded — {count} filter(s) ready"))
        else:
            self.root.after(0, lambda: self.set_status("Signature DB not found — go to Settings to download"))


# ─── Entry point ───────────────────────────────────────────────────────────────
def main():
    setup_logging()
    for d in [BASE_DIR, QUARANTINE_DIR, DELETED_DIR, IGNORED_DIR, DB_DIR]:
        os.makedirs(d, exist_ok=True)

    root = tk.Tk()
    app  = ThreatMindApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()