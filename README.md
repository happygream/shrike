#!/usr/bin/python3
"""shrike - terminal emulator with a system sidebar.

Usage:
  shrike [--workspace=NAME] [--working-directory=DIR] [-e COMMAND [ARGS...]]
  shrike --set-default | --unset-default | --version
  shrike --verify-journal FILE

Settings are edited from the right-click menu (Preferences) and stored in
~/.config/shrike/config.ini.
"""
import configparser
import atexit
import base64
import fcntl
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import unicodedata
from urllib.parse import urlsplit

import gi

gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
gi.require_version("Vte", "2.91")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Pango, PangoCairo, Vte  # noqa: E402

VERSION = "1.4.1"
CONFIG_DIR = os.path.join(GLib.get_user_config_dir(), "shrike")
DATA_DIR = os.path.join(GLib.get_user_data_dir(), "shrike")
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.ini")
STATE_FILE = os.path.join(CONFIG_DIR, "previous-default.json")
WORKSPACES_DIR = os.path.join(DATA_DIR, "workspaces")
SHARE_DIRS = (
    CONFIG_DIR,
    os.path.join(os.path.dirname(os.path.realpath(__file__)), "share"),
    "/usr/share/shrike",
    "/usr/local/share/shrike",
)

ALERT = "#ff3b4f"
SIDEBAR_WIDTH = 224
NOTES_WIDTH = 300
VPN_PREFIXES = ("tun", "tap", "wg", "tailscale", "ppp")
URL_PATTERN = r"https?://[^\s\"'<>()\[\]{}]+[^\s\"'<>()\[\]{}.,;:!?]"
SAFE_SCHEMES = ("http", "https", "mailto")
# Bidirectional overrides and zero-width characters can make pasted text read
# differently from what it does.
INVISIBLE = set(range(0x200B, 0x2010)) | set(range(0x202A, 0x202F)) | set(range(0x2060, 0x2070)) | {0xFEFF}
PCRE2_CASELESS = 0x00000008
PCRE2_MULTILINE = 0x00000400
ANSI = [
    None, "#ff3b4f", "#8fd16a", "#f0c24b", "#5b9dff", "#e58fd0", "#5fd4d0", "#d7dde5",
    "#3a424d", "#ff6b7a", "#b0e391", "#f7d67a", "#8ab8ff", "#f0b3e2", "#8fe6e2", "#ffffff",
]


def rgba(hexcolor):
    color = Gdk.RGBA()
    if not color.parse(hexcolor):
        color.parse("#808080")
    return color


def rgb(hexcolor):
    color = rgba(hexcolor)
    return color.red, color.green, color.blue


def to_hex(color):
    return "#{:02x}{:02x}{:02x}".format(*(round(c * 255) for c in (color.red, color.green, color.blue)))


def mix(first, second, amount):
    a, b = rgb(first), rgb(second)
    return "#{:02x}{:02x}{:02x}".format(*(round((x + (y - x) * amount) * 255) for x, y in zip(a, b)))


def triplet(hexcolor):
    return ";".join(str(round(c * 255)) for c in rgb(hexcolor))


def human(n):
    for unit in ("B", "K", "M", "G"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} T"


def is_hidden(char):
    if char in "\t\n":
        return False
    return unicodedata.category(char) == "Cc" or ord(char) in INVISIBLE


def clean_paste(text):
    """Returns (text with hidden characters removed, how many were removed)."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    kept = "".join(char for char in text if not is_hidden(char))
    return kept, len(text) - len(kept)


def printable(text, limit=400):
    """Text that is safe to show in a dialog: hidden characters become visible escapes."""
    shown = "".join(f"<U+{ord(c):04X}>" if is_hidden(c) or c == "\n" else c for c in text[:limit])
    return shown + ("..." if len(text) > limit else "")


def link_host(link):
    """The host a link really goes to, in ASCII, so look-alike letters show up."""
    try:
        host = urlsplit(link).hostname or ""
        return host.encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        return ""


def share_file(*parts):
    for base in SHARE_DIRS:
        path = os.path.join(base, *parts)
        if os.path.exists(path):
            return path
    return None


def private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def on_tmpfs(path):
    """True if path lives on a RAM-backed filesystem."""
    real = os.path.realpath(path)
    best, kind = "", ""
    try:
        with open("/proc/mounts") as f:
            for line in f:
                parts = line.split()
                mount = parts[1].replace("\\040", " ")
                inside = real == mount or real.startswith(mount.rstrip("/") + "/")
                if inside and len(mount) >= len(best):
                    best, kind = mount, parts[2]
    except (OSError, IndexError):
        return False
    return kind in ("tmpfs", "ramfs")


def runtime_base():
    """A private directory that is never written to disk, or None if there is not one."""
    for base, name in ((os.environ.get("XDG_RUNTIME_DIR"), "shrike"), ("/dev/shm", f"shrike-{os.getuid()}")):
        if not base or not os.path.isdir(base) or not on_tmpfs(base):
            continue
        path = os.path.join(base, name)
        try:
            os.makedirs(path, mode=0o700, exist_ok=True)
            info = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077:
            return path
    return None


def verify_journal(path):
    """Walks the hash chain in a command journal.

    Returns a dict: lines, unchained (older lines with no hash), broken (line
    number of the first line whose hash does not match, or None) and head
    (hash of the last line, to record somewhere else).
    """
    result = {"lines": 0, "unchained": 0, "broken": None, "head": hashlib.sha256(b"").hexdigest()}
    previous = b""
    with open(path, "rb") as f:
        for number, raw in enumerate(f, 1):
            result["lines"] = number
            claimed = raw.rstrip(b"\n").rsplit(b"\t", 1)[-1]
            if re.fullmatch(rb"[0-9a-f]{64}", claimed):
                if claimed.decode() != hashlib.sha256(previous).hexdigest() and result["broken"] is None:
                    result["broken"] = number
            else:
                result["unchained"] += 1
            previous = raw
    result["head"] = hashlib.sha256(previous).hexdigest()
    return result


def describe_journal(result):
    if result["lines"] == 0:
        return "The journal is empty."
    parts = []
    if result["broken"] is None:
        parts.append(f"{result['lines'] - result['unchained']} chained lines checked, no breaks.")
    else:
        parts.append(f"The chain breaks at line {result['broken']}: that line or the one before it was changed, "
                     "added or removed after it was written.")
    if result["unchained"]:
        parts.append(f"{result['unchained']} lines have no hash (written by an older version, or added by hand).")
    parts.append(f"Head: {result['head']}")
    return "\n".join(parts)


class Vault:
    """Passphrase encryption for a workspace.

    Files are AES-256-GCM, each bound to its own path, under a key derived
    with scrypt. While the workspace is open the plain files live in a
    RAM-backed directory and are re-encrypted to disk as they change.
    """

    MAGIC = b"SHRK1"
    CHECK = b"shrike vault check"
    PIDS = ".pids"

    def __init__(self, workspace):
        self.workspace = workspace
        self.meta = os.path.join(workspace.store, "vault.json")
        self.aead = None
        self.synced = {}

    @staticmethod
    def problem():
        """Why encryption cannot be used here, or None if it can."""
        try:
            import cryptography  # noqa: F401
        except ImportError:
            return "The python3-cryptography package is not installed."
        if runtime_base() is None:
            return "No RAM-backed directory is available to hold the unlocked files."
        return None

    def _key(self, passphrase, salt, n, r, p):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        return AESGCM(Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode()))

    def _seal(self, data, name):
        nonce = os.urandom(12)
        return self.MAGIC + nonce + self.aead.encrypt(nonce, data, name.encode())

    def _open(self, blob, name):
        if not blob.startswith(self.MAGIC):
            raise ValueError("not a shrike vault file")
        return self.aead.decrypt(blob[5:17], blob[17:], name.encode())

    def create(self, passphrase):
        salt = os.urandom(16)
        params = {"n": 2 ** 17, "r": 8, "p": 1}
        self.aead = self._key(passphrase, salt, **params)
        meta = dict(params, version=1, kdf="scrypt", cipher="aes-256-gcm",
                    salt=base64.b64encode(salt).decode(),
                    check=base64.b64encode(self._seal(self.CHECK, "check")).decode())
        private_dir(self.workspace.store)
        fd = os.open(self.meta, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(meta, f, indent=1)

    def unlock(self, passphrase):
        from cryptography.exceptions import InvalidTag
        with open(self.meta) as f:
            meta = json.load(f)
        aead = self._key(passphrase, base64.b64decode(meta["salt"]), meta["n"], meta["r"], meta["p"])
        self.aead = aead
        try:
            ok = self._open(base64.b64decode(meta["check"]), "check") == self.CHECK
        except (InvalidTag, ValueError):
            ok = False
        if not ok:
            self.aead = None
        return ok

    def _pids(self):
        try:
            with open(os.path.join(self.workspace.path, self.PIDS)) as f:
                found = {int(line) for line in f if line.strip().isdigit()}
        except OSError:
            return set()
        alive = set()
        for pid in found:
            try:
                os.kill(pid, 0)
                alive.add(pid)
            except ProcessLookupError:
                pass
            except PermissionError:
                alive.add(pid)
        return alive

    def _write_pids(self, pids):
        with open(os.path.join(self.workspace.path, self.PIDS), "w") as f:
            f.write("".join(f"{pid}\n" for pid in sorted(pids)))

    def load(self):
        """Decrypts the stored files into the live directory. A newer live copy
        (left by a session that did not close cleanly) is kept."""
        live, store = private_dir(self.workspace.path), self.workspace.store
        self._write_pids(self._pids() | {os.getpid()})
        for root, _dirs, files in os.walk(store):
            for name in files:
                if not name.endswith(".enc"):
                    continue
                source = os.path.join(root, name)
                rel = os.path.relpath(source, store)[:-4]
                target = os.path.join(live, rel)
                if os.path.exists(target) and os.path.getmtime(target) >= os.path.getmtime(source):
                    continue
                with open(source, "rb") as f:
                    data = self._open(f.read(), rel)
                os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                self.synced[rel] = os.path.getmtime(target)

    def sync(self):
        """Encrypts every live file that changed since the last sync."""
        if self.aead is None:
            return
        live, store = self.workspace.path, self.workspace.store
        for root, _dirs, files in os.walk(live):
            for name in files:
                source = os.path.join(root, name)
                rel = os.path.relpath(source, live)
                if rel == self.PIDS:
                    continue
                try:
                    changed = os.path.getmtime(source)
                    if self.synced.get(rel) == changed:
                        continue
                    with open(source, "rb") as f:
                        blob = self._seal(f.read(), rel)
                    target = os.path.join(store, rel + ".enc")
                    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
                    fd = os.open(target + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "wb") as f:
                        f.write(blob)
                    os.replace(target + ".tmp", target)
                    self.synced[rel] = changed
                except OSError as exc:
                    print(f"shrike: could not encrypt {rel}: {exc}", file=sys.stderr)

    def lock(self):
        """Final sync, then removes the plain files unless another window still uses them."""
        if self.aead is None:
            return
        self.sync()
        others = self._pids() - {os.getpid()}
        if others:
            self._write_pids(others)
        else:
            shutil.rmtree(self.workspace.path, ignore_errors=True)
        self.aead = None


class Workspace:
    """One engagement: its notes, session logs, command journal and starting folder."""

    NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")

    def __init__(self, name):
        if not self.NAME.fullmatch(name):
            raise ValueError("Use letters, digits, dots, dashes and underscores (up to 40).")
        self.name = name
        self.store = DATA_DIR if name == "default" else os.path.join(WORKSPACES_DIR, name)
        self.meta = os.path.join(self.store, "workspace.ini")

    @property
    def encrypted(self):
        return os.path.exists(os.path.join(self.store, "vault.json"))

    @property
    def path(self):
        """Where the plain files are: the store itself, or RAM for an encrypted workspace."""
        if self.encrypted:
            return os.path.join(runtime_base() or self.store, "workspaces", self.name)
        return self.store

    @property
    def notes_file(self):
        return os.path.join(self.path, "notes.txt")

    @property
    def log_dir(self):
        return os.path.join(self.path, "logs")

    @property
    def journal(self):
        return os.path.join(self.path, "commands.log")

    @property
    def scope_file(self):
        return os.path.join(self.path, "scope.txt")

    def scope_summary(self):
        """(in scope, excluded) entry counts, without validating them."""
        included = excluded = 0
        try:
            with open(self.scope_file, encoding="utf-8", errors="replace") as f:
                for line in f:
                    entry = line.split("#", 1)[0].strip()
                    if entry.startswith("!"):
                        excluded += 1
                    elif entry and not entry.startswith("+"):
                        included += 1
        except OSError:
            pass
        return included, excluded

    def exists(self):
        return self.name == "default" or os.path.isdir(self.store)

    def create(self, folder=None):
        private_dir(DATA_DIR)
        if self.name != "default":
            private_dir(WORKSPACES_DIR)
        private_dir(self.store)
        if self.encrypted:
            os.makedirs(self.path, mode=0o700, exist_ok=True)
        if folder:
            parser = configparser.ConfigParser()
            parser["workspace"] = {"folder": folder}
            fd = os.open(self.meta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                parser.write(f)

    @property
    def folder(self):
        """Where new tabs start. None means wherever the current tab is."""
        parser = configparser.ConfigParser()
        try:
            parser.read(self.meta)
            folder = parser.get("workspace", "folder", fallback="")
        except configparser.Error:
            folder = ""
        return folder if folder and os.path.isdir(folder) else None

    @staticmethod
    def names():
        try:
            found = sorted(n for n in os.listdir(WORKSPACES_DIR)
                           if Workspace.NAME.fullmatch(n) and os.path.isdir(os.path.join(WORKSPACES_DIR, n)))
        except OSError:
            found = []
        return ["default"] + [n for n in found if n != "default"]


class Settings:
    DEFAULTS = {
        "font": "JetBrains Mono",
        "font_size": "11",
        "background": "#07080a",
        "foreground": "#d7dde5",
        "accent": "#d0f23a",
        "sidebar": "yes",
        "notes": "no",
        "scrollback": "20000",
        "logging": "yes",
        "paste_warning": "yes",
        "workspace": "default",
    }

    def __init__(self):
        self.values = dict(self.DEFAULTS)
        parser = configparser.ConfigParser()
        try:
            parser.read(CONFIG_FILE)
        except configparser.Error as exc:
            print(f"shrike: ignoring {CONFIG_FILE}: {exc}", file=sys.stderr)
        if parser.has_section("shrike"):
            for key in self.DEFAULTS:
                if key in parser["shrike"]:
                    self.values[key] = parser["shrike"][key]

    def save(self):
        parser = configparser.ConfigParser()
        parser["shrike"] = self.values
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(CONFIG_FILE, "w") as f:
            parser.write(f)

    def flag(self, key):
        return self.values[key].strip().lower() in ("yes", "true", "1", "on")

    def number(self, key):
        try:
            return float(self.values[key])
        except ValueError:
            return float(self.DEFAULTS[key])

    @property
    def font(self):
        return self.values["font"]

    @property
    def bg(self):
        return self.values["background"]

    @property
    def fg(self):
        return self.values["foreground"]

    @property
    def accent(self):
        return self.values["accent"]

    @property
    def line(self):
        return mix(self.bg, self.fg, 0.10)

    @property
    def dim(self):
        return mix(self.bg, self.fg, 0.40)

    def css(self):
        return f"""
window, .body, notebook, notebook stack {{ background: {self.bg}; color: {self.fg}; border: none; }}
decoration {{ border-radius: 0; }}
headerbar {{
  min-height: 34px; padding: 0 6px; border: none; border-radius: 0;
  border-bottom: 1px solid {self.line}; box-shadow: none;
  background: {self.bg}; background-image: none; color: {self.fg};
}}
headerbar button {{
  background: none; background-image: none; border: none; border-radius: 0;
  box-shadow: none; text-shadow: none; -gtk-icon-shadow: none;
  color: {self.dim}; padding: 4px 12px; min-height: 0; min-width: 0;
  font-family: "{self.font}"; font-size: 12px;
  border-bottom: 2px solid transparent;
}}
headerbar button:hover {{ color: {self.fg}; }}
headerbar button.active {{ color: {self.fg}; border-bottom-color: {self.accent}; }}
headerbar button.titlebutton {{ padding: 4px 8px; border-bottom: none; }}
.divider {{ background: {self.line}; min-width: 1px; min-height: 1px; }}
paned > separator {{
  min-width: 1px; min-height: 1px; border: none; -gtk-icon-source: none;
  background-color: transparent; background-image: image({self.line});
  background-size: 1px 1px; background-position: center;
}}
paned.horizontal > separator {{ margin: 0 -4px; padding: 0 4px; background-repeat: repeat-y; }}
paned.vertical > separator {{ margin: -4px 0; padding: 4px 0; background-repeat: repeat-x; }}
.alert {{ background: {ALERT}; color: #ffffff; padding: 6px 12px; font-family: "{self.font}"; font-size: 12px; }}
.alert button {{
  background: none; background-image: none; border: 1px solid #ffffff; border-radius: 0; box-shadow: none;
  color: #ffffff; font-family: "{self.font}"; font-size: 12px; padding: 1px 10px; min-height: 0;
}}
.find {{ border-top: 1px solid {self.line}; padding: 6px 10px; }}
.find entry, .notes textview, .notes textview text {{
  background: {self.bg}; color: {self.fg}; caret-color: {self.accent};
  font-family: "{self.font}"; font-size: 12px;
}}
.find entry {{ border: 1px solid {self.line}; border-radius: 0; box-shadow: none; min-height: 26px; }}
.find entry:focus {{ border-color: {self.accent}; }}
.find button, .notes-title {{
  background: none; background-image: none; border: none; box-shadow: none;
  color: {self.dim}; font-family: "{self.font}"; font-size: 12px; padding: 2px 8px;
}}
.find button:hover {{ color: {self.fg}; }}
.notes-title {{ padding: 12px 14px 6px 14px; color: {self.fg}; font-weight: 500; }}
selection {{ background: {self.accent}; color: {self.bg}; }}
menu {{ background: {mix(self.bg, self.fg, 0.04)}; color: {self.fg}; border: 1px solid {self.line}; padding: 4px 0; }}
menu menuitem {{ padding: 5px 14px; }}
menu menuitem:hover {{ background: {self.line}; }}
menu menuitem:disabled {{ color: {self.dim}; }}
"""


S = Settings()

DESKTOP_SCHEMAS = (
    "org.mate.applications-terminal",
    "org.gnome.desktop.default-applications.terminal",
    "org.cinnamon.desktop.default-applications.terminal",
)


def launcher():
    return "shrike" if shutil.which("shrike") else os.path.realpath(sys.argv[0])


def desktop_settings():
    source = Gio.SettingsSchemaSource.get_default()
    if source is None:
        return []
    return [Gio.Settings.new(name) for name in DESKTOP_SCHEMAS if source.lookup(name, True)]


def is_default():
    settings = desktop_settings()
    return bool(settings) and all(s.get_string("exec") == launcher() for s in settings)


def set_default():
    """Point the desktop's preferred-terminal setting at shrike. Returns the schemas changed."""
    previous = {}
    changed = []
    for settings in desktop_settings():
        name = settings.props.schema_id
        if settings.get_string("exec") != launcher():
            previous[name] = [settings.get_string("exec"), settings.get_string("exec-arg")]
            settings.set_string("exec", launcher())
            settings.set_string("exec-arg", "-e")
        changed.append(name)
    if previous:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(STATE_FILE, "w") as f:
            json.dump(previous, f)
    Gio.Settings.sync()
    return changed


def unset_default():
    """Put back whatever terminal was the default before set_default()."""
    try:
        with open(STATE_FILE) as f:
            previous = json.load(f)
    except (OSError, ValueError):
        previous = {}
    restored = []
    for settings in desktop_settings():
        name = settings.props.schema_id
        if settings.get_string("exec") != launcher():
            continue
        if name in previous:
            settings.set_string("exec", previous[name][0])
            settings.set_string("exec-arg", previous[name][1])
        else:
            settings.reset("exec")
            settings.reset("exec-arg")
        restored.append(name)
    Gio.Settings.sync()
    try:
        os.remove(STATE_FILE)
    except OSError:
        pass
    return restored


class Stats:
    """System figures read from /proc once a second."""

    HISTORY = 60
    NEW_PORT_SECONDS = 30

    def __init__(self):
        self.cpu = 0.0
        self.cores = []
        self.cpu_hist = [0.0] * self.HISTORY
        self.rx_rate = self.tx_rate = 0.0
        self.rx_hist = [0.0] * self.HISTORY
        self.mem_used = self.mem_total = 0
        self.load = ""
        self.uptime = 0
        self.ifaces = []
        self.ports = []  # (port, owner, is_new)
        self._cpu_prev = {}
        self._net_prev = None
        self._count = 0
        self._port_seen = None
        self._owners = {}
        self.sample()

    def _cpu(self):
        cores = []
        with open("/proc/stat") as f:
            for line in f:
                if not line.startswith("cpu"):
                    break
                parts = line.split()
                vals = list(map(int, parts[1:9]))
                total, idle = sum(vals), vals[3] + vals[4]
                ptotal, pidle = self._cpu_prev.get(parts[0], (total, idle))
                self._cpu_prev[parts[0]] = (total, idle)
                span = total - ptotal
                busy = 1 - (idle - pidle) / span if span > 0 else 0.0
                if parts[0] == "cpu":
                    self.cpu = busy
                else:
                    cores.append(busy)
        self.cores = cores
        self.cpu_hist = self.cpu_hist[1:] + [self.cpu]

    def _net(self):
        rx = tx = 0
        with open("/proc/net/dev") as f:
            for line in f.readlines()[2:]:
                name, data = line.split(":", 1)
                if name.strip() == "lo":
                    continue
                cols = data.split()
                rx += int(cols[0])
                tx += int(cols[8])
        now = time.monotonic()
        if self._net_prev:
            prx, ptx, then = self._net_prev
            span = max(now - then, 0.001)
            self.rx_rate, self.tx_rate = (rx - prx) / span, (tx - ptx) / span
        self._net_prev = (rx, tx, now)
        self.rx_hist = self.rx_hist[1:] + [self.rx_rate]

    def _mem(self):
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                key, val = line.split(":", 1)
                info[key] = int(val.split()[0]) * 1024
        self.mem_total = info.get("MemTotal", 0)
        self.mem_used = self.mem_total - info.get("MemAvailable", 0)

    def _ifaces(self):
        found = []
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _, name in socket.if_nameindex():
                if name == "lo":
                    continue
                try:
                    # SIOCGIFADDR
                    packed = fcntl.ioctl(sock.fileno(), 0x8915, struct.pack("256s", name[:15].encode()))
                except OSError:
                    continue
                found.append((name, socket.inet_ntoa(packed[20:24])))
        finally:
            sock.close()
        found.sort(key=lambda item: (not item[0].startswith(VPN_PREFIXES), item[0]))
        self.ifaces = found[:6]

    @staticmethod
    def _socket_owners(inodes):
        """Map socket inode -> process name for the processes we are allowed to inspect."""
        owners = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            fd_dir = f"/proc/{entry}/fd"
            try:
                fds = os.listdir(fd_dir)
            except OSError:
                continue
            for fd in fds:
                try:
                    target = os.readlink(f"{fd_dir}/{fd}")
                except OSError:
                    continue
                if target.startswith("socket:["):
                    inode = target[8:-1]
                    if inode in inodes and inode not in owners:
                        try:
                            with open(f"/proc/{entry}/comm") as f:
                                owners[inode] = f.read().strip()
                        except OSError:
                            pass
        return owners

    def _ports(self):
        listening = {}
        for path in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(path) as f:
                    for line in f.readlines()[1:]:
                        cols = line.split()
                        if cols[3] == "0A":  # TCP_LISTEN
                            port = int(cols[1].rsplit(":", 1)[1], 16)
                            listening.setdefault(port, (cols[9], int(cols[7])))
            except (OSError, IndexError, ValueError):
                continue
        inodes = {inode for inode, _ in listening.values()}
        if inodes - set(self._owners):
            self._owners = self._socket_owners(inodes)
        now = time.monotonic()
        first_run = self._port_seen is None
        if first_run:
            self._port_seen = {}
        for port in listening:
            self._port_seen.setdefault(port, 0 if first_run else now)
        for port in list(self._port_seen):
            if port not in listening:
                del self._port_seen[port]
        ports = []
        for port in sorted(listening):
            inode, uid = listening[port]
            owner = self._owners.get(inode)
            if owner is None:
                try:
                    owner = pwd.getpwuid(uid).pw_name
                except KeyError:
                    owner = str(uid)
            seen = self._port_seen[port]
            ports.append((port, owner, bool(seen) and now - seen < self.NEW_PORT_SECONDS))
        self.ports = ports

    def sample(self):
        self._cpu()
        self._net()
        self._mem()
        with open("/proc/loadavg") as f:
            self.load = " ".join(f.read().split()[:3])
        with open("/proc/uptime") as f:
            self.uptime = int(float(f.read().split()[0]))
        if self._count % 3 == 0:
            self._ifaces()
            self._ports()
        self._count += 1


class Sidebar(Gtk.DrawingArea):
    PAD = 16
    ROW = 19
    MAX_PORTS = 8

    def __init__(self, stats):
        super().__init__()
        self.stats = stats
        self.copyable = []  # (y, text) rows that copy on click
        self.copied = (None, 0)
        self.scope = (0, 0)
        self.vpn_down = ()
        self.set_size_request(SIDEBAR_WIDTH, -1)
        self.add_events(Gdk.EventMask.BUTTON_PRESS_MASK | Gdk.EventMask.POINTER_MOTION_MASK)
        self.connect("draw", self.on_draw)
        self.connect("button-press-event", self.on_click)
        self.connect("motion-notify-event", self.on_motion)

    def hit(self, y):
        for top, text in self.copyable:
            if top <= y < top + self.ROW:
                return text
        return None

    def on_motion(self, _widget, event):
        window = self.get_window()
        if window:
            name = "pointer" if self.hit(event.y) else "default"
            window.set_cursor(Gdk.Cursor.new_from_name(self.get_display(), name))
        return False

    def on_click(self, _widget, event):
        text = self.hit(event.y)
        if text and event.button == Gdk.BUTTON_PRIMARY:
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(text, -1)
            self.copied = (text, time.monotonic() + 1.5)
            self.queue_draw()
            GLib.timeout_add(1600, self.queue_draw)
        return True

    def text(self, cr, x, y, string, color, bold=False, right=None, limit=None):
        """Draws one line and returns its width. Text wider than limit is cut with an ellipsis."""
        layout = PangoCairo.create_layout(cr)
        desc = Pango.FontDescription(S.font)
        desc.set_absolute_size(11 * Pango.SCALE)
        if bold:
            desc.set_weight(Pango.Weight.MEDIUM)
        layout.set_font_description(desc)
        layout.set_text(string, -1)
        if limit is not None and layout.get_pixel_size()[0] > limit:
            layout.set_width(int(max(limit, 0) * Pango.SCALE))
            layout.set_ellipsize(Pango.EllipsizeMode.END)
        width = layout.get_pixel_size()[0]
        cr.set_source_rgb(*rgb(color))
        cr.move_to(right - width if right is not None else x, y)
        PangoCairo.show_layout(cr, layout)
        return width

    def heading(self, cr, y, title, value=""):
        used = self.text(cr, self.PAD, y, title, S.fg, bold=True)
        if value:
            self.text(cr, 0, y, value, S.fg, right=self.right, limit=self.right - self.PAD - used - 10)
        return y + self.ROW + 2

    def row(self, cr, y, name, value, highlight=False):
        used = self.text(cr, self.PAD, y, name, S.accent if highlight else S.dim)
        self.text(cr, 0, y, value, S.accent if highlight else S.fg, right=self.right,
                  limit=self.right - self.PAD - used - 10)
        return y + self.ROW

    def graph(self, cr, y, height, series, peak):
        width = self.right - self.PAD
        step = width / (len(series) - 1)
        cr.set_source_rgb(*rgb(S.line))
        cr.rectangle(self.PAD, y + height, width, 1)
        cr.fill()
        cr.set_source_rgb(*rgb(S.accent))
        cr.set_line_width(1.2)
        for i, value in enumerate(series):
            px = self.PAD + i * step
            py = y + height - min(value / peak, 1.0) * (height - 2) - 0.5
            cr.line_to(px, py) if i else cr.move_to(px, py)
        cr.stroke()
        return y + height + 10

    def bar(self, cr, x, y, width, fraction):
        cr.set_source_rgb(*rgb(S.line))
        cr.rectangle(x, y, width, 4)
        cr.fill()
        cr.set_source_rgb(*rgb(ALERT if fraction > 0.9 else S.accent))
        cr.rectangle(x, y, width * max(0.0, min(fraction, 1.0)), 4)
        cr.fill()

    def on_draw(self, _widget, cr):
        s = self.stats
        self.right = self.get_allocated_width() - self.PAD
        self.copyable = []
        cr.set_source_rgb(*rgb(S.bg))
        cr.paint()

        y = self.heading(cr, 16, "System")
        y = self.row(cr, y, "Host", f"{GLib.get_user_name()}@{socket.gethostname()}")
        y = self.row(cr, y, "Kernel", os.uname().release)
        days, rem = divmod(s.uptime, 86400)
        up = f"{rem // 3600}h {rem % 3600 // 60:02d}m"
        y = self.row(cr, y, "Uptime", f"{days}d {up}" if days else up)
        y = self.row(cr, y, "Load", s.load) + 14

        included, excluded = self.scope
        if included or excluded:
            summary = f"{included} in" + (f", {excluded} excluded" if excluded else "")
        else:
            summary = "not set"
        y = self.heading(cr, y, "Scope", summary) + 12

        y = self.heading(cr, y, "CPU", f"{s.cpu * 100:.0f}%")
        y = self.graph(cr, y, 30, s.cpu_hist, 1.0)
        cores = s.cores[:32]
        if len(cores) > 1:
            per_row = min(len(cores), 8)
            gap = 3
            width = (self.right - self.PAD - gap * (per_row - 1)) / per_row
            for i, busy in enumerate(cores):
                line, col = divmod(i, per_row)
                self.bar(cr, self.PAD + col * (width + gap), y + line * 9, width, busy)
            y += ((len(cores) - 1) // per_row + 1) * 9 + 4
        y += 12

        y = self.heading(cr, y, "Memory", f"{human(s.mem_used)} of {human(s.mem_total)}")
        self.bar(cr, self.PAD, y, self.right - self.PAD, s.mem_used / s.mem_total if s.mem_total else 0)
        y += 26

        y = self.heading(cr, y, "Network")
        y = self.row(cr, y, "Down", f"{human(s.rx_rate)}/s")
        y = self.row(cr, y, "Up", f"{human(s.tx_rate)}/s")
        y = self.graph(cr, y + 2, 30, s.rx_hist, max(max(s.rx_hist), 1024))
        copied, until = self.copied
        for name, addr in s.ifaces:
            self.copyable.append((y, addr))
            label = "Copied" if copied == addr and time.monotonic() < until else name[:10]
            y = self.row(cr, y, label, addr, highlight=name.startswith(VPN_PREFIXES))
        for name in self.vpn_down:
            self.text(cr, self.PAD, y, name[:10], ALERT)
            self.text(cr, 0, y, "down", ALERT, right=self.right)
            y += self.ROW
        if not s.ifaces and not self.vpn_down:
            y = self.row(cr, y, "No address", "")
        y += 14

        y = self.heading(cr, y, "Listening", str(len(s.ports)) if s.ports else "none")
        for port, owner, is_new in s.ports[:self.MAX_PORTS]:
            y = self.row(cr, y, str(port), owner, highlight=is_new)
        if len(s.ports) > self.MAX_PORTS:
            self.text(cr, self.PAD, y, f"and {len(s.ports) - self.MAX_PORTS} more", S.dim)
        return False


class Pane(Vte.Terminal):
    """A terminal plus the bookkeeping shrike keeps for it."""

    def __init__(self):
        super().__init__()
        self.child_pid = None
        self.log_path = None
        self.used = False
        self.dirty = False
        self.url_tag = -1
        self.serial = 0
        self.workspace = None
        self.opened = time.strftime("%Y-%m-%dT%H:%M:%S%z")


class TabPage(Gtk.Box):
    """One tab: a terminal, or a tree of Gtk.Paned holding several."""

    def __init__(self):
        super().__init__()
        self.active = None

    def terminals(self):
        found = []

        def walk(widget):
            if isinstance(widget, Vte.Terminal):
                found.append(widget)
            elif isinstance(widget, Gtk.Container):
                for child in widget.get_children():
                    walk(child)

        walk(self)
        return found


class Window(Gtk.Window):
    def __init__(self, command=None, cwd=None, workspace=None):
        super().__init__(title="shrike")
        self.set_default_size(1180, 720)
        self.set_icon_name("utilities-terminal")
        self.font_scale = 1.0
        self.pane_serial = 0
        self.notes_timer = 0
        self.notes_loading = False
        self.vaults = {}
        self.closed = False
        self.vpn_seen = set()
        self.vpn_dismissed = set()
        if workspace and not Workspace(workspace).exists():
            Workspace(workspace).create()
        try:
            self.workspace = self.enter_workspace(workspace or S.values["workspace"])
        except ValueError:
            self.workspace = None
        if self.workspace is None:
            self.workspace = Workspace("default")
        elif workspace:
            S.values["workspace"] = self.workspace.name
            S.save()
        self.stats = Stats()

        self.provider = Gtk.CssProvider()
        self.provider.load_from_data(S.css().encode())
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), self.provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

        header = Gtk.HeaderBar()
        header.set_show_close_button(True)
        header.set_decoration_layout(":minimize,maximize,close")
        header.set_custom_title(Gtk.Box())
        self.tabs = Gtk.Box()
        header.pack_start(self.tabs)
        add = Gtk.Button(label="+")
        add.set_tooltip_text("New tab (Ctrl+Shift+T)")
        add.set_can_focus(False)
        add.connect("clicked", lambda _b: self.new_tab())
        header.pack_start(add)
        self.workspace_button = Gtk.Button(label=self.workspace.name)
        self.workspace_button.set_tooltip_text("Workspace")
        self.workspace_button.set_can_focus(False)
        self.workspace_button.connect("clicked", self.workspace_menu)
        header.pack_end(self.workspace_button)
        self.set_titlebar(header)

        self.notebook = Gtk.Notebook(show_tabs=False, show_border=False)
        self.notebook.connect("switch-page", lambda *_a: GLib.idle_add(self.refresh_tabs))
        self.sidebar = Sidebar(self.stats)
        self.sidebar_rule = self.divider()
        self.notes_rule = self.divider()
        centre = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        centre.pack_start(self.build_alert(), False, False, 0)
        centre.pack_start(self.notebook, True, True, 0)
        centre.pack_start(self.build_find(), False, False, 0)
        body = Gtk.Box()
        body.get_style_context().add_class("body")
        body.pack_start(self.sidebar, False, False, 0)
        body.pack_start(self.sidebar_rule, False, False, 0)
        body.pack_start(centre, True, True, 0)
        body.pack_start(self.notes_rule, False, False, 0)
        body.pack_start(self.build_notes(), False, False, 0)
        self.add(body)

        self.connect("key-press-event", self.on_key)
        self.connect("delete-event", self.on_delete)
        self.connect("destroy", self.on_destroy)
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, number, self.on_signal)
        GLib.timeout_add_seconds(1, self.tick)
        GLib.timeout_add_seconds(30, self.save_logs)
        self.new_tab(command=command, cwd=cwd or self.workspace.folder or os.getcwd())
        GLib.idle_add(self.apply_layout)

    @staticmethod
    def divider():
        box = Gtk.Box()
        box.get_style_context().add_class("divider")
        return box

    def apply_layout(self):
        self.find_bar.hide()
        self.alert_bar.hide()
        self.sidebar.set_visible(S.flag("sidebar"))
        self.sidebar_rule.set_visible(S.flag("sidebar"))
        self.notes_panel.set_visible(S.flag("notes"))
        self.notes_rule.set_visible(S.flag("notes"))
        return False

    # ---- terminals -------------------------------------------------------

    def style_terminal(self, term):
        palette = [rgba(c or S.bg) for c in ANSI]
        term.set_colors(rgba(S.fg), rgba(S.bg), palette)
        term.set_color_cursor(rgba(S.accent))
        term.set_color_cursor_foreground(rgba(S.bg))
        term.set_scrollback_lines(int(S.number("scrollback")))
        term.set_font(Pango.FontDescription(f"{S.font} {S.number('font_size'):g}"))
        term.set_font_scale(self.font_scale)

    def make_terminal(self):
        term = Pane()
        self.pane_serial += 1
        term.serial = self.pane_serial
        term.workspace = self.workspace
        self.style_terminal(term)
        term.set_cursor_blink_mode(Vte.CursorBlinkMode.ON)
        term.set_bold_is_bright(False)
        term.set_mouse_autohide(True)
        term.set_allow_hyperlink(True)
        term.search_set_wrap_around(True)
        term.url_tag = term.match_add_regex(Vte.Regex.new_for_match(URL_PATTERN, -1, PCRE2_MULTILINE), 0)
        term.match_set_cursor_name(term.url_tag, "pointer")
        term.set_margin_top(12)
        term.set_margin_bottom(8)
        term.set_margin_start(16)
        term.set_margin_end(8)
        term.connect("button-press-event", self.on_button)
        term.connect("child-exited", self.on_exit)
        term.connect("focus-in-event", self.on_focus)
        term.connect("commit", self.on_commit)
        term.connect("contents-changed", self.on_contents)
        return term

    def shell_command(self, env):
        shell = os.environ.get("SHELL") or "/bin/bash"
        name = os.path.basename(shell)
        if name == "bash":
            rcfile = share_file("bashrc")
            if rcfile:
                return [shell, "--rcfile", rcfile]
        elif name == "zsh":
            rcfile = share_file("zsh", ".zshrc")
            if rcfile:
                env["SHRIKE_ZDOTDIR"] = os.environ.get("ZDOTDIR", GLib.get_home_dir())
                env["ZDOTDIR"] = os.path.dirname(rcfile)
        return [shell]

    def spawn(self, term, command=None, cwd=None):
        env = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", SHRIKE=VERSION,
                   SHRIKE_ACCENT=triplet(S.accent), SHRIKE_FG=triplet(S.fg), SHRIKE_DIM=triplet(S.dim),
                   SHRIKE_WORKSPACE=term.workspace.name, SHRIKE_PANE=str(term.serial),
                   SHRIKE_SCOPE=term.workspace.scope_file)
        for name in ("SHRIKE_JOURNAL", "SHRIKE_SHARE", "SHRIKE_SCOPE_CHECK"):
            env.pop(name, None)
        helper = share_file("journal.sh")
        if helper:
            env["SHRIKE_SHARE"] = os.path.dirname(helper)
        checker = share_file("scope-check")
        if checker:
            env["SHRIKE_SCOPE_CHECK"] = checker
        if S.flag("logging"):
            try:
                term.workspace.create()
                os.close(os.open(term.workspace.journal, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600))
                env["SHRIKE_JOURNAL"] = term.workspace.journal
            except OSError as exc:
                print(f"shrike: no command journal: {exc}", file=sys.stderr)
        if command and len(command) == 1:
            argv = ["/bin/sh", "-c", command[0]]
        else:
            argv = command or self.shell_command(env)
        if not cwd or not os.path.isdir(cwd):
            cwd = GLib.get_home_dir()
        term.spawn_async(
            Vte.PtyFlags.DEFAULT, cwd, argv, [f"{k}={v}" for k, v in env.items()],
            GLib.SpawnFlags.SEARCH_PATH, None, None, -1, None, self.on_spawn)

    def on_spawn(self, term, pid, error, *_data):
        if term is None:
            return
        if error is not None:
            term.feed(f"shrike: {error.message}\r\n".encode())
        else:
            term.child_pid = pid

    def new_tab(self, command=None, cwd=None):
        page = TabPage()
        term = self.make_terminal()
        page.pack_start(term, True, True, 0)
        page.active = term
        self.spawn(term, command, cwd or self.workspace.folder or self.cwd_of(self.current()))
        self.notebook.append_page(page, None)
        page.show_all()
        self.notebook.set_current_page(self.notebook.get_n_pages() - 1)
        term.grab_focus()
        self.refresh_tabs()

    def split(self, orientation):
        term = self.current()
        if term is None:
            return
        parent = term.get_parent()
        alloc = term.get_allocation()
        new = self.make_terminal()
        paned = Gtk.Paned(orientation=orientation)
        if isinstance(parent, Gtk.Paned):
            first = parent.get_child1() is term
            position = parent.get_position()
            parent.remove(term)
            (parent.pack1 if first else parent.pack2)(paned, True, False)
            parent.set_position(position)
        else:
            parent.remove(term)
            parent.pack_start(paned, True, True, 0)
        paned.pack1(term, True, False)
        paned.pack2(new, True, False)
        paned.set_position((alloc.width if orientation == Gtk.Orientation.HORIZONTAL else alloc.height) // 2)
        paned.show_all()
        self.spawn(new, cwd=self.cwd_of(term))
        new.grab_focus()

    def page_of(self, widget):
        while widget is not None and not isinstance(widget, TabPage):
            widget = widget.get_parent()
        return widget

    def remove_terminal(self, term):
        page = self.page_of(term)
        parent = term.get_parent()
        if page is None:
            return
        self.save_log(term)
        if not isinstance(parent, Gtk.Paned):
            self.notebook.remove_page(self.notebook.page_num(page))
            if self.notebook.get_n_pages() == 0:
                self.destroy()
                return
            self.refresh_tabs()
            self.current().grab_focus()
            return
        sibling = parent.get_child2() if parent.get_child1() is term else parent.get_child1()
        grand = parent.get_parent()
        parent.remove(term)
        parent.remove(sibling)
        term.destroy()
        if isinstance(grand, Gtk.Paned):
            first = grand.get_child1() is parent
            position = grand.get_position()
            grand.remove(parent)
            (grand.pack1 if first else grand.pack2)(sibling, True, False)
            grand.set_position(position)
        else:
            grand.remove(parent)
            grand.pack_start(sibling, True, True, 0)
        page.active = page.terminals()[0]
        page.active.grab_focus()
        self.refresh_tabs()

    def current(self):
        page = self.notebook.get_nth_page(self.notebook.get_current_page())
        return page.active if page is not None else None

    def all_terminals(self):
        return [t for i in range(self.notebook.get_n_pages()) for t in self.notebook.get_nth_page(i).terminals()]

    def on_focus(self, term, _event):
        page = self.page_of(term)
        if page is not None:
            page.active = term
        return False

    def on_commit(self, term, _text, _size):
        term.used = True

    def on_contents(self, term):
        term.dirty = True

    def on_exit(self, term, _status):
        # Fires late for panes that were already closed by hand.
        if not self.closed and term.get_parent() is not None:
            self.remove_terminal(term)

    def focus_next(self, step):
        page = self.notebook.get_nth_page(self.notebook.get_current_page())
        terms = page.terminals()
        if len(terms) < 2:
            return False
        terms[(terms.index(page.active) + step) % len(terms)].grab_focus()
        return True

    # ---- closing ---------------------------------------------------------

    @staticmethod
    def running_in(term):
        """Name of the foreground program if it is not the shell itself."""
        pty = term.get_pty()
        if pty is None or not term.child_pid:
            return None
        try:
            group = os.tcgetpgrp(pty.get_fd())
            if group == term.child_pid:
                return None
            with open(f"/proc/{group}/comm") as f:
                return f.read().strip()
        except OSError:
            return None

    def ask(self, text, detail, action):
        dialog = Gtk.MessageDialog(
            transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
            text=text, secondary_text=detail)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button(action, Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        answer = dialog.run()
        dialog.destroy()
        return answer == Gtk.ResponseType.OK

    def tell(self, text, detail=None):
        dialog = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.INFO,
                                   buttons=Gtk.ButtonsType.OK, text=text, secondary_text=detail)
        dialog.run()
        dialog.destroy()

    def confirm_close(self, terms, what):
        running = [name for name in map(self.running_in, terms) if name]
        if not running:
            return True
        names = ", ".join(sorted(set(running)))
        return self.ask(
            f"Close this {what}?",
            f"Still running: {names}. Closing will stop {'it' if len(running) == 1 else 'them'}.", "Close")

    def close_pane(self, term=None):
        term = term or self.current()
        if term is not None and self.confirm_close([term], "pane"):
            self.remove_terminal(term)

    def close_tab(self, index):
        page = self.notebook.get_nth_page(index)
        if page is None or not self.confirm_close(page.terminals(), "tab"):
            return
        for term in page.terminals():
            self.save_log(term)
        self.notebook.remove_page(index)
        if self.notebook.get_n_pages() == 0:
            self.destroy()
            return
        self.refresh_tabs()
        self.current().grab_focus()

    def on_delete(self, *_args):
        if not self.confirm_close(self.all_terminals(), "window"):
            return True
        self.shutdown()
        return False

    def shutdown(self):
        """Saves everything and locks encrypted workspaces. Safe to call twice."""
        if self.closed:
            return
        self.closed = True
        self.save_logs()
        self.save_notes()
        for vault in self.vaults.values():
            vault.lock()

    def on_destroy(self, *_args):
        self.shutdown()
        Gtk.main_quit()

    def on_signal(self, *_args):
        self.shutdown()
        Gtk.main_quit()
        return False

    # ---- session logs ----------------------------------------------------

    def save_log(self, term):
        if not S.flag("logging") or not term.used or not term.dirty:
            return
        try:
            if term.log_path is None:
                term.workspace.create()
                folder = private_dir(os.path.join(private_dir(term.workspace.log_dir), time.strftime("%Y-%m-%d")))
                term.log_path = os.path.join(folder, f"{time.strftime('%H%M%S')}-pane{term.serial}.log")
            stream = Gio.File.new_for_path(term.log_path).replace(
                None, False, Gio.FileCreateFlags.PRIVATE | Gio.FileCreateFlags.REPLACE_DESTINATION, None)
            header = (f"# shrike session log\n# workspace: {term.workspace.name}\n# pane: {term.serial}\n"
                      f"# opened: {term.opened}\n# saved: {time.strftime('%Y-%m-%dT%H:%M:%S%z')}\n"
                      f"# host: {GLib.get_user_name()}@{socket.gethostname()}\n\n")
            stream.write_all(header.encode(), None)
            term.write_contents_sync(stream, Vte.WriteFlags.DEFAULT, None)
            stream.close(None)
            term.dirty = False
        except (GLib.Error, OSError) as exc:
            print(f"shrike: could not write session log: {exc}", file=sys.stderr)

    def save_logs(self):
        for term in self.all_terminals():
            self.save_log(term)
        for vault in self.vaults.values():
            vault.sync()
        return True

    # ---- VPN alert -------------------------------------------------------

    def build_alert(self):
        self.alert_label = Gtk.Label(xalign=0)
        dismiss = Gtk.Button(label="Dismiss")
        dismiss.set_can_focus(False)
        dismiss.connect("clicked", self.dismiss_alert)
        self.alert_bar = Gtk.Box(spacing=12)
        self.alert_bar.get_style_context().add_class("alert")
        self.alert_bar.pack_start(self.alert_label, True, True, 0)
        self.alert_bar.pack_start(dismiss, False, False, 0)
        return self.alert_bar

    def dismiss_alert(self, *_args):
        self.vpn_dismissed |= set(self.sidebar.vpn_down)
        self.alert_bar.hide()
        self.set_urgency_hint(False)

    def check_vpn(self):
        """Warns when a VPN interface that was up in this session is gone."""
        up = {name for name, _addr in self.stats.ifaces if name.startswith(VPN_PREFIXES)}
        self.vpn_seen |= up
        self.vpn_dismissed &= self.vpn_seen - up
        down = sorted(self.vpn_seen - up)
        self.sidebar.vpn_down = tuple(down)
        waiting = [name for name in down if name not in self.vpn_dismissed]
        if waiting:
            names = ", ".join(waiting)
            self.alert_label.set_text(f"VPN down: {names} has no address. "
                                      "Traffic may now leave from your own address.")
            if not self.alert_bar.get_visible():
                self.alert_bar.show_all()
                self.set_urgency_hint(True)
        elif self.alert_bar.get_visible():
            self.alert_bar.hide()
            self.set_urgency_hint(False)

    # ---- find ------------------------------------------------------------

    def build_find(self):
        self.find_entry = Gtk.Entry()
        self.find_entry.set_placeholder_text("Find in scrollback")
        self.find_entry.connect("changed", self.on_find_changed)
        self.find_entry.connect("activate", lambda _e: self.find(backward=True))
        self.find_entry.connect("key-press-event", self.on_find_key)
        previous = Gtk.Button(label="Previous")
        previous.connect("clicked", lambda _b: self.find(backward=True))
        following = Gtk.Button(label="Next")
        following.connect("clicked", lambda _b: self.find(backward=False))
        close = Gtk.Button(label="Close")
        close.connect("clicked", lambda _b: self.hide_find())
        self.find_bar = Gtk.Box(spacing=4)
        self.find_bar.get_style_context().add_class("find")
        self.find_bar.pack_start(self.find_entry, True, True, 0)
        for button in (previous, following, close):
            button.set_can_focus(False)
            self.find_bar.pack_start(button, False, False, 0)
        return self.find_bar

    def show_find(self):
        self.find_bar.show_all()
        self.find_entry.grab_focus()
        self.find_entry.select_region(0, -1)

    def hide_find(self):
        self.find_bar.hide()
        term = self.current()
        if term is not None:
            term.search_set_regex(None, 0)
            term.unselect_all()
            term.grab_focus()

    def on_find_changed(self, entry):
        term = self.current()
        text = entry.get_text()
        if term is None:
            return
        if not text:
            term.search_set_regex(None, 0)
            return
        pattern = GLib.Regex.escape_string(text, -1)
        term.search_set_regex(Vte.Regex.new_for_search(pattern, -1, PCRE2_MULTILINE | PCRE2_CASELESS), 0)
        term.search_find_previous()

    def find(self, backward):
        term = self.current()
        if term is not None and self.find_entry.get_text():
            term.search_find_previous() if backward else term.search_find_next()

    def on_find_key(self, _entry, event):
        key = Gdk.keyval_name(event.keyval)
        if key == "Escape":
            self.hide_find()
            return True
        if key in ("Return", "KP_Enter") and event.state & Gdk.ModifierType.SHIFT_MASK:
            self.find(backward=False)
            return True
        return False

    # ---- notes -----------------------------------------------------------

    def build_notes(self):
        title = Gtk.Label(label="Notes", xalign=0)
        title.get_style_context().add_class("notes-title")
        self.notes_view = Gtk.TextView()
        self.notes_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.notes_view.set_left_margin(14)
        self.notes_view.set_right_margin(14)
        self.load_notes()
        self.notes_view.get_buffer().connect("changed", self.on_notes_changed)
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.add(self.notes_view)
        self.notes_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.notes_panel.get_style_context().add_class("notes")
        self.notes_panel.set_size_request(NOTES_WIDTH, -1)
        self.notes_panel.pack_start(title, False, False, 0)
        self.notes_panel.pack_start(scroller, True, True, 0)
        return self.notes_panel

    def load_notes(self):
        try:
            with open(self.workspace.notes_file) as f:
                text = f.read()
        except OSError:
            text = ""
        self.notes_loading = True
        self.notes_view.get_buffer().set_text(text)
        self.notes_loading = False

    def on_notes_changed(self, _buffer):
        if self.notes_loading:
            return
        if self.notes_timer:
            GLib.source_remove(self.notes_timer)
        self.notes_timer = GLib.timeout_add(1000, self.save_notes)

    def save_notes(self):
        if self.notes_timer:
            GLib.source_remove(self.notes_timer)
        self.notes_timer = 0
        buffer = self.notes_view.get_buffer()
        text = buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), False)
        if not text and not os.path.exists(self.workspace.notes_file):
            return False
        try:
            self.workspace.create()
            fd = os.open(self.workspace.notes_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text)
        except OSError as exc:
            print(f"shrike: could not save notes: {exc}", file=sys.stderr)
        return False

    def toggle_notes(self):
        show = not self.notes_panel.get_visible()
        self.notes_panel.set_visible(show)
        self.notes_rule.set_visible(show)
        S.values["notes"] = "yes" if show else "no"
        S.save()
        (self.notes_view if show else self.current()).grab_focus()

    def toggle_sidebar(self):
        show = not self.sidebar.get_visible()
        self.sidebar.set_visible(show)
        self.sidebar_rule.set_visible(show)
        S.values["sidebar"] = "yes" if show else "no"
        S.save()

    # ---- workspaces ------------------------------------------------------

    def workspace_menu(self, button):
        menu = Gtk.Menu()
        for name in Workspace.names():
            item = Gtk.CheckMenuItem(label=name, draw_as_radio=True, active=name == self.workspace.name)
            item.connect("activate", lambda _i, n=name: self.switch_workspace(n))
            menu.append(item)
        menu.append(Gtk.SeparatorMenuItem())
        for label, action in (("New workspace", self.new_workspace), ("Edit scope", self.edit_scope),
                              ("Verify journal", self.show_journal_check),
                              ("Open workspace folder", self.open_workspace)):
            item = Gtk.MenuItem(label=label)
            item.connect("activate", lambda _i, fn=action: fn())
            menu.append(item)
        menu.show_all()
        menu.popup_at_widget(button, Gdk.Gravity.SOUTH_EAST, Gdk.Gravity.NORTH_EAST, None)

    def open_workspace(self):
        self.workspace.create()
        self.open_uri(GLib.filename_to_uri(self.workspace.path, None))

    def ask_passphrase(self, text, detail=None, confirm=False):
        """Returns the passphrase, or None if cancelled."""
        parent = self if self.get_realized() else None
        dialog = Gtk.MessageDialog(transient_for=parent, modal=True, message_type=Gtk.MessageType.QUESTION,
                                   text=text, secondary_text=detail)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("OK", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.OK)
        entries = []
        for placeholder in ("Passphrase", "Again") if confirm else ("Passphrase",):
            entry = Gtk.Entry(visibility=False, activates_default=True, placeholder_text=placeholder,
                              input_purpose=Gtk.InputPurpose.PASSWORD)
            dialog.get_message_area().pack_start(entry, False, False, 0)
            entries.append(entry)
        dialog.show_all()
        entries[0].grab_focus()
        try:
            while dialog.run() == Gtk.ResponseType.OK:
                values = [entry.get_text() for entry in entries]
                if confirm and values[0] != values[1]:
                    dialog.format_secondary_text("The two entries do not match.")
                elif confirm and len(values[0]) < 10:
                    dialog.format_secondary_text("Use at least 10 characters.")
                elif values[0]:
                    return values[0]
            return None
        finally:
            dialog.destroy()

    def enter_workspace(self, name):
        """Returns the workspace ready to use (unlocked if encrypted), or None."""
        workspace = Workspace(name)
        if not workspace.exists():
            return None
        if workspace.encrypted and name not in self.vaults:
            reason = Vault.problem()
            if reason:
                self.tell(f"{name} is encrypted and cannot be opened here.", reason)
                return None
            vault = Vault(workspace)
            detail = None
            while True:
                passphrase = self.ask_passphrase(f"Unlock workspace {name}", detail)
                if passphrase is None:
                    return None
                try:
                    if vault.unlock(passphrase):
                        break
                except (OSError, ValueError, KeyError) as exc:
                    self.tell("The vault could not be read.", str(exc))
                    return None
                detail = "That passphrase is not right."
            workspace.create()
            try:
                vault.load()
            except Exception as exc:  # a damaged file must not lose the rest
                self.tell("Some files could not be decrypted.", str(exc) or type(exc).__name__)
            self.vaults[name] = vault
        workspace.create()
        return workspace

    def switch_workspace(self, name, open_tab=True):
        if name == self.workspace.name:
            return
        self.save_notes()
        workspace = self.enter_workspace(name)
        if workspace is None:
            return
        self.workspace = workspace
        S.values["workspace"] = name
        S.save()
        self.workspace_button.set_label(name)
        self.load_notes()
        if open_tab:
            self.new_tab()

    def new_workspace(self):
        dialog = Gtk.Dialog(title="New workspace", transient_for=self, modal=True)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Create", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.OK)
        name = Gtk.Entry(activates_default=True, width_chars=28)
        folder = Gtk.FileChooserButton(title="Starting folder", action=Gtk.FileChooserAction.SELECT_FOLDER)
        folder.set_current_folder(self.cwd_of(self.current()) or GLib.get_home_dir())
        grid = Gtk.Grid(column_spacing=18, row_spacing=10, margin=18)
        grid.attach(Gtk.Label(label="Name", xalign=0), 0, 0, 1, 1)
        grid.attach(name, 1, 0, 1, 1)
        grid.attach(Gtk.Label(label="Starting folder", xalign=0), 0, 1, 1, 1)
        grid.attach(folder, 1, 1, 1, 1)
        encrypt = Gtk.CheckButton(label="Encrypt notes, logs, journal and scope with a passphrase")
        reason = Vault.problem()
        if reason:
            encrypt.set_sensitive(False)
            encrypt.set_tooltip_text(reason)
        grid.attach(encrypt, 0, 2, 2, 1)
        hint = Gtk.Label(xalign=0, wrap=True, max_width_chars=44)
        hint.set_text("Notes, session logs and the command journal for this workspace are kept together. "
                      "New tabs open in the starting folder. Encryption can only be chosen now, and a "
                      "forgotten passphrase cannot be recovered.")
        hint.get_style_context().add_class("dim-label")
        grid.attach(hint, 0, 3, 2, 1)
        dialog.get_content_area().add(grid)
        dialog.show_all()
        while dialog.run() == Gtk.ResponseType.OK:
            wanted = name.get_text().strip()
            try:
                workspace = Workspace(wanted)
            except ValueError as exc:
                self.tell("That name will not work.", str(exc))
                continue
            if workspace.exists():
                self.tell(f"A workspace called {wanted} already exists.")
                continue
            passphrase = None
            if encrypt.get_active():
                passphrase = self.ask_passphrase(
                    f"Passphrase for {wanted}", "It is asked for each time the workspace is opened.", confirm=True)
                if passphrase is None:
                    continue
            workspace.create(folder.get_filename() or folder.get_current_folder())
            if passphrase is not None:
                vault = Vault(workspace)
                vault.create(passphrase)
                workspace.create()
                vault.load()
                self.vaults[wanted] = vault
            dialog.destroy()
            self.switch_workspace(wanted)
            return
        dialog.destroy()

    def edit_scope(self):
        workspace = self.workspace
        dialog = Gtk.Dialog(title=f"Scope for {workspace.name}", transient_for=self, modal=True)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Save", Gtk.ResponseType.OK)
        dialog.set_default_size(520, 420)
        try:
            with open(workspace.scope_file, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            text = ("# One entry per line.\n"
                    "# In scope: an address, a CIDR, a range like 10.0.0.5-20, a host name or *.domain\n"
                    "# Excluded, never test: start the line with !\n"
                    "# Not a target, never warn (resolvers, your own servers): start the line with +\n\n")
        view = Gtk.TextView(monospace=True, left_margin=10, right_margin=10, top_margin=8, bottom_margin=8)
        view.get_buffer().set_text(text)
        scroller = Gtk.ScrolledWindow(shadow_type=Gtk.ShadowType.IN, margin=12)
        scroller.add(view)
        hint = Gtk.Label(xalign=0, wrap=True, margin_start=12, margin_end=12, margin_bottom=6)
        hint.set_text("shrike asks before running a command that names an address or host outside this list. "
                      "Host names are matched by name and never looked up. It checks what you type, "
                      "not what a script or tool does on its own.")
        hint.get_style_context().add_class("dim-label")
        area = dialog.get_content_area()
        area.pack_start(scroller, True, True, 0)
        area.pack_start(hint, False, False, 0)
        dialog.show_all()
        if dialog.run() == Gtk.ResponseType.OK:
            buffer = view.get_buffer()
            text = buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), False)
            try:
                workspace.create()
                fd = os.open(workspace.scope_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(text if text.endswith("\n") or not text else text + "\n")
            except OSError as exc:
                self.tell("The scope could not be saved.", str(exc))
            else:
                checker = share_file("scope-check")
                if checker:
                    done = subprocess.run([checker, "--lint", workspace.scope_file],
                                          capture_output=True, text=True, timeout=10, check=False)
                    if done.stdout.strip():
                        lines = "\n".join("line " + row.replace("\t", ": ") for row in done.stdout.splitlines()[:12])
                        self.tell("Some lines could not be read and are being ignored.", lines)
        dialog.destroy()

    def show_journal_check(self):
        try:
            result = verify_journal(self.workspace.journal)
        except OSError:
            self.tell("There is no command journal for this workspace yet.")
            return
        self.tell("Journal check" if result["broken"] is None else "The journal has been altered",
                  describe_journal(result))

    # ---- preferences -----------------------------------------------------

    def preferences(self):
        dialog = Gtk.Dialog(title="Preferences", transient_for=self, modal=True)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Save", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.OK)
        grid = Gtk.Grid(column_spacing=18, row_spacing=10, margin=18)

        font = Gtk.FontButton(font=f"{S.font} {S.number('font_size'):g}")
        font.set_filter_func(lambda family, _face: family.is_monospace())
        colours = {key: Gtk.ColorButton(rgba=rgba(S.values[key])) for key in ("accent", "background", "foreground")}
        scrollback = Gtk.SpinButton.new_with_range(500, 1000000, 500)
        scrollback.set_value(S.number("scrollback"))
        logging = Gtk.Switch(active=S.flag("logging"), halign=Gtk.Align.START)
        paste_warning = Gtk.Switch(active=S.flag("paste_warning"), halign=Gtk.Align.START)
        rows = [
            ("Font", font),
            ("Accent colour", colours["accent"]),
            ("Background", colours["background"]),
            ("Text", colours["foreground"]),
            ("Scrollback lines", scrollback),
            ("Save session logs", logging),
            ("Warn before risky paste", paste_warning),
        ]
        for i, (label, widget) in enumerate(rows):
            grid.attach(Gtk.Label(label=label, xalign=0), 0, i, 1, 1)
            grid.attach(widget, 1, i, 1, 1)
        note = Gtk.Label(xalign=0, wrap=True, max_width_chars=44)
        note.set_text("Logs and the command journal are saved as plain text in the workspace folder. "
                      "The prompt colour updates in new tabs.")
        note.get_style_context().add_class("dim-label")
        grid.attach(note, 0, len(rows), 2, 1)
        dialog.get_content_area().add(grid)
        dialog.show_all()
        if dialog.run() == Gtk.ResponseType.OK:
            desc = Pango.FontDescription(font.get_font())
            S.values["font"] = desc.get_family() or S.font
            S.values["font_size"] = f"{desc.get_size() / Pango.SCALE:g}"
            for key, button in colours.items():
                S.values[key] = to_hex(button.get_rgba())
            S.values["scrollback"] = str(scrollback.get_value_as_int())
            S.values["logging"] = "yes" if logging.get_active() else "no"
            S.values["paste_warning"] = "yes" if paste_warning.get_active() else "no"
            S.save()
            self.apply_settings()
        dialog.destroy()

    def apply_settings(self):
        self.provider.load_from_data(S.css().encode())
        for term in self.all_terminals():
            self.style_terminal(term)
        self.sidebar.queue_draw()

    def toggle_default(self):
        if is_default():
            unset_default()
            message = "shrike is no longer the default terminal."
        elif set_default():
            message = "shrike is now the default terminal for this desktop."
        else:
            message = ("This desktop has no preferred-terminal setting shrike can change.\n"
                       "Set it system-wide instead:\n"
                       "sudo update-alternatives --set x-terminal-emulator /usr/bin/shrike")
        self.tell(message)

    # ---- tabs ------------------------------------------------------------

    @staticmethod
    def cwd_of(term):
        if term is None or not term.child_pid:
            return None
        try:
            return os.readlink(f"/proc/{term.child_pid}/cwd")
        except OSError:
            return None

    def tab_title(self, page):
        path = self.cwd_of(page.active)
        if path is None or path == GLib.get_home_dir():
            return "~"
        return (os.path.basename(path) or "/")[:20]

    def refresh_tabs(self):
        count = self.notebook.get_n_pages()
        titles = [self.tab_title(self.notebook.get_nth_page(i)) for i in range(count)]
        buttons = self.tabs.get_children()
        if len(buttons) != count:
            for button in buttons:
                self.tabs.remove(button)
            buttons = []
            for i in range(count):
                button = Gtk.Button()
                button.set_can_focus(False)
                button.connect("clicked", lambda _b, n=i: self.notebook.set_current_page(n))
                button.connect("button-press-event", self.on_tab_button, i)
                self.tabs.pack_start(button, False, False, 0)
                buttons.append(button)
            self.tabs.show_all()
        active = self.notebook.get_current_page()
        for i, button in enumerate(buttons):
            if button.get_label() != titles[i]:
                button.set_label(titles[i])
            context = button.get_style_context()
            context.add_class("active") if i == active else context.remove_class("active")
        where = titles[active] if 0 <= active < count else ""
        if self.workspace.name != "default":
            where = f"{where} [{self.workspace.name}]"
        self.set_title(f"{where} - shrike" if where else "shrike")
        return False

    def on_tab_button(self, _button, event, index):
        if event.button == Gdk.BUTTON_MIDDLE:
            self.close_tab(index)
            return True
        return False

    def tick(self):
        self.stats.sample()
        self.check_vpn()
        self.sidebar.scope = self.workspace.scope_summary()
        self.ticks = getattr(self, "ticks", 0) + 1
        if self.ticks % 5 == 0:
            for vault in self.vaults.values():
                vault.sync()
        if self.sidebar.get_visible():
            self.sidebar.queue_draw()
        self.refresh_tabs()
        return True

    def zoom(self, factor):
        self.font_scale = 1.0 if factor is None else max(0.6, min(self.font_scale * factor, 2.5))
        for term in self.all_terminals():
            term.set_font_scale(self.font_scale)

    # ---- input -----------------------------------------------------------

    @staticmethod
    def link_at(term, event):
        """Returns (link, labelled). A labelled link's visible text is not its destination."""
        link = term.hyperlink_check_event(event)
        if link:
            return link, True
        match, tag = term.match_check_event(event)
        return (match, False) if match and tag == term.url_tag else (None, False)

    def open_uri(self, uri):
        try:
            Gtk.show_uri_on_window(self, uri, Gdk.CURRENT_TIME)
        except GLib.Error as exc:
            self.tell("Could not open it.", exc.message)

    def open_link(self, link, labelled=False):
        """Opens web and mail links only, and shows where a link really goes when that is not obvious."""
        try:
            scheme = urlsplit(link).scheme.lower()
        except ValueError:
            scheme = ""
        if scheme not in SAFE_SCHEMES:
            self.tell("shrike only opens web and mail links.", printable(link))
            return
        host = link_host(link)
        if labelled or not link.isascii() or (scheme != "mailto" and not host):
            detail = printable(link) + (f"\n\nHost: {host}" if host else "")
            if not self.ask("Open this link?", detail, "Open"):
                return
        self.open_uri(link)

    def paste(self, term, selection=Gdk.SELECTION_CLIPBOARD):
        text = Gtk.Clipboard.get(selection).wait_for_text()
        if not text:
            return
        text, hidden = clean_paste(text)
        lines = text.rstrip("\n").count("\n") + 1
        if S.flag("paste_warning") and (hidden or "\n" in text):
            if not self.confirm_paste(text, hidden, lines):
                term.grab_focus()
                return
        if hasattr(term, "paste_text"):
            term.paste_text(text)
        else:
            term.feed_child(text.replace("\n", "\r").encode())
        term.grab_focus()

    def confirm_paste(self, text, hidden, lines):
        reasons = []
        if "\n" in text:
            reasons.append("It contains a line break, so the shell can run it as soon as it is pasted."
                           if lines == 1 else
                           f"It has {lines} lines. Each line can run as soon as it is pasted.")
        if hidden:
            reasons.append(f"{hidden} hidden character{'s were' if hidden != 1 else ' was'} found and removed.")
        dialog = Gtk.MessageDialog(
            transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
            text="Paste this?", secondary_text=" ".join(reasons))
        preview = Gtk.TextView(editable=False, cursor_visible=False, monospace=True,
                               left_margin=8, right_margin=8, top_margin=6, bottom_margin=6)
        shown = "\n".join(text.split("\n")[:40])[:4000]
        preview.get_buffer().set_text(shown + ("\n..." if len(shown) < len(text.rstrip("\n")) else ""))
        scroller = Gtk.ScrolledWindow(min_content_height=140, min_content_width=520,
                                      shadow_type=Gtk.ShadowType.IN)
        scroller.add(preview)
        dialog.get_message_area().pack_start(scroller, True, True, 0)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Paste", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        dialog.show_all()
        answer = dialog.run()
        dialog.destroy()
        return answer == Gtk.ResponseType.OK

    def on_button(self, term, event):
        link, labelled = self.link_at(term, event)
        if event.button == Gdk.BUTTON_PRIMARY and link and event.state & Gdk.ModifierType.CONTROL_MASK:
            self.open_link(link, labelled)
            return True
        if event.button == Gdk.BUTTON_MIDDLE:
            term.grab_focus()
            self.paste(term, Gdk.SELECTION_PRIMARY)
            return True
        if event.button != Gdk.BUTTON_SECONDARY:
            return False
        term.grab_focus()
        clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        entries = []
        if link:
            entries += [("Open link", lambda: self.open_link(link, labelled), True),
                        ("Copy link", lambda: clipboard.set_text(link, -1), True), None]
        entries += [
            ("Copy", lambda: term.copy_clipboard_format(Vte.Format.TEXT), term.get_has_selection()),
            ("Paste", lambda: self.paste(term), True),
            ("Find", self.show_find, True),
            None,
            ("New tab", self.new_tab, True),
            ("Split right", lambda: self.split(Gtk.Orientation.HORIZONTAL), True),
            ("Split down", lambda: self.split(Gtk.Orientation.VERTICAL), True),
            ("Close pane", lambda: self.close_pane(term), True),
            None,
            ("Hide sidebar" if self.sidebar.get_visible() else "Show sidebar", self.toggle_sidebar, True),
            ("Hide notes" if self.notes_panel.get_visible() else "Show notes", self.toggle_notes, True),
            ("Open workspace folder", self.open_workspace, True),
            None,
            ("Preferences", self.preferences, True),
            ("Stop using as default terminal" if is_default() else "Use as default terminal",
             self.toggle_default, True),
        ]
        menu = Gtk.Menu()
        for entry in entries:
            if entry is None:
                menu.append(Gtk.SeparatorMenuItem())
                continue
            label, action, enabled = entry
            item = Gtk.MenuItem(label=label)
            item.set_sensitive(enabled)
            item.connect("activate", lambda _i, fn=action: fn())
            menu.append(item)
        menu.show_all()
        menu.popup_at_pointer(event)
        return True

    def on_key(self, _widget, event):
        ctrl = event.state & Gdk.ModifierType.CONTROL_MASK
        shift = event.state & Gdk.ModifierType.SHIFT_MASK
        alt = event.state & Gdk.ModifierType.MOD1_MASK
        key = (Gdk.keyval_name(event.keyval) or "").lower()
        term = self.current()
        count = self.notebook.get_n_pages()
        if key == "f11":
            gdk_window = self.get_window()
            if gdk_window and gdk_window.get_state() & Gdk.WindowState.FULLSCREEN:
                self.unfullscreen()
            else:
                self.fullscreen()
        elif alt and not ctrl and key in ("left", "up"):
            return self.focus_next(-1)
        elif alt and not ctrl and key in ("right", "down"):
            return self.focus_next(1)
        elif ctrl and shift and key == "c" and term.has_focus():
            term.copy_clipboard_format(Vte.Format.TEXT)
        elif ctrl and shift and key in ("v", "insert") and term.has_focus():
            self.paste(term)
        elif shift and key == "insert" and term.has_focus():
            self.paste(term, Gdk.SELECTION_PRIMARY)
        elif ctrl and shift and key == "f":
            self.show_find()
        elif ctrl and shift and key == "t":
            self.new_tab()
        elif ctrl and shift and key == "d":
            self.split(Gtk.Orientation.HORIZONTAL)
        elif ctrl and shift and key == "e":
            self.split(Gtk.Orientation.VERTICAL)
        elif ctrl and shift and key == "w":
            self.close_pane()
        elif ctrl and shift and key == "b":
            self.toggle_sidebar()
        elif ctrl and shift and key == "n":
            self.toggle_notes()
        elif ctrl and key == "comma":
            self.preferences()
        elif ctrl and key in ("page_down", "next"):
            self.notebook.set_current_page((self.notebook.get_current_page() + 1) % count)
        elif ctrl and key in ("page_up", "prior"):
            self.notebook.set_current_page((self.notebook.get_current_page() - 1) % count)
        elif ctrl and key in ("plus", "equal", "kp_add"):
            self.zoom(1.1)
        elif ctrl and key in ("minus", "kp_subtract"):
            self.zoom(1 / 1.1)
        elif ctrl and key == "0":
            self.zoom(None)
        else:
            return False
        return True


def parse_args(argv):
    """Returns (action, command, cwd, workspace). Everything after -e, -x or -- is the command."""
    action, command, cwd, workspace = "run", None, None, None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-e", "-x", "--"):
            command = argv[i + 1:] or None
            break
        if arg in ("--set-default", "--unset-default", "--version", "-h", "--help"):
            action = arg.lstrip("-")
        elif arg == "--verify-journal" and i + 1 < len(argv):
            i += 1
            action, cwd = "verify-journal", argv[i]
        elif arg.startswith("--working-directory="):
            cwd = arg.split("=", 1)[1]
        elif arg == "--working-directory" and i + 1 < len(argv):
            i += 1
            cwd = argv[i]
        elif arg.startswith("--workspace="):
            workspace = arg.split("=", 1)[1]
        elif arg == "--workspace" and i + 1 < len(argv):
            i += 1
            workspace = argv[i]
        else:
            print(f"shrike: unknown option {arg}", file=sys.stderr)
            sys.exit(2)
        i += 1
    return action, command, cwd, workspace


def main():
    action, command, cwd, workspace = parse_args(sys.argv[1:])
    if workspace is not None:
        try:
            Workspace(workspace)
        except ValueError as exc:
            print(f"shrike: bad workspace name: {exc}", file=sys.stderr)
            sys.exit(2)
    if action in ("h", "help"):
        print(__doc__.strip())
    elif action == "version":
        print(f"shrike {VERSION}")
    elif action == "verify-journal":
        try:
            result = verify_journal(cwd)
        except OSError as exc:
            print(f"shrike: {exc}", file=sys.stderr)
            sys.exit(2)
        print(describe_journal(result))
        sys.exit(1 if result["broken"] is not None else 0)
    elif action == "set-default":
        changed = set_default()
        if changed:
            print("shrike is now the default terminal for: " + ", ".join(changed))
        else:
            print("No desktop preferred-terminal setting found.")
        print("For programs that call x-terminal-emulator, also run:\n"
              f"  sudo update-alternatives --set x-terminal-emulator {shutil.which('shrike') or '/usr/bin/shrike'}")
    elif action == "unset-default":
        restored = unset_default()
        print("Restored the previous default terminal." if restored else "shrike was not the default.")
        print("If you changed x-terminal-emulator, undo it with:\n"
              "  sudo update-alternatives --auto x-terminal-emulator")
    else:
        window = Window(command=command, cwd=cwd, workspace=workspace)
        atexit.register(window.shutdown)
        window.show_all()
        Gtk.main()


if __name__ == "__main__":
    main()
