#!/usr/bin/env python3
"""
bycatch - a small honeypot you can read in one sitting.

Four baits: SSH, HTTP, Telnet and FTP. Every connection becomes one JSON line in
a log file, and `python3 bycatch.py report` turns that log into a summary you
can actually read: who connected, from where, and what they tried.

Standard library only. Listens on 127.0.0.1 by default.
Read the whole file: it is meant to be read, not just run.
"""

import argparse
import json
import os
import re
import signal
import socket
import sys
import threading
import time
import urllib.parse
from collections import Counter
from datetime import datetime, timezone

VERSION = "1.0.0"

DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORTS = {"ssh": 2222, "http": 8080, "telnet": 2323, "ftp": 2121}
DEFAULT_LOG = os.path.join("logs", "bycatch.log")

MAX_HEADER_BYTES = 8192     # biggest request we will read from one connection
MAX_BODY_BYTES = 4096       # biggest POST body we will read
MAX_CONNECTIONS = 64        # connections handled at the same time
IDLE_TIMEOUT = 15.0         # seconds a silent client may sit there
HANDSHAKE_TIME = 6.0        # seconds we let an SSH client send its key exchange


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def iso_now():
    """Current time in UTC, seconds precision, the format used in the log."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean(text):
    """Drop telnet option negotiation and control bytes from what we read."""
    text = re.sub(r"\xff[\xfb-\xfe].", "", text, flags=re.DOTALL)
    return "".join(ch for ch in text if ch == "\t" or ch >= " ")


def recv_until(conn, marker, limit):
    """Read until `marker` shows up, the peer closes, or `limit` bytes arrive."""
    data = b""
    while marker not in data and len(data) < limit:
        chunk = conn.recv(min(1024, limit - len(data)))
        if not chunk:
            break
        data += chunk
    return data


def recv_exact(conn, size):
    """Read up to `size` bytes."""
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def read_line(conn, limit=512):
    """Read one line, one byte at a time, and return it as clean text.

    Byte at a time looks slow, and it is: it is also the only way to stop at
    the newline without swallowing whatever the client sent after it, which
    matters when a scanner sends a username and a password in one packet.
    """
    data = b""
    while len(data) < limit:
        chunk = conn.recv(1)
        if not chunk or chunk in (b"\n", b"\r"):
            if not chunk:
                break
            if chunk == b"\r":
                peek = conn.recv(1)
                if peek not in (b"\n", b""):
                    data += peek
            break
        data += chunk
    return clean(data.decode("utf-8", "replace")).strip()


def parse_form(body):
    """Pull a username and a password out of a form body, if they are there."""
    try:
        fields = urllib.parse.parse_qs(body, keep_blank_values=True, max_num_fields=20)
    except ValueError:
        return {}
    found = {}
    for key in ("username", "user", "login", "uname", "user_name", "email"):
        if key in fields:
            found["username"] = fields[key][0]
            break
    for key in ("password", "pass", "passwd", "pwd", "pass_word"):
        if key in fields:
            found["password"] = fields[key][0]
            break
    return found


# --------------------------------------------------------------------------
# the log
# --------------------------------------------------------------------------

class EventLog:
    """Appends one JSON object per line to a file, and one short line to stdout.

    The file is created with mode 0600 inside a 0700 directory: a honeypot log
    holds attacker IPs, credentials and payloads, so nobody else on the box
    needs to read it.
    """

    def __init__(self, path, console=True):
        self.path = path
        self.console = console
        self.lock = threading.Lock()
        self.count = 0
        self._closed = False
        self.recent = []  # kept for the summary printed when you press Ctrl-C

        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._file = os.fdopen(fd, "a", encoding="utf-8", buffering=1)

    def write(self, service, event, peer, message="", **fields):
        record = {
            "ts": iso_now(),
            "service": service,
            "event": event,
            "src_ip": peer[0],
            "src_port": peer[1],
            "message": message,
        }
        for key, value in fields.items():
            if value not in (None, "", []):
                record[key] = value

        line = json.dumps(record, ensure_ascii=False)
        with self.lock:
            if not self._closed:
                self._file.write(line + "\n")
            self.count += 1
            if len(self.recent) < 5000:
                self.recent.append(record)
            if self.console:
                print(console_line(record), flush=True)
        return record

    def close(self):
        with self.lock:
            self._closed = True
            self._file.close()


def console_line(record):
    """One readable line per event, the way you watch the thing live."""
    clock = record["ts"][11:19]
    where = "%s:%s" % (record["src_ip"], record["src_port"])
    return "%-8s %-9s %-21s %s" % (clock, record["service"], where, record["message"])


# --------------------------------------------------------------------------
# the baits
# --------------------------------------------------------------------------

class Bait(threading.Thread):
    """A listening socket plus one thread per connection.

    Subclasses only implement handle(). Everything else here is the boring
    part: accept, timeouts, a cap on how many connections run at once, and
    making sure a broken client cannot take the process down.
    """

    name = "bait"

    def __init__(self, host, port, log):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.log = log
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._sock = None
        self._stopped = threading.Event()

    def bind(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
            sock.listen(50)
        except OSError:
            sock.close()
            raise
        self._sock = sock
        self.port = sock.getsockname()[1]  # resolves port 0 to the real port
        return self

    def run(self):
        while not self._stopped.is_set():
            try:
                conn, peer = self._sock.accept()
            except OSError:
                break
            if not self.slots.acquire(blocking=False):
                conn.close()  # too many at once: drop it rather than pile up
                continue
            threading.Thread(target=self._serve, args=(conn, peer), daemon=True).start()

    def _serve(self, conn, peer):
        try:
            conn.settimeout(IDLE_TIMEOUT)
            self.handle(conn, peer)
        except (socket.timeout, ConnectionError, OSError):
            pass  # scanners hang up all the time; that is not an error here
        except Exception as exc:  # a bug should be logged, not kill the bait
            self.log.write(self.name, "error", peer, "%s: %s" % (type(exc).__name__, exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self.slots.release()

    def handle(self, conn, peer):
        raise NotImplementedError

    def stop(self):
        self._stopped.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass


class SSHBait(Bait):
    """Pretends to be an OpenSSH server. Records the client's version string.

    It stops after the version exchange: everything past that is encrypted key
    exchange, so a small honeypot cannot see usernames or passwords here. That
    is the honest limit of this bait, and the reason Cowrie exists.
    """

    name = "ssh"
    BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n"

    def handle(self, conn, peer):
        conn.sendall(self.BANNER)
        client = read_line(conn, 255)
        if not client:
            self.log.write("ssh", "connect", peer, "opened a connection and left")
            return
        self.log.write("ssh", "banner", peer, client, client_version=client)

        received = 0
        deadline = time.time() + HANDSHAKE_TIME
        conn.settimeout(2.0)
        while time.time() < deadline and received < 65536:
            try:
                chunk = conn.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            received += len(chunk)
        self.log.write(
            "ssh", "handshake", peer,
            "%d bytes of key exchange, then closed" % received,
            bytes_received=received,
        )


class HTTPBait(Bait):
    """A small web server that logs what was asked for and captures logins."""

    name = "http"

    # Paths that tell you the visitor is looking for something to break into.
    INTERESTING = (
        "wp-login", "wp-admin", "xmlrpc", "phpmyadmin", ".env", ".git",
        "admin", "manager/html", "shell", "config", "setup", "actuator",
    )

    LOGIN_PAGE = (
        b"<!doctype html><html><head><title>Sign in</title>"
        b"<style>body{font-family:system-ui;max-width:22rem;margin:12vh auto}"
        b"input,button{display:block;width:100%;margin:.4rem 0;padding:.5rem}</style>"
        b"</head><body><h1>Sign in</h1>"
        b"<form method=post action=/login>"
        b"<input name=username placeholder=Username autocomplete=username>"
        b"<input name=password type=password placeholder=Password autocomplete=current-password>"
        b"<button>Sign in</button></form></body></html>"
    )

    def handle(self, conn, peer):
        raw = recv_until(conn, b"\r\n\r\n", MAX_HEADER_BYTES)
        if not raw:
            self.log.write("http", "connect", peer, "opened a connection and left")
            return

        head_bytes, _, leftover = raw.partition(b"\r\n\r\n")
        head = head_bytes.decode("utf-8", "replace")
        lines = head.split("\r\n")
        request = lines[0].split()
        method = request[0] if request else ""
        path = request[1] if len(request) > 1 else ""

        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()

        user_agent = headers.get("user-agent", "")
        self.log.write(
            "http", "request", peer, "%s %s" % (method, path),
            method=method, path=path, user_agent=user_agent,
            host=headers.get("host", ""),
        )

        lowered = path.lower()
        for needle in self.INTERESTING:
            if needle in lowered:
                self.log.write(
                    "http", "probe", peer, "looking for %s" % needle,
                    path=path, matched=needle,
                )
                break

        body = ""
        length = headers.get("content-length", "")
        if length.isdigit() and 0 < int(length) <= MAX_BODY_BYTES:
            body_bytes = leftover + recv_exact(conn, max(0, int(length) - len(leftover)))
            body = body_bytes[:int(length)].decode("utf-8", "replace")

        if body:
            creds = parse_form(body)
            if creds.get("username") or creds.get("password"):
                self.log.write(
                    "http", "credentials", peer,
                    "login %s:%s" % (creds.get("username", ""), creds.get("password", "")),
                    username=creds.get("username", ""), password=creds.get("password", ""),
                    path=path,
                )

        if method == "POST":
            conn.sendall(http_response(401, b"<h1>Login failed</h1>"))
        else:
            conn.sendall(http_response(200, self.LOGIN_PAGE))


def http_response(status, body):
    reason = {200: "OK", 401: "Unauthorized", 404: "Not Found"}.get(status, "OK")
    head = (
        "HTTP/1.1 %d %s\r\n"
        "Server: nginx/1.18.0 (Ubuntu)\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n" % (status, reason, len(body))
    )
    return head.encode() + body


class TelnetBait(Bait):
    """A login prompt on a plain socket. Captures whatever is typed into it."""

    name = "telnet"

    def handle(self, conn, peer):
        conn.sendall(b"\r\nUbuntu 22.04.3 LTS\r\n\r\nlogin: ")
        username = read_line(conn, 128)
        if not username:
            self.log.write("telnet", "connect", peer, "connected, no username")
            return
        conn.sendall(b"Password: ")
        password = read_line(conn, 128)
        self.log.write(
            "telnet", "credentials", peer,
            "login %s:%s" % (username, password),
            username=username, password=password,
        )
        conn.sendall(b"\r\nLogin incorrect\r\n")


class FTPBait(Bait):
    """An FTP server that says the password is wrong, after writing it down."""

    name = "ftp"

    def handle(self, conn, peer):
        conn.sendall(b"220 (vsFTPd 3.0.5)\r\n")
        username = ""
        for _ in range(8):
            line = read_line(conn, 256)
            if not line:
                break
            command, _, argument = line.partition(" ")
            command = command.upper()
            if command == "USER":
                username = argument
                conn.sendall(b"331 Please specify the password.\r\n")
            elif command == "PASS":
                self.log.write(
                    "ftp", "credentials", peer,
                    "login %s:%s" % (username, argument),
                    username=username, password=argument,
                )
                conn.sendall(b"530 Login incorrect.\r\n")
                return
            elif command == "QUIT":
                conn.sendall(b"221 Goodbye.\r\n")
                return
            else:
                conn.sendall(b"530 Please login with USER and PASS.\r\n")
        self.log.write("ftp", "connect", peer, "connected, no login attempt")


BAITS = {"ssh": SSHBait, "http": HTTPBait, "telnet": TelnetBait, "ftp": FTPBait}


# --------------------------------------------------------------------------
# the report: turning the log into something a beginner can read
# --------------------------------------------------------------------------

def load_events(path):
    """Read the JSONL log back. Bad lines are skipped, not fatal."""
    events = []
    if not os.path.exists(path):
        return events
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def pretty_time(stamp):
    """2026-12-30T06:20:11+00:00 -> 2026-12-30 06:20:11"""
    return stamp.replace("T", " ")[:19]


def human_duration(seconds):
    seconds = int(max(seconds, 0))
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm %02ds" % (seconds // 60, seconds % 60)
    return "%dh %02dm" % (seconds // 3600, (seconds % 3600) // 60)


def span_seconds(events):
    stamps = [event.get("ts", "") for event in events if event.get("ts")]
    if len(stamps) < 2:
        return 0
    stamps.sort()
    try:
        start = datetime.fromisoformat(stamps[0])
        end = datetime.fromisoformat(stamps[-1])
    except ValueError:
        return 0
    return (end - start).total_seconds()


def build_report(events, path="", top=5):
    """The whole summary as a string. No printing here, so it is easy to test."""
    if not events:
        return (
            "bycatch report\n"
            "  no events yet in %s\n"
            "  start the honeypot with: python3 bycatch.py\n" % (path or "the log")
        )

    lines = ["bycatch report"]
    if path:
        lines.append("  log      %s" % path)

    stamps = sorted(event.get("ts", "") for event in events if event.get("ts"))
    if stamps:
        lines.append(
            "  window   %s -> %s (%s)"
            % (pretty_time(stamps[0]), pretty_time(stamps[-1]), human_duration(span_seconds(events)))
        )

    services = Counter(event.get("service", "?") for event in events)
    lines.append(
        "  events   %d   %s"
        % (len(events), "  ".join("%s %d" % (name, count) for name, count in services.most_common()))
    )

    sources = Counter(event.get("src_ip", "?") for event in events)
    lines.append("")
    lines.append("  sources  %d unique address%s" % (len(sources), "" if len(sources) == 1 else "es"))
    seen = {}
    for event in events:
        address = event.get("src_ip", "?")
        stamp = event.get("ts", "")
        first, last = seen.get(address, (stamp, stamp))
        seen[address] = (min(first, stamp), max(last, stamp))
    for address, count in sources.most_common(top):
        first, last = seen.get(address, ("", ""))
        lines.append(
            "    %3d events  %-15s  %s -> %s"
            % (count, address, first[11:19], last[11:19])
        )

    tried = {
        "usernames": Counter(event.get("username") for event in events if event.get("username")),
        "passwords": Counter(event.get("password") for event in events if event.get("password")),
        "http paths": Counter(
            event.get("path") for event in events
            if event.get("path") and event.get("event") == "request"
        ),
        "user agents": Counter(event.get("user_agent") for event in events if event.get("user_agent")),
        "ssh clients": Counter(event.get("client_version") for event in events if event.get("client_version")),
    }
    if any(tried.values()):
        lines.append("")
        lines.append("  what they tried")
    for label, counter in tried.items():
        if not counter:
            continue
        listing = ", ".join("%s (%d)" % (value, count) for value, count in counter.most_common(top))
        lines.append("    %-12s %s" % (label, listing))

    credentials = [event for event in events if event.get("event") == "credentials"]
    if credentials:
        lines.append("")
        lines.append("  credential attempts: %d" % len(credentials))
        for event in credentials[:top]:
            lines.append(
                "    %s  %-15s %-6s %s:%s"
                % (
                    pretty_time(event.get("ts", ""))[11:],
                    event.get("src_ip", "?"),
                    event.get("service", "?"),
                    event.get("username", ""),
                    event.get("password", ""),
                )
            )

    lines.append("")
    lines.append("  raw log: %s" % (path or "logs/bycatch.log"))
    return "\n".join(lines)


def session_summary(events):
    """The short block printed when you stop the honeypot with Ctrl-C."""
    if not events:
        return "stopped. nothing was captured."
    sources = Counter(event.get("src_ip", "?") for event in events)
    services = Counter(event.get("service", "?") for event in events)
    credentials = [event for event in events if event.get("event") == "credentials"]
    lines = [
        "stopped. %d events from %d address%s in %s"
        % (len(events), len(sources), "" if len(sources) == 1 else "es", human_duration(span_seconds(events))),
        "  by service: %s" % ", ".join("%s %d" % (name, count) for name, count in services.most_common()),
    ]
    if credentials:
        lines.append("  credential attempts: %d" % len(credentials))
    lines.append(
        "  top sources: %s"
        % ", ".join("%s (%d)" % (address, count) for address, count in sources.most_common(3))
    )
    return "\n".join(lines)


# --------------------------------------------------------------------------
# the command line
# --------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="bycatch",
        description="A small honeypot: SSH, HTTP, Telnet and FTP baits that log who "
                    "connected and what they tried.",
    )
    parser.add_argument("--version", action="version", version="bycatch " + VERSION)
    commands = parser.add_subparsers(dest="command")

    run = commands.add_parser("run", help="start the honeypot (this is the default)")
    run.add_argument("--bind", default=DEFAULT_BIND,
                     help="address to listen on (default 127.0.0.1; 0.0.0.0 exposes it to the network)")
    run.add_argument("--service", action="append", choices=sorted(BAITS),
                     help="only start this bait (repeatable). Default: all four")
    run.add_argument("--ports", default="", metavar="NAME=PORT,...",
                     help="change some ports, e.g. --ports http=8081,ssh=2200")
    run.add_argument("--log", default=DEFAULT_LOG, help="log file (default %s)" % DEFAULT_LOG)
    run.add_argument("--quiet", action="store_true", help="write to the log only, no console lines")
    run.add_argument("--allow-privileged", action="store_true",
                     help="allow ports below 1024 (you will need root, and you probably should not)")

    report = commands.add_parser("report", help="summarise a log file")
    report.add_argument("--log", default=DEFAULT_LOG, help="log file (default %s)" % DEFAULT_LOG)
    report.add_argument("--top", type=int, default=5, help="how many entries per list (default 5)")
    return parser


def cmd_run(args):
    host = args.bind
    selected = args.service or list(DEFAULT_PORTS)
    ports = dict(DEFAULT_PORTS)

    for item in filter(None, (piece.strip() for piece in args.ports.split(","))):
        name, _, value = item.partition("=")
        name = name.strip()
        if name not in DEFAULT_PORTS or not value.strip().isdigit():
            print("--ports wants name=port pairs, got %r" % item, file=sys.stderr)
            return 2
        ports[name] = int(value)

    for name in selected:
        if ports[name] < 1024 and not args.allow_privileged:
            print(
                "refusing to listen on privileged port %d for %s. Pick a port above 1023, "
                "or pass --allow-privileged if you really mean it." % (ports[name], name),
                file=sys.stderr,
            )
            return 2

    if host not in ("127.0.0.1", "localhost", "::1"):
        print(
            "\n  WARNING: listening on %s, not localhost.\n"
            "  Anything that can reach this address can reach the baits, and whatever\n"
            "  you capture is your responsibility. Read docs/is-it-legal.md first.\n" % host,
            file=sys.stderr,
        )

    log = EventLog(args.log, console=not args.quiet)
    baits = []
    for name in selected:
        bait = BAITS[name](host, ports[name], log)
        try:
            bait.bind()
        except OSError as exc:
            print("could not listen on %s:%d for %s: %s" % (host, ports[name], name, exc),
                  file=sys.stderr)
            continue
        baits.append(bait)

    if not baits:
        print("no bait could start, nothing to do", file=sys.stderr)
        log.close()
        return 1

    print("bycatch %s - %d bait%s listening" % (VERSION, len(baits), "" if len(baits) == 1 else "s"))
    for bait in baits:
        print("  %-7s %s:%d" % (bait.name, host, bait.port))
    print("logging to %s (mode 600). Ctrl-C to stop.\n" % os.path.abspath(args.log))

    for bait in baits:
        bait.start()

    stop = threading.Event()

    def handle_signal(signum, frame):
        stop.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)
    while not stop.is_set():
        time.sleep(0.2)

    for bait in baits:
        bait.stop()
    time.sleep(0.2)
    print("\n" + session_summary(log.recent))
    log.close()
    return 0


def cmd_report(args):
    events = load_events(args.log)
    print(build_report(events, path=args.log, top=args.top))
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0].startswith("-"):
        argv = ["run"] + argv
    args = build_parser().parse_args(argv)
    if args.command == "report":
        return cmd_report(args)
    return cmd_run(args)


if __name__ == "__main__":
    sys.exit(main())
