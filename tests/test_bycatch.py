"""Tests for bycatch. Run them with: python3 -m unittest discover -s tests -v

Every test here starts a real bait on 127.0.0.1 on a free port and talks to it
over a real socket, so a passing suite means the thing actually works, not just
that the functions return something.
"""

import argparse
import json
import os
import socket
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bycatch


def start(bait_class, tmpdir):
    """Start one bait on a free port and return (bait, log)."""
    log = bycatch.EventLog(os.path.join(tmpdir, "test.log"), console=False)
    bait = bait_class("127.0.0.1", 0, log)
    bait.bind()
    bait.start()
    return bait, log


def connect(port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.settimeout(5)
    return sock


def read_until(sock, marker, limit=8192):
    data = b""
    while marker not in data and len(data) < limit:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
    return data


class BaitTestCase(unittest.TestCase):
    bait_class = None

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.bait, self.log = start(self.bait_class, self.tmpdir)

    def tearDown(self):
        self.bait.stop()
        self.log.close()

    def events(self, name=None):
        records = list(self.log.recent)
        if name is None:
            return records
        return [record for record in records if record["event"] == name]


class TestSSHBait(BaitTestCase):
    bait_class = bycatch.SSHBait

    def test_sends_openssh_banner_and_logs_client_version(self):
        sock = connect(self.bait.port)
        try:
            banner = read_until(sock, b"\n")
            self.assertTrue(banner.startswith(b"SSH-2.0-OpenSSH_"), banner)
            sock.sendall(b"SSH-2.0-libssh2_1.11.0\r\n")
            sock.sendall(b"\x00\x00\x00\x2c\x14" + b"\x00" * 40)  # fake key exchange bytes
            banner_events = self.events("banner")
            for _ in range(50):
                if banner_events:
                    break
                import time
                time.sleep(0.05)
                banner_events = self.events("banner")
            self.assertEqual(len(banner_events), 1)
            self.assertEqual(banner_events[0]["client_version"], "SSH-2.0-libssh2_1.11.0")
            self.assertEqual(banner_events[0]["src_ip"], "127.0.0.1")
        finally:
            sock.close()

    def test_silent_client_is_logged_as_connect(self):
        sock = connect(self.bait.port)
        sock.close()
        import time
        for _ in range(50):
            if self.events("connect"):
                break
            time.sleep(0.05)
        self.assertEqual(len(self.events("connect")), 1)


class TestHTTPBait(BaitTestCase):
    bait_class = bycatch.HTTPBait

    def test_serves_a_login_page_and_logs_the_request(self):
        sock = connect(self.bait.port)
        try:
            sock.sendall(b"GET /index.html HTTP/1.1\r\nHost: decoy\r\n"
                         b"User-Agent: test-agent/1.0\r\n\r\n")
            response = read_until(sock, b"</html>")
            self.assertIn(b"200 OK", response)
            self.assertIn(b"<form", response)
        finally:
            sock.close()

        requests = self.events("request")
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["path"], "/index.html")
        self.assertEqual(requests[0]["method"], "GET")
        self.assertEqual(requests[0]["user_agent"], "test-agent/1.0")

    def test_flags_a_path_that_only_a_scanner_asks_for(self):
        sock = connect(self.bait.port)
        try:
            sock.sendall(b"GET /.env HTTP/1.1\r\nHost: decoy\r\n\r\n")
            read_until(sock, b"</html>")
        finally:
            sock.close()

        probes = self.events("probe")
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0]["matched"], ".env")

    def test_captures_a_posted_login(self):
        body = b"username=root&password=toor"
        sock = connect(self.bait.port)
        try:
            sock.sendall(
                b"POST /login HTTP/1.1\r\nHost: decoy\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
            )
            response = read_until(sock, b"</h1>")
            self.assertIn(b"401", response)
        finally:
            sock.close()

        credentials = self.events("credentials")
        self.assertEqual(len(credentials), 1)
        self.assertEqual(credentials[0]["username"], "root")
        self.assertEqual(credentials[0]["password"], "toor")

    def test_does_not_read_an_enormous_body(self):
        sock = connect(self.bait.port)
        try:
            sock.sendall(b"POST /login HTTP/1.1\r\nHost: decoy\r\nContent-Length: 999999\r\n\r\n")
            read_until(sock, b"</h1>")
        finally:
            sock.close()
        self.assertEqual(self.events("credentials"), [])


class TestTelnetBait(BaitTestCase):
    bait_class = bycatch.TelnetBait

    def test_captures_username_and_password(self):
        sock = connect(self.bait.port)
        try:
            self.assertIn(b"login:", read_until(sock, b"login: "))
            sock.sendall(b"admin\r\n")
            self.assertIn(b"Password:", read_until(sock, b"Password: "))
            sock.sendall(b"hunter2\r\n")
            self.assertIn(b"Login incorrect", read_until(sock, b"incorrect"))
        finally:
            sock.close()

        credentials = self.events("credentials")
        self.assertEqual(len(credentials), 1)
        self.assertEqual(credentials[0]["username"], "admin")
        self.assertEqual(credentials[0]["password"], "hunter2")
        self.assertEqual(credentials[0]["service"], "telnet")


class TestFTPBait(BaitTestCase):
    bait_class = bycatch.FTPBait

    def test_captures_username_and_password(self):
        sock = connect(self.bait.port)
        try:
            self.assertIn(b"220", read_until(sock, b"\n"))
            sock.sendall(b"USER ftpuser\r\n")
            self.assertIn(b"331", read_until(sock, b"\n"))
            sock.sendall(b"PASS s3cret\r\n")
            self.assertIn(b"530", read_until(sock, b"\n"))
        finally:
            sock.close()

        credentials = self.events("credentials")
        self.assertEqual(len(credentials), 1)
        self.assertEqual(credentials[0]["username"], "ftpuser")
        self.assertEqual(credentials[0]["password"], "s3cret")


class TestLog(unittest.TestCase):
    def test_writes_one_json_object_per_line_with_safe_permissions(self):
        tmpdir = tempfile.mkdtemp()
        path = os.path.join(tmpdir, "nested", "bycatch.log")
        log = bycatch.EventLog(path, console=False)
        log.write("http", "request", ("203.0.113.9", 5555), "GET /", path="/", user_agent="curl")
        log.close()

        with open(path, encoding="utf-8") as handle:
            lines = [line for line in handle.read().splitlines() if line]
        self.assertEqual(len(lines), 1)
        record = json.loads(lines[0])
        self.assertEqual(record["service"], "http")
        self.assertEqual(record["src_ip"], "203.0.113.9")
        self.assertEqual(record["path"], "/")
        self.assertIn("ts", record)

        file_mode = os.stat(path).st_mode & 0o777
        dir_mode = os.stat(os.path.dirname(path)).st_mode & 0o777
        self.assertEqual(file_mode, 0o600, "log file must not be world readable")
        self.assertEqual(dir_mode, 0o700, "log directory must not be world readable")

    def test_empty_fields_are_dropped(self):
        tmpdir = tempfile.mkdtemp()
        log = bycatch.EventLog(os.path.join(tmpdir, "x.log"), console=False)
        record = log.write("ssh", "connect", ("127.0.0.1", 1), "hi", user_agent="", username=None)
        log.close()
        self.assertNotIn("user_agent", record)
        self.assertNotIn("username", record)

    def test_console_line_is_short_and_readable(self):
        line = bycatch.console_line({
            "ts": "2026-12-30T06:20:11+00:00", "service": "ftp",
            "src_ip": "198.51.100.4", "src_port": 4040, "message": "login root:123456",
        })
        self.assertIn("06:20:11", line)
        self.assertIn("198.51.100.4:4040", line)
        self.assertIn("login root:123456", line)
        self.assertLess(len(line), 100)


class TestReport(unittest.TestCase):
    def sample(self):
        return [
            {"ts": "2026-12-30T06:20:11+00:00", "service": "ssh", "event": "banner",
             "src_ip": "203.0.113.7", "src_port": 1, "client_version": "SSH-2.0-libssh2_1.11.0"},
            {"ts": "2026-12-30T06:20:30+00:00", "service": "http", "event": "request",
             "src_ip": "203.0.113.7", "src_port": 2, "path": "/wp-login.php", "user_agent": "curl/8.5.0"},
            {"ts": "2026-12-30T06:21:00+00:00", "service": "ftp", "event": "credentials",
             "src_ip": "198.51.100.4", "src_port": 3, "username": "root", "password": "123456"},
            {"ts": "2026-12-30T06:22:00+00:00", "service": "telnet", "event": "credentials",
             "src_ip": "198.51.100.4", "src_port": 4, "username": "root", "password": "admin"},
        ]

    def test_counts_sources_services_and_credentials(self):
        report = bycatch.build_report(self.sample(), path="logs/bycatch.log")
        self.assertIn("events   4", report)
        self.assertIn("ssh 1", report)
        self.assertIn("2 unique addresses", report)
        self.assertIn("root (2)", report)
        self.assertIn("/wp-login.php (1)", report)
        self.assertIn("credential attempts: 2", report)
        self.assertIn("SSH-2.0-libssh2_1.11.0", report)

    def test_window_and_duration(self):
        report = bycatch.build_report(self.sample())
        self.assertIn("2026-12-30 06:20:11 -> 2026-12-30 06:22:00", report)
        self.assertIn("1m 49s", report)

    def test_empty_log_says_what_to_do(self):
        report = bycatch.build_report([], path="logs/bycatch.log")
        self.assertIn("no events yet", report)
        self.assertIn("python3 bycatch.py", report)

    def test_load_events_skips_broken_lines(self):
        tmpdir = tempfile.mkdtemp()
        path = os.path.join(tmpdir, "bycatch.log")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{"service": "http", "event": "request", "ts": "2026-12-30T06:00:00+00:00"}\n')
            handle.write("not json at all\n")
            handle.write("\n")
            handle.write('{"service": "ssh", "event": "banner", "ts": "2026-12-30T06:00:01+00:00"}\n')
        self.assertEqual(len(bycatch.load_events(path)), 2)
        self.assertEqual(bycatch.load_events(os.path.join(tmpdir, "missing.log")), [])

    def test_session_summary(self):
        summary = bycatch.session_summary(self.sample())
        self.assertIn("4 events from 2 addresses", summary)
        self.assertIn("credential attempts: 2", summary)
        self.assertIn("nothing was captured", bycatch.session_summary([]))


class TestSafety(unittest.TestCase):
    def test_defaults_are_local_and_unprivileged(self):
        self.assertEqual(bycatch.DEFAULT_BIND, "127.0.0.1")
        for name, port in bycatch.DEFAULT_PORTS.items():
            self.assertGreater(port, 1023, "%s defaults to a privileged port" % name)

    def test_refuses_a_privileged_port(self):
        tmpdir = tempfile.mkdtemp()
        args = argparse.Namespace(bind="127.0.0.1", service=["http"], ports="http=80",
                                  log=os.path.join(tmpdir, "x.log"), quiet=True,
                                  allow_privileged=False)
        self.assertEqual(bycatch.cmd_run(args), 2)

    def test_bind_failure_on_a_used_port_is_reported_not_crashed(self):
        tmpdir = tempfile.mkdtemp()
        log = bycatch.EventLog(os.path.join(tmpdir, "x.log"), console=False)
        first = bycatch.HTTPBait("127.0.0.1", 0, log).bind()
        first.start()
        try:
            second = bycatch.HTTPBait("127.0.0.1", first.port, log)
            with self.assertRaises(OSError):
                second.bind()
        finally:
            first.stop()
            log.close()

    def test_clean_strips_telnet_negotiation(self):
        self.assertEqual(bycatch.clean("\xff\xfb\x01admin"), "admin")
        self.assertEqual(bycatch.clean("root\x00"), "root")

    def test_parse_form_ignores_unrelated_fields(self):
        self.assertEqual(bycatch.parse_form("foo=bar&baz=1"), {})
        self.assertEqual(bycatch.parse_form("login=admin&pass=admin"),
                         {"username": "admin", "password": "admin"})


if __name__ == "__main__":
    unittest.main()
