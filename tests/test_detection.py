import unittest

from servershield.detection import observe, parse


class Detection(unittest.TestCase):
    def test_local(self) -> None:
        state = {}
        for comm, msg in (("sudo", "alex : USER=root ; COMMAND=/usr/bin/id"),
                          ("useradd", "new user: name=alice, UID=42")):
            observe(state, parse(comm, msg), 1, msg)
        self.assertEqual(state["Accounts/Local"]["level"], "High")
        self.assertEqual(state["sudo/Local"]["firewall"], "Unknown")

    def test_burst(self) -> None:
        state = {}
        msg = "Failed password for test from 192.0.2.1 port 45678 ssh2"
        event = parse("sshd", msg)
        for _ in range(10000):
            observe(state, event, 50, msg)
        self.assertEqual(len(state), 1)
        row = next(iter(state.values()))
        self.assertEqual((row["count"], row["level"], row["outcome"], row["firewall"]),
                         (10000, "Medium", "Failed", "Allowed"))
        self.assertEqual(len(row["evidence"]), 3)
        success = msg.replace("Failed password", "Accepted publickey")
        observe(state, parse("sshd-session", success), 60, success)
        self.assertEqual(row["level"], "Critical")
        self.assertEqual(row["outcome"], "Succeeded")

    def test_windows(self) -> None:
        state = {}
        for i in range(5):
            observe(state, ("failure", "::1", str(i)), i * 601, "line")
        self.assertEqual(state["SSH/::1"]["level"], "Low")
        for i in range(5):
            observe(state, ("failure", "::1", str(i)), 3000, "line")
        self.assertIn("usernames", state["SSH/::1"]["reason"])

    def test_firewall(self) -> None:
        state = {}
        for i in range(10):
            msg = f"[UFW BLOCK] SRC=2001:db8::1 DPT={i+1}"
            observe(state, parse("kernel", msg), 1, msg)
        row = next(iter(state.values()))
        self.assertEqual((row["firewall"], row["outcome"], row["reason"]),
                         ("Blocked", "Unknown", "Possible port scan"))
        self.assertIsNone(parse("kernel", "SRC=192.0.2.1 DPT=80"))

    def test_web(self) -> None:
        line = '192.0.2.1 - - [time] "GET /%2e%2e/etc/passwd HTTP/1.1"'
        self.assertEqual(parse("nginx", line)[0], "web")
        self.assertIsNone(parse("apache2", line.replace("/%2e%2e/etc/passwd", "/")))
        self.assertIsNone(parse("unknown", line))
