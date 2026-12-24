import unittest

from servershield.ports import parse_socket


class Ports(unittest.TestCase):
    def test_listeners(self) -> None:
        for address, proto, state, scope in (
            ("0100007F", "tcp", "0A", "Loopback"),
            ("00000000", "udp", "07", "External access unknown"),
            ("0"*24 + "01000000", "tcp6", "0A", "Loopback"),
            ("0"*32, "udp6", "07", "External access unknown"),
        ):
            row = parse_socket(f"0: {address}:0016 remote {state} a b c 1000 0 42", proto)
            self.assertEqual(row["scope"], scope)
            self.assertEqual(row["port"], "22")

    def test_ignore(self) -> None:
        for line in ("", "0: 0100007F:0016 r 01 a b c 1000 0 1",
                     "0: FFFFFFFF:FFFFF r 0A a b c 1000 0 1"):
            self.assertIsNone(parse_socket(line, "tcp"))
