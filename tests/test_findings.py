import unittest

from servershield.findings import firewall_hint, port_risk


class Advice(unittest.TestCase):
    def test_database(self) -> None:
        row = {"transport": "TCP", "port": "5432", "scope": "External access unknown",
               "process": "Unavailable"}
        self.assertIn("PostgreSQL", port_risk(row))
        self.assertNotIn("PostgreSQL", port_risk(row | {"scope": "Loopback"}))
        self.assertIn("Docker", port_risk(row | {"process": "docker-proxy (90)"}))

    def test_conflict(self) -> None:
        for name in ("ufw", "firewalld", "nftables", "iptables"):
            self.assertIn("unknown", firewall_hint([[name + ".service", "active"]]))
        self.assertIn("Multiple", firewall_hint([["ufw.service", "active"],
                                                 ["firewalld.service", "active"]]))
