import configparser
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from servershield.helper import ACTION

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"


class DeploymentTests(unittest.TestCase):
    def test_policy(self) -> None:
        root = ET.parse(DEPLOY / "polkit/org.servershield.policy")
        self.assertEqual([a.get("id") for a in root.findall("action")], [ACTION])
        for key, value in {"any": "no", "inactive": "no", "active": "auth_admin"}.items():
            self.assertEqual(root.findtext(f"action/defaults/allow_{key}"), value)

    def test_units(self) -> None:
        for role, user in (("monitor", "servershield"), ("control", "root")):
            unit = configparser.ConfigParser()
            base = DEPLOY / "systemd" / f"servershield-{role}"
            unit.read(base.with_suffix(".socket"))
            sock = unit["Socket"]
            self.assertEqual(sock["ListenStream"], f"/run/servershield/{role}.sock")
            self.assertEqual(sock["SocketMode"], "0660")
            self.assertEqual(sock["SocketGroup"], "servershield-view")
            self.assertEqual(sock["Accept"], "no")
            unit = configparser.ConfigParser()
            unit.read(base.with_suffix(".service"))
            service = unit["Service"]
            self.assertEqual(service["User"], user)
            self.assertTrue(service["ExecStart"].endswith(f"servershield.service {role}"))
            self.assertEqual(service["RestrictAddressFamilies"], "AF_UNIX")
            self.assertEqual(service["NoNewPrivileges"], "yes")
            if role == "monitor":
                self.assertEqual(service["CapabilityBoundingSet"], "")
                self.assertEqual(service["StateDirectoryMode"], "0700")
                self.assertEqual(unit["Install"]["WantedBy"], "multi-user.target")
