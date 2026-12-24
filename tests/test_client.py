import json
import unittest
from unittest.mock import Mock, patch

from servershield.client import exact, local, ssh_command, validate_snapshot
from servershield.protocol import frame


class Client(unittest.TestCase):
    def test_snapshot_validation(self) -> None:
        data = {"observed": 1, "journal": "ok", "history": [], "metrics": [],
                "inventory": {"distribution": "linux", "machine": "x86_64", "release": None},
                "overview": {"restart_marker": False, "docker_socket": False, "services": [],
                             "timers": [], "checks": [], "files": [], "users": [], "processes": []},
                "ports": {"warnings": [], "rows": []}, "incidents": []}
        self.assertEqual(validate_snapshot(data), data)
        for change in ({"metrics": [{"RAM": float("nan")}]}, {"incidents": [{}]*101},
                       {"observed": True}, {"journal": "\ud800"}):
            with self.assertRaises(ValueError):
                validate_snapshot(data | change)

    def test_remote_target(self) -> None:
        for value in ("-oProxyCommand", "me@host;ls", "u@host -o", "abc", "root@-x"):
            with self.assertRaises(ValueError):
                ssh_command(value)
        args = ssh_command("alice@host.example")
        self.assertIn("StrictHostKeyChecking=yes", args)
        self.assertIn("BatchMode=yes", args)

    def test_early_eof(self) -> None:
        sock = Mock()
        sock.recv.side_effect = [b"a", b""]
        with self.assertRaises(OSError):
            exact(sock, 3)

    @patch("servershield.client.socket.socket")
    def test_local(self, sock) -> None:
        client = sock.return_value.__enter__.return_value
        frames = [frame({"version": 1, "request_id": m, "result": {"observed": 1}})
                  for m in ("hello", "snapshot")]
        client.recv.side_effect = [piece for data in frames for piece in (data[:4], data[4:])]
        with patch("servershield.client.socket.AF_UNIX", 1, create=True):
            self.assertEqual(local()["observed"], 1)
        self.assertEqual(json.loads(client.sendall.call_args.args[0][4:])["method"], "snapshot")
