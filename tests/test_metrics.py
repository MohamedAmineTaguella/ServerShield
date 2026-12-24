import unittest

from servershield.adapters.distro import classify
from servershield.metrics import calculate, counters


class Metrics(unittest.TestCase):
    def test_rates(self) -> None:
        current = counters("cpu  3 2 5 10 0 0 0 0", "MemTotal: 10 kB\nMemAvailable: 4 kB",
                           "eth0: 1024 0 0 0 0 0 0 0 1024", "8 0 sda 0 0 1 0 0 0 3", {"sda"})
        old = {"total": 0, "idle": 0, "network": 0, "io": 0}
        self.assertEqual(calculate(old, current, 2),
                         {"CPU": 50, "RAM": 60, "Network": 1, "Disk I/O": 1})
        self.assertNotIn("CPU", calculate(current, old, 2))

    def test_other_families(self) -> None:
        for name, version in (("rocky", "9.4"), ("rhel", "10"), ("almalinux", "9"),
                              ("fedora", "43"), ("opensuse-leap", "16.0"), ("arch", "")):
            self.assertEqual(classify({"ID": name, "VERSION_ID": version}, "aarch64", True)["limitations"], [])
