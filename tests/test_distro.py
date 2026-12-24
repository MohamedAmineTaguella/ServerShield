import unittest

from servershield.adapters.distro import classify


class DistroTests(unittest.TestCase):
    def test_candidates(self) -> None:
        for name, release in (("ubuntu", "22.04"), ("ubuntu", "24.10"),
                              ("debian", "12"), ("debian", "13.1")):
            for machine in ("x86_64", "aarch64"):
                host = classify({"ID": name, "VERSION_ID": release}, machine, True)
                self.assertEqual(host["limitations"], [])
                self.assertTrue(host["read_only"])

    def test_unknown_and_malformed(self) -> None:
        for name, release in (("ubuntu", "20.04"), ("ubuntu", "22.99"),
                              ("debian", "11"), ("debian", "12;echo"),
                              ("alpine", "13"), ("debian", "")):
            host = classify({"ID": name, "VERSION_ID": release,
                             "ID_LIKE": "debian"}, "x86_64", True)
            self.assertTrue(host["limitations"])
            self.assertTrue(host["read_only"])

    def test_missing_platform(self) -> None:
        self.assertEqual(len(classify({}, "i386", False)["limitations"]), 3)
