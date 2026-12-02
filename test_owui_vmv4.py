"""Tests for 0.1.6: GHSA-vmv4-587g-282m (CVE-2026-140117, Medium, CVSS 4.3), published
1 December 2026, is one of the fixes the 0.12.0 release notes held back. It affects
0.1.124 up to 0.12.0 and is fixed in 0.12.0. Naming it must not change any count or severity.
Made with AI agents for MV2 of Munim, Inc. Apache-2.0."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import owui_hardening_check as owc  # noqa: E402

ID = "GHSA-vmv4-587g-282m"


class Vmv4Tests(unittest.TestCase):
    def test_named_for_versions_before_0_12_0(self):
        for version in ((0, 1, 124), (0, 6, 37), (0, 11, 2), (0, 11, 4)):
            detail = owc.check_version(version)[0]["detail"]
            self.assertIn(ID, detail)
            self.assertIn("CVE-2026-140117", detail)
            self.assertIn("(fixed in 0.12.0)", detail)

    def test_not_named_from_0_12_0(self):
        for version in ((0, 12, 0), (0, 12, 5), (0, 13, 4)):
            self.assertNotIn(ID, owc.check_version(version)[0]["detail"])
        self.assertEqual(owc.check_version((0, 13, 5)), [])

    def test_shares_the_0_12_0_entry_so_counts_do_not_change(self):
        entries = [e for e in owc.ADVISORIES if ID in e[2]]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0][1], "0.12.0")
        self.assertEqual(entries[0][5], "medium")
        self.assertTrue(entries[0][4].endswith("/" + ID))
        self.assertEqual(len([e for e in owc.ADVISORIES if e[1] == "0.12.0"]), 1)
        self.assertEqual(owc.check_version((0, 11, 4))[0]["title"], "Open WebUI 0.11.4 has 4 known advisories")
        self.assertEqual(owc.check_version((0, 11, 2), "v0.11.2")[0]["title"],
                         "Open WebUI v0.11.2 has 9 known advisories")

    def test_medium_advisory_does_not_raise_severity(self):
        # 0.11.4 has only medium entries (this one, GHSA-3vvh-g22g-jq6r and two release-note entries).
        self.assertEqual(owc.check_version((0, 11, 4))[0]["severity"], "medium")
        self.assertEqual(owc.check_version((0, 11, 2))[0]["severity"], "high")

    def test_data_date_in_footer(self):
        self.assertIn("advisories checked on 2 December 2026", owc.FOOTER)


if __name__ == "__main__":
    unittest.main()
