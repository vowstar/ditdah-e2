# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Configuration validation tests for optional native TCM parameters."""

import unittest

from scripts.build_rtl import configuration


class TcmConfigurationTests(unittest.TestCase):
    def test_disabled_by_default(self):
        cfg = configuration({})
        self.assertNotIn("enableTcm", cfg)
        self.assertNotIn("itcmBase", cfg)
        self.assertNotIn("dtcmBase", cfg)

    def test_enabled_defaults(self):
        cfg = configuration({"enableTcm": True})
        self.assertTrue(cfg["enableTcm"])
        self.assertEqual(cfg["itcmBase"], 0x00010000)
        self.assertEqual(cfg["itcmSize"], 0x00004000)
        self.assertEqual(cfg["dtcmBase"], 0x20010000)
        self.assertEqual(cfg["dtcmSize"], 0x00008000)

    def test_rejects_overlap_and_empty(self):
        with self.assertRaisesRegex(ValueError, "non-zero"):
            configuration({"enableTcm": True, "itcmSize": 0, "dtcmSize": 0})
        with self.assertRaisesRegex(ValueError, "overlap"):
            configuration({"enableTcm": True, "itcmBase": 0x10000, "itcmSize": 0x4000,
                           "dtcmBase": 0x12000, "dtcmSize": 0x4000})
        with self.assertRaisesRegex(ValueError, "word-aligned"):
            configuration({"enableTcm": True, "itcmBase": 0x10002, "itcmSize": 0x4000})


if __name__ == "__main__":
    unittest.main()
