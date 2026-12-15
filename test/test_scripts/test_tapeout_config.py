# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Check tapeout configuration validation and backward-compatible defaults."""

import unittest

from scripts.build_rtl import configuration


class TapeoutConfigurationTest(unittest.TestCase):
    def test_defaults_omitted_for_backward_compatibility(self):
        cfg = configuration({})
        for field in (
            "enableTrace",
            "enableDft",
            "enableWarmReset",
            "enableBootStraps",
            "enableNmi",
            "enableAlwaysOnClock",
            "enableCoreStatus",
        ):
            self.assertNotIn(field, cfg)
        self.assertEqual(
            configuration({
                "enableTrace": True,
                "enableDft": False,
                "enableWarmReset": False,
                "enableBootStraps": False,
                "enableNmi": False,
                "enableAlwaysOnClock": False,
                "enableCoreStatus": False,
            }),
            cfg,
        )

    def test_non_default_flags_serialized(self):
        cfg = configuration({
            "enableTrace": False,
            "enableDft": True,
            "enableWarmReset": True,
            "enableBootStraps": True,
            "enableNmi": True,
            "enableAlwaysOnClock": True,
            "enableCoreStatus": True,
            "enableDebug": True,
            "enableJtag": True,
        })
        self.assertIs(cfg["enableTrace"], False)
        self.assertIs(cfg["enableDft"], True)
        self.assertIs(cfg["enableWarmReset"], True)
        self.assertIs(cfg["enableBootStraps"], True)
        self.assertIs(cfg["enableNmi"], True)
        self.assertIs(cfg["enableAlwaysOnClock"], True)
        self.assertIs(cfg["enableCoreStatus"], True)
        self.assertIsNone(cfg["jtagIdcode"])

    def test_boolean_validation(self):
        for field in (
            "enableTrace",
            "enableDft",
            "enableWarmReset",
            "enableBootStraps",
            "enableNmi",
            "enableAlwaysOnClock",
            "enableCoreStatus",
        ):
            for bad in (0, 1, "true", None, []):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(ValueError):
                        configuration({field: bad})


if __name__ == "__main__":
    unittest.main()
