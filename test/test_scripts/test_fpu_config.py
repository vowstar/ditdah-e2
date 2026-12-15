# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Check RV32F configuration validation and default-disabled omission."""

import unittest

from scripts.build_rtl import FC_INSTRUCTIONS, configuration


class FpuConfigurationTest(unittest.TestCase):
    def test_fpu_omitted_when_disabled(self):
        cfg = configuration({})
        self.assertNotIn('enableFpu', cfg)
        self.assertEqual(configuration({'enableFpu': False}), cfg)

    def test_fpu_enabled_config(self):
        cfg = configuration({'enableFpu': True})
        self.assertTrue(cfg['enableFpu'])
        self.assertEqual(set(FC_INSTRUCTIONS), {'c.flw', 'c.fsw', 'c.flwsp', 'c.fswsp'})

    def test_fpu_requires_boolean(self):
        with self.assertRaises(ValueError):
            configuration({'enableFpu': 1})
        with self.assertRaises(ValueError):
            configuration({'enableFpu': 'yes'})


if __name__ == '__main__':
    unittest.main()
