# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Check XIP instruction cache configuration validation and default omission."""

import unittest

from scripts.build_rtl import configuration


class ICacheConfigurationTest(unittest.TestCase):
    def test_icache_omitted_when_zero(self):
        cfg = configuration({})
        self.assertNotIn('iCacheBytes', cfg)
        self.assertEqual(configuration({'iCacheBytes': 0}), cfg)

    def test_icache_valid_sizes(self):
        self.assertEqual(configuration({'iCacheBytes': 4096})['iCacheBytes'], 4096)
        self.assertEqual(configuration({'iCacheBytes': 8192})['iCacheBytes'], 8192)

    def test_icache_rejects_invalid_values(self):
        for bad in (-1, 1024, 2048, 16384, True, '4096'):
            with self.assertRaises(ValueError):
                configuration({'iCacheBytes': bad})

    def test_icache_requires_16byte_tcm_alignment(self):
        cfg = configuration({'enableTcm': True, 'iCacheBytes': 4096,
                             'itcmBase': 0x10000, 'itcmSize': 0x4000,
                             'dtcmBase': 0x20010000, 'dtcmSize': 0x8000})
        self.assertEqual(cfg['iCacheBytes'], 4096)
        for bad_cfg in (
            {'enableTcm': True, 'iCacheBytes': 4096, 'itcmBase': 0x10004, 'itcmSize': 0x4000},
            {'enableTcm': True, 'iCacheBytes': 4096, 'itcmBase': 0x10000, 'itcmSize': 0x4004},
            {'enableTcm': True, 'iCacheBytes': 8192, 'dtcmBase': 0x20010008, 'dtcmSize': 0x8000},
            {'enableTcm': True, 'iCacheBytes': 8192, 'dtcmBase': 0x20010000, 'dtcmSize': 0x800C},
        ):
            with self.assertRaises(ValueError):
                configuration(bad_cfg)


if __name__ == '__main__':
    unittest.main()
