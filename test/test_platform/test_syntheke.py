# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Unit tests for Syntheke platform builder and formal layer separation."""

from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import build_rtl
import build_syntheke_platform
from test.test_platform import verify_syntheke


class SynthekeAndFormalLayerTests(unittest.TestCase):
    def test_syntheke_rejects_atomic_core(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "enableA"):
                build_syntheke_platform.build(Path(directory) / "out", core={"enableA": True})

    def test_syntheke_program_encoding_and_negative_controls(self):
        words, done_pc = verify_syntheke.build_test_program()
        self.assertGreater(len(words), 20)
        self.assertIn(0x100, words)
        self.assertIn(done_pc, words)
        self.assertEqual(len(verify_syntheke.NEGATIVE_CASES), 5)

    def test_formal_layers_configuration_flag(self):
        default_cfg = build_rtl.configuration({})
        self.assertNotIn("enableFormalLayers", default_cfg)
        formal_cfg = build_rtl.configuration({"enableFormalLayers": True})
        self.assertTrue(formal_cfg["enableFormalLayers"])
        with self.assertRaisesRegex(ValueError, "Boolean"):
            build_rtl.configuration({"enableFormalLayers": 1})

    def test_build_rtl_sources_includes_protocols_and_formal(self):
        srcs = build_rtl.sources()
        self.assertIn("ditdah_e2/src/protocols/StandardProtocols.scala", srcs)
        self.assertIn("ditdah_e2/src/DitDahE2Formal.scala", srcs)
        self.assertIn("ditdah_e2/src/DitDahE2SynthekePlatform.scala", srcs)


if __name__ == "__main__":
    unittest.main()
