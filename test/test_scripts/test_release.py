# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT

import gzip
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import build_rtl
import release


EXPECTED_ASSETS_V020 = (
    "ditdah-e2-v0.2.0-minimal.tar.gz",
    "ditdah-e2-v0.2.0-motor-control.tar.gz",
    "ditdah-e2-v0.2.0-rtos.tar.gz",
    "ditdah-e2-v0.2.0-full.tar.gz",
    "SHA256SUMS",
)


def make_top_sv(params, extra_ports=(), body=""):
    ports = [
        "input clock_clock",
        "input reset_reset",
        "output status_sleeping",
        "output status_loadUse",
        "output status_forward",
        "output status_redirect",
        "output status_memoryWait",
    ]
    if params.get("enableCoreStatus"):
        ports += ["output status_halted", "output status_lockup", "output status_debugWake"]
    if params.get("enableDft"):
        ports += ["input dft_testMode", "input dft_scanEnable"]
    if params.get("enableWarmReset"):
        ports += ["input warmReset_reset"]
    if params.get("enableAlwaysOnClock"):
        ports += ["input aonClock_clock"]
    if params.get("enableNmi"):
        ports += ["input nmi", "input [31:0] nmiVector"]
    if params.get("enableBootStraps"):
        ports += ["input [31:0] resetVector", "input [31:0] hartId", "input [31:0] mimpid"]
    if params.get("enableJtag"):
        ports += ["input jtag_tck", "input jtag_tms", "input jtag_tdi", "output jtag_tdo", "output jtag_tdoEnable"]
    if params.get("enableSba"):
        ports += ["output systemBus_request_valid"]
    if params.get("enableA"):
        ports += ["output reservationClear", "output dataDebug"]
    if params.get("enableTcm"):
        if params.get("itcmSize", 0) > 0:
            ports += ["output itcm_enable"]
        if params.get("dtcmSize", 0) > 0:
            ports += ["output dtcm_enable"]
    ports += list(extra_ports)
    header = ",\n  ".join(ports)
    return f"module DitDahE2(\n  {header}\n);\n{body}endmodule\n"


def make_build_fixture(directory, config, *, top="DitDahE2", extra_ports=(), body="",
                       extra_sv=None, omit_sv=(), manifest_overrides=None):
    params = build_rtl.configuration(config)
    sv_files = {f"{top}.sv": make_top_sv(params, extra_ports=extra_ports, body=body)}
    if params.get("iCacheBytes", 0) > 0:
        sv_files["DitDahE2InstructionCache.sv"] = "module DitDahE2InstructionCache(input clock); endmodule\n"
        sv_files["Sram.sv"] = "module DitDahE2Sram(input clock); endmodule\n"
    if params.get("enableJtag") and params.get("enableDft"):
        sv_files["DitDahE2ClockMux.sv"] = "module DitDahE2ClockMux(input select, clk0, clk1, output out); endmodule\n"
    if extra_sv:
        sv_files.update(extra_sv)
    for name in omit_sv:
        sv_files.pop(name, None)

    directory.mkdir(parents=True, exist_ok=True)
    rtl_hashes = {}
    for name in sorted(sv_files):
        data = sv_files[name].encode("utf-8")
        (directory / name).write_bytes(data)
        rtl_hashes[name] = release.digest(data)
    (directory / "filelist.f").write_text("\n".join(sorted(sv_files)) + "\n")
    manifest = {
        "top": top,
        "exitStatus": 0,
        "isaComplete": False,
        "parameters": params,
        "extensions": ["I", "Zicsr", "Zicntr", "Zifencei", "M", "C"],
        "privilegeModes": ["M", "U"] if params["protectedMode"] else ["M"],
        "pmpEntries": 16 if params["protectedMode"] else 0,
        "debug": "JTAG DMI" if params.get("enableJtag") else None,
        "sourceHashes": build_rtl.sources(),
        "rtlHashes": rtl_hashes,
        "firtool": "CIRCT firtool-test",
    }
    if manifest_overrides:
        manifest.update(manifest_overrides)
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.version = "v0.2.0"
        self.names = EXPECTED_ASSETS_V020
        for name in self.names[:-1]:
            (self.directory / name).write_text(f"Fixture for {name}\n")
        (self.directory / "SHA256SUMS").write_text(release.checksums(self.directory, self.names[:-1]))
        self.repo = "example/ditdah-e2"
        self.tag = "1" * 40
        self.commit = "a" * 40

    def test_independent_four_profile_asset_names(self):
        self.assertEqual(release.asset_names("v0.2.0"), EXPECTED_ASSETS_V020)
        self.assertEqual(len(EXPECTED_ASSETS_V020), 5)
        for name in EXPECTED_ASSETS_V020:
            self.assertNotIn("PlatformBlock", name)
            self.assertNotIn("local-sram", name)

    def test_profiles_file_defines_four_production_profiles(self):
        profiles = release.load_profiles()
        self.assertEqual(tuple(profiles.keys()), ("minimal", "motor-control", "rtos", "full"))
        for name, cfg in profiles.items():
            with self.subTest(profile=name):
                self.assertIs(cfg["enableTrace"], False)
                self.assertIs(cfg["enableFormalLayers"], False)
                normalized = build_rtl.configuration(cfg)
                self.assertIs(normalized["enableTrace"], False)
                self.assertFalse(normalized.get("enableFormalLayers", False))
        self.assertEqual(profiles["motor-control"]["resetVector"], 65536)
        self.assertTrue(profiles["motor-control"]["enableFpu"])
        self.assertTrue(profiles["motor-control"]["enableTcm"])
        self.assertFalse(profiles["motor-control"].get("enableA", False))
        self.assertTrue(profiles["rtos"]["protectedMode"])
        self.assertTrue(profiles["rtos"]["enableA"])
        self.assertTrue(profiles["rtos"]["enableSba"])
        self.assertEqual(profiles["rtos"]["iCacheBytes"], 8192)
        self.assertFalse(profiles["rtos"].get("enableFpu", False))
        self.assertEqual(profiles["full"]["triggerCount"], 2)
        self.assertTrue(profiles["full"]["enableDft"])
        self.assertTrue(profiles["full"]["enableCoreStatus"])

    def test_load_profiles_rejects_invalid_definitions(self):
        cases = (
            {"bad": {"enableFormalLayers": False}},
            {"bad": {"enableTrace": True, "enableFormalLayers": False}},
            {"bad": {"enableTrace": False, "enableFormalLayers": True}},
            {"Bad_Name": {"enableTrace": False, "enableFormalLayers": False}},
            {
                "one": {"enableTrace": False, "enableFormalLayers": False, "enableM": True, "enableC": True},
                "two": {"enableTrace": False, "enableFormalLayers": False},
            },
        )
        for payload in cases:
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "profiles.json"
                path.write_text(json.dumps(payload))
                with self.assertRaises(ValueError):
                    release.load_profiles(path)

    def test_each_profile_missing_or_corrupt_asset_is_rejected(self):
        archives = EXPECTED_ASSETS_V020[:-1]
        for target in archives:
            with self.subTest(missing_from_checksum=target):
                remaining = [name for name in archives if name != target]
                (self.directory / "SHA256SUMS").write_text(release.checksums(self.directory, remaining))
                with self.assertRaisesRegex(ValueError, "checksums"):
                    release.asset_digests(self.directory, self.version)
            (self.directory / "SHA256SUMS").write_text(release.checksums(self.directory, archives))

            with self.subTest(corrupted=target):
                original = (self.directory / target).read_bytes()
                (self.directory / target).write_bytes(original + b"tampered")
                with self.assertRaisesRegex(ValueError, "checksums"):
                    release.asset_digests(self.directory, self.version)
                (self.directory / target).write_bytes(original)

            with self.subTest(deleted=target):
                original = (self.directory / target).read_bytes()
                (self.directory / target).unlink()
                with self.assertRaisesRegex(ValueError, "Unexpected release files"):
                    release.asset_digests(self.directory, self.version)
                (self.directory / target).write_bytes(original)

        (self.directory / "ditdah-e2-v0.2.0-local-sram-rtl.tar.gz").write_text("platform\n")
        with self.assertRaisesRegex(ValueError, "Unexpected release files"):
            release.asset_digests(self.directory, self.version)

    def test_archive_layout_reproducibility_and_dual_lint_invocation(self):
        profiles = release.load_profiles()
        for name, cfg in profiles.items():
            with self.subTest(profile=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                build_dir = root / "build"
                make_build_fixture(build_dir, cfg)
                out1 = root / "run1" / release.archive_name(self.version, name)
                out2 = root / "run2" / release.archive_name(self.version, name)
                out1.parent.mkdir()
                out2.parent.mkdir()
                with patch.object(release.subprocess, "run") as run:
                    release.archive(out1, build_dir, name, cfg, self.version, self.commit)
                    release.archive(out2, build_dir, name, cfg, self.version, self.commit)
                self.assertEqual(out1.read_bytes(), out2.read_bytes())
                commands = [call.args[0] for call in run.call_args_list[:2]]
                self.assertEqual(commands, [
                    ["verilator", "--lint-only", "--top-module", "DitDahE2", "-f", "filelist.f"],
                    ["iverilog", "-g2012", "-tnull", "-s", "DitDahE2", "-f", "filelist.f"],
                ])
                prefix = f"ditdah-e2-{self.version}-{name}"
                with tarfile.open(out1, "r:gz") as pack:
                    members = pack.getnames()
                    self.assertTrue(all(m.startswith(prefix + "/") for m in members))
                    manifest = json.loads(pack.extractfile(f"{prefix}/manifest.json").read().decode("utf-8"))
                    self.assertEqual(manifest["profile"], name)
                    self.assertIs(manifest["isaComplete"], False)
                    self.assertEqual(manifest["top"], "DitDahE2")
                    self.assertIs(manifest["parameters"]["enableTrace"], False)

    def test_zero_leak_and_config_negative_controls(self):
        profiles = release.load_profiles()
        minimal = profiles["minimal"]
        full = profiles["full"]

        leaked_ports = (
            "output retire_valid",
            "output [31:0] trace_pc",
            "output rvfi_valid",
            "output debugExecution_valid",
            "output interrupt_valid",
            "output mulDiv_start",
            "output status_unknown",
        )
        for port in leaked_ports:
            with self.subTest(leaked_port=port), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                make_build_fixture(root / "build", minimal, extra_ports=(port,))
                with self.assertRaises(ValueError):
                    release.archive(root / "out.tar.gz", root / "build", "minimal",
                                    minimal, self.version, self.commit, run_linters=False)

        leaked_bodies = (
            "  // /home/alice/work/file.scala\n",
            "  // /Users/alice/file.scala\n",
            "  // /tmp/scratch\n",
            "  // /var/tmp/scratch\n",
            "  // /nix/store/abc-tool\n",
            "  // /github/workspace/repo\n",
            "  // @[DitDahE2.scala:10:2]\n",
            "  assert property (@(posedge clock_clock) 1'b1);\n",
            "  assume property (@(posedge clock_clock) 1'b1);\n",
            "  cover property (@(posedge clock_clock) 1'b1);\n",
            "  always @(posedge clock_clock) assert(1'b1);\n",
            "  bind DitDahE2 checker u_chk();\n",
            "  `include \"layers-DitDahE2-Formal.sv\"\n",
            "  wire ref_model_sig = 1'b0;\n",
        )
        for body in leaked_bodies:
            with self.subTest(leaked_body=body.strip()), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                make_build_fixture(root / "build", minimal, body=body)
                with self.assertRaises(ValueError):
                    release.archive(root / "out.tar.gz", root / "build", "minimal",
                                    minimal, self.version, self.commit, run_linters=False)

        with self.subTest(case="platform_block_top"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_build_fixture(root / "build", minimal, top="DitDahE2PlatformBlock")
            with self.assertRaisesRegex(ValueError, "Invalid build manifest"):
                release.archive(root / "out.tar.gz", root / "build", "minimal",
                                minimal, self.version, self.commit, run_linters=False)

        for extra_name in ("DitDahE2PlatformBlock.sv", "DitDahE2Platform.sv", "DitDahE2AtomicPlatform.sv"):
            with self.subTest(accidental_platform_sv=extra_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                mod = extra_name[:-3]
                make_build_fixture(root / "build", minimal, extra_sv={extra_name: f"module {mod}; endmodule\n"})
                with self.assertRaisesRegex(ValueError, "Forbidden filename"):
                    release.archive(root / "out.tar.gz", root / "build", "minimal",
                                    minimal, self.version, self.commit, run_linters=False)

        with self.subTest(case="dv_sv_file"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_build_fixture(root / "build", minimal,
                               extra_sv={"DitDahE2_DV.sv": "module DitDahE2_DV; endmodule\n"})
            with self.assertRaisesRegex(ValueError, "Forbidden filename"):
                release.archive(root / "out.tar.gz", root / "build", "minimal",
                                minimal, self.version, self.commit, run_linters=False)

        with self.subTest(case="mismatched_config"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_build_fixture(root / "build", full)
            with self.assertRaisesRegex(ValueError, "differs from profile"):
                release.archive(root / "out.tar.gz", root / "build", "minimal",
                                minimal, self.version, self.commit, run_linters=False)

        with self.subTest(case="missing_source_hash"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = build_rtl.sources()
            sources.pop(next(iter(sources)))
            make_build_fixture(root / "build", minimal, manifest_overrides={"sourceHashes": sources})
            with self.assertRaisesRegex(ValueError, "Source hashes differ"):
                release.archive(root / "out.tar.gz", root / "build", "minimal",
                                minimal, self.version, self.commit, run_linters=False)

        with self.subTest(case="isa_complete_true"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_build_fixture(root / "build", minimal, manifest_overrides={"isaComplete": True})
            with self.assertRaisesRegex(ValueError, "isaComplete"):
                release.archive(root / "out.tar.gz", root / "build", "minimal",
                                minimal, self.version, self.commit, run_linters=False)

        with self.subTest(case="missing_clock_mux_in_full"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_build_fixture(root / "build", full, omit_sv=("DitDahE2ClockMux.sv",))
            with self.assertRaisesRegex(ValueError, "DitDahE2ClockMux.sv"):
                release.archive(root / "out.tar.gz", root / "build", "full",
                                full, self.version, self.commit, run_linters=False)

        with self.subTest(case="formal_dir_present"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_build_fixture(root / "build", minimal)
            (root / "build" / "formal").mkdir()
            with self.assertRaisesRegex(ValueError, "formal/"):
                release.archive(root / "out.tar.gz", root / "build", "minimal",
                                minimal, self.version, self.commit, run_linters=False)

    def test_verify_archive_rejects_symlink_escape_and_non_canonical_paths(self):
        minimal = release.load_profiles()["minimal"]
        prefix = f"ditdah-e2-{self.version}-minimal"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for label, member_name, is_symlink in (
                ("path_escape", "../evil.sv", False),
                ("symlink", f"{prefix}/link.sv", True),
                ("dot_prefix", f"./{prefix}/DitDahE2.sv", False),
                ("double_slash", f"{prefix}//DitDahE2.sv", False),
            ):
                with self.subTest(label=label):
                    archive_path = root / f"{label}.tar.gz"
                    with archive_path.open("wb") as stream, gzip.GzipFile(
                        fileobj=stream, filename="", mode="wb", mtime=0
                    ) as comp, tarfile.open(fileobj=comp, mode="w", format=tarfile.USTAR_FORMAT) as pack:
                        info = tarfile.TarInfo(member_name)
                        if is_symlink:
                            info.type = tarfile.SYMTYPE
                            info.linkname = "DitDahE2.sv"
                            pack.addfile(info)
                        else:
                            data = b"module Evil; endmodule\n"
                            info.size = len(data)
                            pack.addfile(info, io.BytesIO(data))
                    with self.assertRaises(ValueError):
                        release.verify_archive(
                            archive_path, "minimal", minimal, self.version, self.commit, run_linters=False
                        )

    def test_tag_object_must_match(self):
        with patch.object(release, "gh_json", return_value={"object": {"type": "tag", "sha": "2" * 40}}):
            with self.assertRaisesRegex(ValueError, "Remote tag differs"):
                release.require_tag(self.repo, self.version, self.tag)

    def test_resume_draft_keeps_matching_assets_and_checks_all_five_digests(self):
        expected = release.asset_digests(self.directory, self.version)
        draft = {"id": 1, "draft": True, "name": f"DitDah-E2 {self.version}", "body": ""}

        def command(args, *, check):
            if args[:3] == ["gh", "release", "create"]:
                draft["body"] = args[args.index("--notes") + 1]

        with (
            patch.object(release, "require_tag") as tag,
            patch.object(release, "find_release", side_effect=[None, None, draft]),
            patch.object(release, "release_assets", side_effect=[
                {self.names[0]: expected[self.names[0]]},
                expected,
            ]),
            patch.object(release.time, "sleep") as wait,
            patch.object(release, "gh_json", return_value={"draft": False, "tag_name": self.version}) as api,
            patch.object(release.subprocess, "run", side_effect=command) as run,
        ):
            release.publish(self.directory, self.version, self.repo, self.tag)
            self.assertEqual([call.args[0][2] for call in run.call_args_list], ["create", "upload"])
            upload_paths = run.call_args_list[1].args[0][6:]
            self.assertCountEqual(upload_paths, [self.directory / name for name in self.names[1:]])
            wait.assert_called_once_with(1)
            self.assertEqual(tag.call_count, 2)
            api.assert_called_once_with(
                f"repos/{self.repo}/releases/1", "--method", "PATCH",
                "-f", f"tag_name={self.version}", "-F", "draft=false",
            )
            for name in EXPECTED_ASSETS_V020:
                self.assertIn(name, draft["body"])
            self.assertIn("2048x32", draft["body"])
            self.assertIn("512x24", draft["body"])
            self.assertIn("Migration from v0.1.0", draft["body"])

        with (
            self.subTest(null_draft_body=True),
            patch.object(release, "require_tag"),
            patch.object(release, "find_release", return_value={"id": 2, "draft": True, "name": f"DitDah-E2 {self.version}", "body": None}),
        ):
            with self.assertRaisesRegex(ValueError, "title or notes differ"):
                release.publish(self.directory, self.version, self.repo, self.tag)

        for bad_asset in EXPECTED_ASSETS_V020:
            with self.subTest(corrupt_remote_asset=bad_asset):
                bad_remote = {**expected, bad_asset: "sha256:" + "0" * 64}
                with (
                    patch.object(release, "require_tag"),
                    patch.object(release, "find_release", return_value=draft),
                    patch.object(release, "release_assets", side_effect=[
                        {self.names[0]: expected[self.names[0]]} if bad_asset != self.names[0] else {},
                        bad_remote,
                    ]),
                    patch.object(release, "gh_json") as api,
                    patch.object(release.subprocess, "run") as run,
                ):
                    with self.assertRaisesRegex(ValueError, "asset verification failed"):
                        release.publish(self.directory, self.version, self.repo, self.tag)
                    self.assertEqual([call.args[0][2] for call in run.call_args_list], ["upload"])
                    api.assert_not_called()


if __name__ == "__main__":
    unittest.main()
