# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Build DitDah-E2 natively through Syntheke (Elaborator -> firld -> firtool)."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from build_rtl import is_dv_file, is_formal_file, write_formal_outputs
import platform_map


ROOT = Path(__file__).resolve().parents[1]
TOP = "DitDahE2SynthekePlatform"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(output, platform_path=ROOT / "platform.json", core=None, *, clock_hz=50000000, tick_hz=1000000, enable_jtag=False):
    output = Path(output).resolve()
    platform_path = Path(platform_path).resolve()
    regions = platform_map.validate(json.loads(platform_path.read_bytes()))
    core_cfg = dict(core or {})
    if enable_jtag:
        core_cfg.setdefault("enableDebug", True)
        core_cfg["enableJtag"] = True
        core_cfg.setdefault("jtagIdcode", 0xE2000001)
    params = platform_map.parameters(regions, core_cfg)
    if params["core"]["enableA"]:
        raise ValueError("Syntheke platform uses the ordinary platform without enableA")
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ditdah-e2-syntheke-") as directory:
        work = Path(directory)
        params_file = work / "parameters.json"
        params_file.write_text(json.dumps(params, indent=2) + "\n")
        env = dict(os.environ, DITDAH_E2_SOURCE=str((ROOT / "ditdah_e2/src").resolve()))
        subprocess.run(
            ["syntheke-ditdah-e2", "--parameters", str(params_file),
             "--clock-hz", str(clock_hz), "--tick-hz", str(tick_hz),
             "--mode", "elaborate", "--output", str(work / "syntheke")],
            cwd=work, env=env, check=True,
        )
        mlir_files = sorted((work / "syntheke/mlirbc").rglob("*.mlirbc"))
        if not mlir_files:
            raise RuntimeError("Syntheke elaboration produced no MLIR bytecode")
        subprocess.run(
            ["firld", *map(str, mlir_files), "--base-circuit", TOP,
             "--no-mangle", "--emit-bytecode", "-o", str(work / "linked.mlirbc")],
            check=True,
        )
        formal_layers = bool(params["core"].get("enableFormalLayers", False))
        lowering_opts = "noAlwaysComb,disallowLocalVariables,locationInfoStyle=none"
        firtool_cmd = ["firtool", str(work / "linked.mlirbc"), "--split-verilog", "-disable-all-randomization"]
        if formal_layers:
            firtool_cmd.append("--verification-flavor=sva")
            lowering_opts = "verifLabels," + lowering_opts
        firtool_cmd += [f"--lowering-options={lowering_opts}", "-o", str(work / "rtl")]
        subprocess.run(firtool_cmd, check=True)
        rtl_dir = output / "rtl"
        if rtl_dir.exists():
            shutil.rmtree(rtl_dir)
        rtl_dir.mkdir(parents=True, exist_ok=True)
        formal_files, dv_files = [], []
        for path in sorted((work / "rtl").glob("*.sv")):
            if is_formal_file(path.name):
                if formal_layers:
                    formal_files.append(path)
            elif is_dv_file(path.name):
                dv_files.append(path)
            else:
                shutil.copyfile(path, rtl_dir / path.name)
        for leaf in sorted((ROOT / "ditdah_e2/src").rglob("*.sv")):
            shutil.copyfile(leaf, rtl_dir / leaf.name)
        if dv_files:
            dv_dir = rtl_dir / "dv"
            dv_dir.mkdir(exist_ok=True)
            for path in dv_files:
                shutil.copyfile(path, dv_dir / path.name)
            dv_list = sorted(p.name for p in dv_files if not p.name.startswith("ref_"))
            if dv_list:
                (dv_dir / "filelist.f").write_text("\n".join(dv_list) + "\n")
        write_formal_outputs(formal_files, rtl_dir / "formal")
        shutil.copyfile(work / "syntheke/syntheke_spec.json", output / "syntheke_spec.json")
        shutil.copyfile(work / "linked.mlirbc", output / "linked.mlirbc")
        shutil.copyfile(params_file, output / "parameters.json")
        rtl = sorted(rtl_dir.glob("*.sv"))
        if not (rtl_dir / f"{TOP}.sv").is_file() or not (rtl_dir / "DitDahE2Platform.sv").is_file():
            raise RuntimeError("Missing generated Syntheke platform RTL")
        (rtl_dir / "filelist.f").write_text("\n".join(p.name for p in rtl) + "\n")
        manifest = {
            "top": TOP,
            "parameters": params,
            "clockHz": clock_hz,
            "tickRateHz": tick_hz,
            "rtlHashes": {p.name: digest(p) for p in rtl},
            "specHash": digest(output / "syntheke_spec.json"),
            "firtool": subprocess.check_output(["firtool", "--version"], text=True).strip(),
            "exitStatus": 0,
        }
        (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", type=Path, default=ROOT / "platform.json")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--clock-hz", type=int, default=50000000)
    parser.add_argument("--tick-hz", type=int, default=1000000)
    parser.add_argument("--enable-jtag", action="store_true")
    parser.add_argument("--output", type=Path, default=Path("result/syntheke-platform"))
    args = parser.parse_args()
    core = json.loads(args.config.read_text()) if args.config else None
    build(args.output, args.platform, core, clock_hz=args.clock_hz, tick_hz=args.tick_hz, enable_jtag=args.enable_jtag)
    print(f"Generated {TOP} RTL via Syntheke")


if __name__ == "__main__":
    main()
