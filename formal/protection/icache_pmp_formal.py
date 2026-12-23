#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Prove unbounded PMP + MemoryProtection + InstructionCache boundary safety."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
if not __package__:
    sys.path.insert(0, str(ROOT))

from formal.core.core_formal import check_inputs, digest, freeze_tools, tool_versions, write_snapshot


def replace_once(content: str, old: str, new: str, desc: str) -> str:
    assert content.count(old) == 1, f"{desc} no longer matches RTL"
    return content.replace(old, new, 1)


def observe_protection(content: str) -> str:
    signals = ("active", "denied", "held", "heldPermission")
    for signal in signals:
        assert re.search(rf"\breg\s+{signal}\b", content), f"Missing protection signal: {signal}"
    ports = "  output " + ", ".join("formal_" + name for name in signals) + ",\n"
    content = replace_once(content, "module DitDahE2MemoryProtection(\n", "module DitDahE2MemoryProtection(\n" + ports,
                           "MemoryProtection header")
    assigns = "".join(f"  assign formal_{name} = {name};\n" for name in signals)
    return replace_once(content, "endmodule", assigns + "endmodule", "MemoryProtection endmodule")


def observe_icache(content: str) -> str:
    signals = (
        ("state", "[2:0] "),
        ("reqAddr", "[31:0] "),
        ("reqMachine", ""),
        ("reqLineAllowed", ""),
        ("fillSingle", ""),
        ("fillWord", "[1:0] "),
    )
    for name, _ in signals:
        assert re.search(rf"\breg\s+(?:\[[^\]]+\]\s+)?{name}\b", content), f"Missing ICache signal: {name}"
    ports = "".join(f"  output {width}formal_{name},\n" for name, width in signals)
    content = replace_once(content, "module DitDahE2InstructionCache(\n", "module DitDahE2InstructionCache(\n" + ports,
                           "InstructionCache header")
    assigns = "".join(f"  assign formal_{name} = {name};\n" for name, _ in signals)
    return replace_once(content, "endmodule", assigns + "endmodule", "InstructionCache endmodule")


def mutate_icache_bypass(content: str) -> str:
    new_text, count = re.subn(r"(\bfillSingle\s*<=\s*)~reqLineAllowed(;)", r"\g<1>1'h0\g<2>", content, count=1)
    assert count == 1 and new_text != content, "ICache single-word bypass mutation no longer matches RTL"
    return new_text


def build_default_rtl(work: Path) -> Path:
    cfg = work / "icache_pmp_formal.json"
    cfg.write_text(json.dumps({
        "enableM": False,
        "enableC": True,
        "protectedMode": True,
        "iCacheBytes": 4096,
    }, indent=2) + "\n")
    rtl_dir = work / "rtl"
    subprocess.run(
        ["python3", str(ROOT / "scripts/build_rtl.py"), "--config", str(cfg), "--output", str(rtl_dir)],
        cwd=ROOT, check=True, stdout=subprocess.DEVNULL,
    )
    return rtl_dir


def run_case(work: Path, output: Path, rtl: dict[str, bytes], wrapper: bytes,
             name: str, mode: str, depth: int, negative: bool = False) -> dict:
    case = work / name
    case.mkdir()
    icache_src = observe_icache(rtl["DitDahE2InstructionCache.sv"].decode())
    if negative:
        icache_src = mutate_icache_bypass(icache_src)
    (case / "DitDahE2Pmp.sv").write_bytes(rtl["DitDahE2Pmp.sv"])
    (case / "DitDahE2MemoryProtection.sv").write_text(observe_protection(rtl["DitDahE2MemoryProtection.sv"].decode()))
    (case / "DitDahE2InstructionCache.sv").write_text(icache_src)
    (case / "Sram.sv").write_bytes(rtl["Sram.sv"])
    (case / "icache_pmp_formal.sv").write_bytes(wrapper)

    define = "-DREFINEMENT " if mode == "prove" else ""
    files = ("DitDahE2Pmp.sv", "DitDahE2MemoryProtection.sv", "DitDahE2InstructionCache.sv", "Sram.sv", "icache_pmp_formal.sv")
    remove_cover = "\nchformal -cover -remove" if mode in ("prove", "bmc") else ""
    config = (
        f"[options]\nmode {mode}\ndepth {depth}\n"
        "[engines]\nsmtbmc bitwuzla\n"
        f"[script]\nread_slang {define}--top icache_pmp_formal -I . {' '.join(files)}\n"
        f"prep -top icache_pmp_formal{remove_cover}\n"
        "[files]\n" + "\n".join(files) + "\n"
    )
    (case / "run.sby").write_text(config)
    frozen = {path: path.read_bytes() for path in case.iterdir() if path.is_file()}
    archive = output / f"{name}-inputs"
    archive.mkdir(exist_ok=True)
    archived = {}
    for path, value in frozen.items():
        saved = archive / path.name
        saved.write_bytes(value)
        archived[saved] = value
    check_inputs(frozen)
    check_inputs(archived)

    sby_cmd = ["sby", "-f"]
    yosys_bin = shutil.which("yosys")
    if yosys_bin:
        sby_cmd.extend(["--yosys", yosys_bin])
    sby_cmd.append("run.sby")
    print(f"Running icache_pmp_formal {name} ({mode} d={depth})", flush=True)
    run = subprocess.run(sby_cmd, cwd=case, capture_output=True, text=True)
    log = (run.stdout + run.stderr).replace(str(work), "<workspace>")
    (output / f"{name}.log").write_text(log)
    check_inputs(frozen)
    check_inputs(archived)

    status_path = case / "run/status"
    status = status_path.read_text().split()[0] if status_path.is_file() else "ERROR"
    traces = list((case / "run/engine_0").glob("trace*.*"))
    for trace in traces:
        shutil.copyfile(trace, output / f"{name}-{trace.name}")
    reached = len(re.findall(r"Reached cover statement", log))
    expected_status, expected_rc = ("FAIL", 2) if negative else ("PASS", 0)
    assert status == expected_status and run.returncode == expected_rc, (
        f"{name}: {status} (exit {run.returncode})\n{log[-2000:]}"
    )
    if negative:
        assert any(t.suffix == ".vcd" for t in traces), "Missing counterexample trace"
    if mode == "cover":
        assert reached == 5, f"Expected 5 covers reached, got {reached}"
    outcome = {
        "name": name,
        "mode": mode,
        "depth": depth,
        "engine": "smtbmc bitwuzla",
        "status": status,
        "exitStatus": run.returncode,
        "reachedCovers": reached,
        "inputHashes": {path.name: hashlib.sha256(value).hexdigest() for path, value in frozen.items()},
        "traceHashes": {trace.name: digest(trace) for trace in traces},
    }
    (output / f"{name}.json").write_text(json.dumps(outcome, indent=2) + "\n")
    return outcome


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rtl", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=Path("result/icache-pmp-formal"))
    parser.add_argument("--prove-depth", type=int, default=4)
    args = parser.parse_args()
    if args.prove_depth < 2:
        parser.error("Induction requires at least depth 2")

    wrapper_path = Path(__file__).with_suffix(".sv")
    wrapper_bytes = wrapper_path.read_bytes()
    tool_inputs, tool_hashes = freeze_tools()
    args.output.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="ditdah-e2-icache-pmp-formal-") as directory:
        work = Path(directory)
        rtl_dir = args.rtl if args.rtl is not None else build_default_rtl(work)
        manifest = json.loads((rtl_dir / "manifest.json").read_text())
        params = manifest["parameters"]
        assert params.get("protectedMode") and params.get("iCacheBytes", 0) > 0, (
            "icache_pmp_formal requires protectedMode=true and iCacheBytes>0"
        )
        rtl_names = ("DitDahE2Pmp.sv", "DitDahE2MemoryProtection.sv", "DitDahE2InstructionCache.sv", "Sram.sv")
        rtl = {name: (rtl_dir / name).read_bytes() for name in rtl_names}
        contents = {
            "manifest.json": (rtl_dir / "manifest.json").read_bytes(),
            "formal/protection/icache_pmp_formal.sv": wrapper_bytes,
            "formal/protection/icache_pmp_formal.py": Path(__file__).read_bytes(),
            **{f"rtl/{name}": value for name, value in rtl.items()},
        }
        archived = write_snapshot(args.output, contents)
        outcomes = [
            run_case(work, args.output, rtl, wrapper_bytes, "prove", "prove", args.prove_depth, False),
            run_case(work, args.output, rtl, wrapper_bytes, "cover", "cover", 12, False),
            run_case(work, args.output, rtl, wrapper_bytes, "negative-bypass", "bmc", 12, True),
        ]
        check_inputs(archived)
        check_inputs(tool_inputs)

    report = {
        "scope": "unbounded compositional proof of PMP + MemoryProtection + InstructionCache boundary safety",
        "parameters": params,
        "toolHashes": tool_hashes,
        **tool_versions(),
        "outcomes": outcomes,
        "exitStatus": 0,
    }
    (args.output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"PASS: {len(outcomes)} icache_pmp formal checks (prove, 5 covers, negative bypass mutation)")


if __name__ == "__main__":
    main()
