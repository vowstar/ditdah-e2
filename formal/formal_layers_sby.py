#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Run yosys-slang + SBY prove, cover, and RTL mutation controls on Formal layers."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]

SYNC_RESET_SV = """\
module ditdah_e2_formal_sync_reset(
  input logic clock,
  input logic reset
);
  reg f_init = 1'b1;
  always @(posedge clock) begin
    f_init <= 1'b0;
    if (f_init) assume (reset);
    else assume (!reset);
  end
endmodule
"""

JTAG_WRAPPER_SV = """\
module ditdah_e2_jtag_formal_top(
  input wire tms,
  input wire tdi,
  input wire dmi_request_ready,
  input wire dmi_response_valid,
  input wire [31:0] dmi_response_bits_data,
  input wire [1:0] dmi_response_bits_status
);
  (* gclk *) reg gclk;
  reg f_tck = 1'b0;
  reg f_rst = 1'b1;
  always @(posedge gclk) begin
    f_tck <= ~f_tck;
    f_rst <= 1'b0;
  end
  wire tdo;
  wire tdoEnable;
  wire dmi_request_valid;
  wire [6:0] dmi_request_bits_address;
  wire [31:0] dmi_request_bits_data;
  wire [1:0] dmi_request_bits_op;
  wire dmi_response_ready;
  DitDahE2JtagDtm dut (
    .tck(f_tck),
    .reset(f_rst),
    .trstN(~f_rst),
    .tms(tms),
    .tdi(tdi),
    .tdo(tdo),
    .tdoEnable(tdoEnable),
    .dmi_request_ready(dmi_request_ready),
    .dmi_request_valid(dmi_request_valid),
    .dmi_request_bits_address(dmi_request_bits_address),
    .dmi_request_bits_data(dmi_request_bits_data),
    .dmi_request_bits_op(dmi_request_bits_op),
    .dmi_response_ready(dmi_response_ready),
    .dmi_response_valid(dmi_response_valid),
    .dmi_response_bits_data(dmi_response_bits_data),
    .dmi_response_bits_status(dmi_response_bits_status)
  );
endmodule
"""

JTAG_COVER_WRAPPER_SV = """\
module ditdah_e2_jtag_formal_top(
  input wire tdi,
  input wire dmi_request_ready,
  input wire dmi_response_valid,
  input wire [31:0] dmi_response_bits_data,
  input wire [1:0] dmi_response_bits_status
);
  (* gclk *) reg gclk;
  reg f_tck = 1'b0;
  reg f_rst = 1'b1;
  reg [6:0] f_cyc = 7'd0;
  always @(posedge gclk) begin
    f_tck <= ~f_tck;
    f_rst <= 1'b0;
    if (f_tck && !f_rst && f_cyc != 7'd127) f_cyc <= f_cyc + 7'd1;
  end
  // Valid IEEE 1149.1 TAP schedule: release reset -> IR shift (5b) -> Update-IR -> DR shift (41b) -> Update-DR -> RTI.
  wire tms = (f_cyc == 7'd4)  || (f_cyc == 7'd5)  || (f_cyc == 7'd12) || (f_cyc == 7'd13) ||
             (f_cyc == 7'd14) || (f_cyc == 7'd57) || (f_cyc == 7'd58);
  wire tdo;
  wire tdoEnable;
  wire dmi_request_valid;
  wire [6:0] dmi_request_bits_address;
  wire [31:0] dmi_request_bits_data;
  wire [1:0] dmi_request_bits_op;
  wire dmi_response_ready;
  DitDahE2JtagDtm dut (
    .tck(f_tck),
    .reset(f_rst),
    .trstN(~f_rst),
    .tms(tms),
    .tdi(tdi),
    .tdo(tdo),
    .tdoEnable(tdoEnable),
    .dmi_request_ready(dmi_request_ready),
    .dmi_request_valid(dmi_request_valid),
    .dmi_request_bits_address(dmi_request_bits_address),
    .dmi_request_bits_data(dmi_request_bits_data),
    .dmi_request_bits_op(dmi_request_bits_op),
    .dmi_response_ready(dmi_response_ready),
    .dmi_response_valid(dmi_response_valid),
    .dmi_response_bits_data(dmi_response_bits_data),
    .dmi_response_bits_status(dmi_response_bits_status)
  );
endmodule
"""

DMI_BRIDGE_WRAPPER_SV = """\
module ditdah_e2_bridge_formal_top(
  input wire tick_sys,
  input wire tick_tap,
  input wire upstream_request_valid,
  input wire [6:0] upstream_request_bits_address,
  input wire [31:0] upstream_request_bits_data,
  input wire [1:0] upstream_request_bits_op,
  input wire upstream_response_ready,
  input wire downstream_request_ready,
  input wire downstream_response_valid,
  input wire [31:0] downstream_response_bits_data,
  input wire [1:0] downstream_response_bits_status
);
  (* gclk *) reg gclk;
  reg f_sys = 1'b0;
  reg f_tap = 1'b0;
  reg f_rst = 1'b1;
  reg [1:0] f_sys_stall = 2'd0;
  reg [1:0] f_tap_stall = 2'd0;
  wire do_sys = tick_sys || (f_sys_stall == 2'd2);
  wire do_tap = tick_tap || (f_tap_stall == 2'd2);
  always @(posedge gclk) begin
    if (do_sys) begin
      f_sys <= ~f_sys;
      f_sys_stall <= 2'd0;
    end else begin
      f_sys_stall <= f_sys_stall + 2'd1;
    end
    if (do_tap) begin
      f_tap <= ~f_tap;
      f_tap_stall <= 2'd0;
    end else begin
      f_tap_stall <= f_tap_stall + 2'd1;
    end
    f_rst <= 1'b0;
  end
  wire upstream_request_ready;
  wire upstream_response_valid;
  wire [31:0] upstream_response_bits_data;
  wire [1:0] upstream_response_bits_status;
  wire downstream_request_valid;
  wire [6:0] downstream_request_bits_address;
  wire [31:0] downstream_request_bits_data;
  wire [1:0] downstream_request_bits_op;
  wire downstream_response_ready;
  DitDahE2DmiBridge dut (
    .clock(f_sys),
    .tck(f_tap),
    .reset(f_rst),
    .upstream_request_ready(upstream_request_ready),
    .upstream_request_valid(upstream_request_valid),
    .upstream_request_bits_address(upstream_request_bits_address),
    .upstream_request_bits_data(upstream_request_bits_data),
    .upstream_request_bits_op(upstream_request_bits_op),
    .upstream_response_ready(upstream_response_ready),
    .upstream_response_valid(upstream_response_valid),
    .upstream_response_bits_data(upstream_response_bits_data),
    .upstream_response_bits_status(upstream_response_bits_status),
    .downstream_request_ready(downstream_request_ready),
    .downstream_request_valid(downstream_request_valid),
    .downstream_request_bits_address(downstream_request_bits_address),
    .downstream_request_bits_data(downstream_request_bits_data),
    .downstream_request_bits_op(downstream_request_bits_op),
    .downstream_response_ready(downstream_response_ready),
    .downstream_response_valid(downstream_response_valid),
    .downstream_response_bits_data(downstream_response_bits_data),
    .downstream_response_bits_status(downstream_response_bits_status)
  );
endmodule
"""


def formal_jobs(default: int = 4) -> int:
    raw = os.environ.get("FORMAL_JOBS", str(default))
    try:
        return max(1, min(8, int(raw)))
    except ValueError:
        return default


def _read_list(path: Path) -> list[str]:
    if not path.is_file():
        return []
    return [line.strip() for line in path.read_text().splitlines() if line.strip()]


def collect_formal_sources(
    rtl_dir: Path,
    top: str,
    *,
    include_safety: bool = True,
    include_assume: bool = True,
    include_cover: bool = False,
    top_assume_only: bool = False,
    top_only: bool = False,
) -> tuple[list[Path], list[Path]]:
    """Return (rtl_files, formal_files) from separated RTL + formal/ outputs."""
    rtl_files = [rtl_dir / name for name in _read_list(rtl_dir / "filelist.f")]
    formal_dir = rtl_dir / "formal"
    selected: list[str] = []

    def filter_top(names: list[str]) -> list[str]:
        return [n for n in names if n.startswith(f"{top}_") or n.startswith(f"layers-{top}-")]

    if include_safety:
        safety = _read_list(formal_dir / "safety.f")
        selected.extend(filter_top(safety) if top_only else safety)
    if include_assume:
        assumes = _read_list(formal_dir / "assume.f")
        if top_assume_only or top_only:
            assumes = filter_top(assumes)
        selected.extend(assumes)
    if include_cover:
        covers = _read_list(formal_dir / "cover.f")
        selected.extend(filter_top(covers) if top_only else covers)

    seen: set[str] = set()
    formal_files: list[Path] = []
    for name in selected:
        if name not in seen:
            seen.add(name)
            formal_files.append(formal_dir / name)
    return rtl_files, formal_files


def count_declared_properties(formal_files: list[Path]) -> tuple[int, int]:
    asserts: set[str] = set()
    covers: set[str] = set()
    for path in formal_files:
        if not path.is_file():
            continue
        text = path.read_text()
        for m in re.finditer(r"(?m)^\s*([A-Za-z_]\w*)\s*:\s*(assert|cover)\b", text):
            if m.group(2) == "assert":
                asserts.add(m.group(1))
            else:
                covers.add(m.group(1))
    return len(asserts), len(covers)


def run_slang_sby_task(
    *,
    work_dir: Path,
    rtl_dir: Path,
    top: str,
    tag: str,
    mode: str,
    depth: int,
    expect_pass: bool = True,
    engine: str = "smtbmc z3",
    include_safety: bool = True,
    include_assume: bool = True,
    include_cover: bool = False,
    top_assume_only: bool = False,
    top_only: bool = False,
    mutated_files: dict[str, str] | None = None,
    clock_signal: str = "clock",
    reset_signal: str = "reset",
    reset_kind: str = "sync",
    multiclock: bool = False,
    extra_script_lines: list[str] | None = None,
    vcd: bool = False,
) -> dict:
    """Run one SBY task using yosys-slang over separated RTL + Formal-layer files."""
    t0 = monotonic()
    task_root = work_dir / f"slang_{tag}"
    task_root.mkdir(parents=True, exist_ok=True)
    rtl_files, formal_files = collect_formal_sources(
        rtl_dir,
        top,
        include_safety=include_safety,
        include_assume=include_assume,
        include_cover=include_cover,
        top_assume_only=top_assume_only,
        top_only=top_only,
    )
    formal_dir = rtl_dir / "formal"
    staged_rtl: list[Path] = []
    mutated_files = mutated_files or {}
    for src in rtl_files:
        if src.name in mutated_files:
            dst = task_root / src.name
            dst.write_text(mutated_files[src.name])
            staged_rtl.append(dst)
        else:
            staged_rtl.append(src)

    staged_formal: list[Path] = []
    for src in formal_files:
        strip_sub_includes = src.name.startswith(f"layers-{top}-") and (
            top_only or (top_assume_only and "Formal-Assume" in src.name)
        )
        if strip_sub_includes:
            filtered = "\n".join(
                line for line in src.read_text().splitlines()
                if not line.lstrip().startswith("`include ") or f"layers-{top}-Formal.sv" in line
            ) + "\n"
            dst = task_root / src.name
            dst.write_text(filtered)
            staged_formal.append(dst)
        else:
            staged_formal.append(src)

    included_layers: set[str] = set()
    for src in staged_formal:
        if src.name.startswith("layers-"):
            for m in re.finditer(r'`include\s+"([^"]+)"', src.read_text()):
                included_layers.add(m.group(1))
    top_formal = [src for src in staged_formal if src.name not in included_layers]
    extra_layer_headers = [src for src in staged_formal if src.name in included_layers]

    reset_sv = task_root / "ditdah_e2_formal_reset.sv"
    sby_top = top
    use_verilog_wrapper = False
    if reset_kind == "jtag":
        reset_sv.write_text(JTAG_COVER_WRAPPER_SV if mode == "cover" else JTAG_WRAPPER_SV)
        sby_top = "ditdah_e2_jtag_formal_top"
        use_verilog_wrapper = True
    elif reset_kind == "dmi_bridge":
        reset_sv.write_text(DMI_BRIDGE_WRAPPER_SV)
        sby_top = "ditdah_e2_bridge_formal_top"
        use_verilog_wrapper = True
    else:
        reset_sv.write_text(
            SYNC_RESET_SV
            + f"bind {top} ditdah_e2_formal_sync_reset u_ditdah_e2_formal_sync_reset "
            + f"(.clock({clock_signal}), .reset({reset_signal}));\n"
        )

    slang_list: list[Path] = [*staged_rtl, *top_formal] if use_verilog_wrapper else [*staged_rtl, *top_formal, reset_sv]
    header_files = sorted(formal_dir.glob("layers-*-Formal.sv")) if formal_dir.is_dir() else []
    sby_files = list(dict.fromkeys([*slang_list, reset_sv, *extra_layer_headers, *header_files]))

    slang_inputs = " ".join(p.name for p in slang_list)
    if use_verilog_wrapper:
        script_lines = [
            f"read_slang --top {top} -I . {slang_inputs}",
            f"read_verilog -formal {reset_sv.name}",
            f"prep -top {sby_top}",
        ]
    else:
        script_lines = [
            f"read_slang --top {sby_top} -I . {slang_inputs}",
            f"prep -top {sby_top}",
        ]
    if mode in ("bmc", "prove") and not include_cover:
        script_lines.append("chformal -cover -remove")
    if extra_script_lines:
        script_lines.extend(extra_script_lines)

    options_lines = [
        f"mode {mode}",
        f"depth {depth}",
    ]
    if multiclock:
        options_lines.append("multiclock on")
    if not vcd:
        options_lines.append("vcd off")

    sby_path = task_root / f"{tag}.sby"
    sby_text = (
        "[options]\n"
        + "\n".join(options_lines)
        + "\n\n[engines]\n"
        + f"{engine}\n"
        + "\n[script]\n"
        + "\n".join(script_lines)
        + "\n\n[files]\n"
        + "\n".join(str(p.resolve()) for p in sby_files)
        + "\n"
    )
    sby_path.write_text(sby_text)

    sby_cmd = ["sby", "-f"]
    yosys_bin = shutil.which("yosys")
    if yosys_bin:
        sby_cmd.extend(["--yosys", yosys_bin])
    sby_cmd.append(str(sby_path))

    proc = subprocess.run(sby_cmd, cwd=task_root, capture_output=True, text=True)
    elapsed = round(monotonic() - t0, 2)
    status_path = task_root / tag / "status"
    status_word = status_path.read_text().split()[0] if status_path.is_file() else "ERROR"

    assert_count, cover_count = count_declared_properties(staged_formal)
    reached_covers = len(re.findall(r"Reached cover statement", proc.stdout))

    if expect_pass:
        if proc.returncode != 0 or status_word != "PASS":
            raise AssertionError(
                f"SBY {tag} ({mode} d={depth}) failed (rc={proc.returncode}, status={status_word}) "
                f"in {elapsed}s:\n{proc.stdout[-2500:]}\n{proc.stderr[-1000:]}"
            )
    else:
        traces = sorted((task_root / tag / "engine_0").glob("trace*.*"))
        if proc.returncode != 2 or status_word != "FAIL" or not traces:
            raise AssertionError(
                f"Negative control {tag} did not produce counterexample "
                f"(rc={proc.returncode}, status={status_word}, traces={len(traces)}) "
                f"in {elapsed}s:\n{proc.stdout[-2000:]}\n{proc.stderr[-1000:]}"
            )

    return {
        "tag": tag,
        "top": top,
        "mode": mode,
        "depth": depth,
        "engine": engine,
        "status": "PASS" if expect_pass else "CAUGHT",
        "solverStatus": status_word,
        "declaredAsserts": assert_count,
        "declaredCovers": cover_count,
        "reachedCovers": reached_covers,
        "seconds": elapsed,
    }


def _copy_formal_and_rtl(out_sv_dir: Path, rtl_dir: Path, extra_leaves: list[Path] | None = None) -> None:
    rtl_dir.mkdir(parents=True, exist_ok=True)
    formal_dir = rtl_dir / "formal"
    formal_dir.mkdir(parents=True, exist_ok=True)
    rtl_names: list[str] = []
    formal_names: list[str] = []
    for path in sorted(out_sv_dir.glob("*.sv")):
        if "_Formal" in path.name or "-Formal" in path.name:
            shutil.copyfile(path, formal_dir / path.name)
            formal_names.append(path.name)
        else:
            shutil.copyfile(path, rtl_dir / path.name)
            rtl_names.append(path.name)
    for leaf in extra_leaves or []:
        shutil.copyfile(leaf, rtl_dir / leaf.name)
        rtl_names.append(leaf.name)
    (rtl_dir / "filelist.f").write_text("\n".join(sorted(rtl_names)) + "\n")
    (formal_dir / "filelist.f").write_text("\n".join(sorted(formal_names)) + "\n")
    for fname, needle in (
        ("safety.f", ("Formal_Safety", "Formal-Safety")),
        ("assume.f", ("Formal_Assume", "Formal-Assume")),
        ("cover.f", ("Formal_Cover", "Formal-Cover")),
        ("liveness.f", ("Formal_Liveness", "Formal-Liveness")),
    ):
        entries = [n for n in sorted(formal_names) if any(t in n for t in needle)]
        if entries:
            (formal_dir / fname).write_text("\n".join(entries) + "\n")


def build_unit(cfg: dict, top: str, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = out_dir / "config.json"
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n")
    rtl_dir = out_dir / "rtl"
    subprocess.run(
        [
            "python3", "scripts/build_rtl.py",
            "--top", top,
            "--config", str(cfg_path),
            "--formal-layers",
            "--output", str(rtl_dir),
        ],
        check=True,
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
    )
    return rtl_dir


def build_custom_generator(generator: str, top: str, params: dict, out_dir: Path, extra_leaves: list[str] = ()) -> Path:
    rtl_dir = out_dir / "rtl"
    with tempfile.TemporaryDirectory(prefix=f"ditdah-e2-{top}-") as d:
        work = Path(d)
        (work / "parameters.json").write_text(json.dumps(params) + "\n")
        env = dict(
            os.environ,
            DITDAH_E2_SOURCE=str((ROOT / "ditdah_e2/src").resolve()),
            DITDAH_E2_GENERATOR=generator,
        )
        subprocess.run(
            ["elaborate-ditdah-e2", "design", "parameters.json"],
            cwd=work, env=env, check=True, stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "firld", *map(str, sorted(work.glob("*.mlirbc"))),
                "--base-circuit", top, "--no-mangle",
                "--emit-bytecode", "-o", str(work / "linked.mlirbc"),
            ],
            check=True,
        )
        subprocess.run(
            [
                "firtool", str(work / "linked.mlirbc"), "--split-verilog",
                "-disable-all-randomization", "--verification-flavor=sva",
                "--lowering-options=verifLabels,noAlwaysComb,disallowLocalVariables,locationInfoStyle=none",
                "-o", str(work / "out"),
            ],
            check=True,
        )
        _copy_formal_and_rtl(
            work / "out",
            rtl_dir,
            [ROOT / "ditdah_e2/src" / leaf for leaf in extra_leaves],
        )
    return rtl_dir


def mutate_regex(text: str, pattern: str, replacement: str, desc: str) -> str:
    new_text, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count != 1 or new_text == text:
        raise RuntimeError(f"Mutation '{desc}' did not match target RTL (count={count})")
    return new_text


def make_mutation(rtl_dir: Path, filename: str, pattern: str, replacement: str, desc: str) -> dict[str, str]:
    src = (rtl_dir / filename).read_text()
    return {filename: mutate_regex(src, pattern, replacement, desc)}


def module_specs(bundle: Path, selected: set[str] | None = None, jobs: int = 4) -> list[dict]:
    defs: list[tuple[str, object, dict]] = []

    def reg(
        name: str,
        top: str,
        builder,
        *,
        clock: str = "clock",
        reset: str = "reset",
        reset_kind: str = "sync",
        multiclock: bool = False,
        prove_mode: str = "prove",
        prove_engine: str = "smtbmc z3",
        prove_depth: int = 20,
        cover_depth: int = 24,
        mut_depth: int = 16,
        top_only: bool = False,
        top_assume_only: bool = False,
        mut_file: str,
        mut_pattern: str,
        mut_replacement: str,
        mut_desc: str,
        extra_script_lines: list[str] | None = None,
    ) -> None:
        if selected is not None and name not in selected:
            return
        defs.append((name, builder, {
            "name": name,
            "top": top,
            "clock": clock,
            "reset": reset,
            "reset_kind": reset_kind,
            "multiclock": multiclock,
            "prove_mode": prove_mode,
            "prove_engine": prove_engine,
            "prove_depth": prove_depth,
            "cover_depth": cover_depth,
            "mut_depth": mut_depth,
            "top_only": top_only,
            "top_assume_only": top_assume_only,
            "mut_file": mut_file,
            "mut_pattern": mut_pattern,
            "mut_replacement": mut_replacement,
            "mut_desc": mut_desc,
            "extra_script_lines": extra_script_lines,
        }))

    reg(
        "AxiLiteConcurrent", "DitDahE2AxiLite",
        lambda: build_unit({"axiConcurrent": True}, "DitDahE2AxiLite", bundle / "AxiLiteConcurrent"),
        clock="clock_clock", reset="reset_reset",
        mut_file="DitDahE2AxiLite.sv",
        mut_pattern=r"(\bwire\s+axi_b_ready_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>1'h1\g<3>",
        mut_desc="assert AXI B ready without outstanding AW/W",
    )
    reg(
        "AxiLiteSerial", "DitDahE2AxiLite",
        lambda: build_unit({"axiConcurrent": False}, "DitDahE2AxiLite", bundle / "AxiLiteSerial"),
        clock="clock_clock", reset="reset_reset",
        mut_file="DitDahE2AxiLite.sv",
        mut_pattern=r"(\bwire\s+instruction_response_valid_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>1'h1\g<3>",
        mut_desc="assert serial instruction_response_valid unconditionally",
    )
    reg(
        "Counters", "DitDahE2Counters",
        lambda: build_unit({}, "DitDahE2Counters", bundle / "Counters"),
        prove_depth=4, cover_depth=8, mut_depth=4,
        mut_file="DitDahE2Counters.sv",
        mut_pattern=r"(\bwire\s+incInstret\s*=\s*retire\s*&\s*~\(inhibit\[2\]\)\s*&\s*~)writeInstretLo(;)",
        mut_replacement=r"\g<1>writeInstret\g<2>",
        mut_desc="suppress minstret low increment on high-half write",
    )
    reg(
        "Pmp", "DitDahE2Pmp",
        lambda: build_unit({"protectedMode": True, "iCacheBytes": 4096}, "DitDahE2Pmp", bundle / "Pmp"),
        prove_engine="smtbmc bitwuzla", prove_depth=2, cover_depth=4, mut_depth=4,
        mut_file="DitDahE2Pmp.sv",
        mut_pattern=r"(\bwire\s+instruction_allowed_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>1'h0\g<3>",
        mut_desc="force PMP instruction_allowed to 0 (violating all-OFF machine default)",
    )
    reg(
        "MemoryProtection", "DitDahE2MemoryProtection",
        lambda: build_unit({"protectedMode": True, "iCacheBytes": 4096}, "DitDahE2MemoryProtection", bundle / "MemoryProtection"),
        prove_depth=6, cover_depth=12, mut_depth=6,
        mut_file="DitDahE2MemoryProtection.sv",
        mut_pattern=r"(available_layerCapture\s*&\s*input_request_valid\s*&\s*)permitted_layerCapture(;)",
        mut_replacement=r"\g<1>1'h1\g<2>",
        mut_desc="bypass PMP permission gate on MemoryProtection output request",
    )
    reg(
        "Fetch", "DitDahE2Fetch",
        lambda: build_unit({"enableC": True, "branchPrediction": True}, "DitDahE2Fetch", bundle / "Fetch"),
        prove_depth=6, cover_depth=12, mut_depth=6,
        mut_file="DitDahE2Fetch.sv",
        mut_pattern=r"(failed_layerCapture\s*&\s*releaseFirst_layerCapture\s*\?\s*)assemblyPc\s*\+\s*32'h2(\s*:\s*assemblyPc)",
        mut_replacement=r"\g<1>assemblyPc\g<2>",
        mut_desc="report pc instead of pc+2 on RVC second-half straddle fault",
    )
    reg(
        "BranchPrediction", "DitDahE2BranchPrediction",
        lambda: build_unit({"branchPrediction": True}, "DitDahE2BranchPrediction", bundle / "BranchPrediction"),
        prove_depth=6, cover_depth=10, mut_depth=6,
        mut_file="DitDahE2BranchPrediction.sv",
        mut_pattern=r"(\bwire\s+hit\s*=\s*valid\s*&\s*hit_layerCapture\s*&\s*hit_layerCapture_0\s*&\s*)hit_layerCapture_1(;)",
        mut_replacement=r"\g<1>1'h1\g<2>",
        mut_desc="allow BTB prediction on faulting fetch",
    )
    reg(
        "Trigger", "DitDahE2Trigger",
        lambda: build_unit({"enableDebug": True, "triggerCount": 2}, "DitDahE2Trigger", bundle / "Trigger"),
        mut_file="DitDahE2Trigger.sv",
        mut_pattern=r"(\bwire\s+core_nativeAction_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>1'h1\g<3>",
        mut_desc="force trigger nativeAction high unconditionally",
    )
    reg(
        "AtomicMemory", "DitDahE2AtomicMemory",
        lambda: build_custom_generator(
            "AtomicMemory", "DitDahE2AtomicMemory",
            {"baseAddress": 0, "sizeBytes": 64, "readLatency": 1, "enableFormalLayers": True},
            bundle / "AtomicMemory",
            extra_leaves=("AtomicSram.sv", "Sram.sv"),
        ),
        prove_depth=8, cover_depth=16, mut_depth=8,
        mut_file="DitDahE2AtomicMemory.sv",
        mut_pattern=r"(reserved\s*<=\s*\n\s*)~clearReservation",
        mut_replacement=r"\g<1>1'h1",
        mut_desc="ignore clearReservation on atomic reservation register",
    )
    reg(
        "DebugModule", "DitDahE2DebugModule",
        lambda: build_unit({"enableDebug": True, "enableSba": True}, "DitDahE2DebugModule", bundle / "DebugModule"),
        mut_file="DitDahE2DebugModule.sv",
        mut_pattern=r"(\bwire\s+hart_control_halt_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>1'h1\g<3>",
        mut_desc="force debug halt active unconditionally (violating halt/resume exclusivity)",
    )
    reg(
        "TcmInterface", "DitDahE2TcmInterface",
        lambda: build_unit({"enableTcm": True, "enableDebug": True, "enableSba": True}, "DitDahE2TcmInterface", bundle / "TcmInterface"),
        mut_file="DitDahE2TcmInterface.sv",
        mut_pattern=r"(\bwire\s+dataExt_request_valid_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>dataCore_request_valid\g<3>",
        mut_desc="leak TCM-range data request onto dataExt",
    )
    reg(
        "InstructionCache", "DitDahE2InstructionCache",
        lambda: build_unit({"iCacheBytes": 4096}, "DitDahE2InstructionCache", bundle / "InstructionCache"),
        prove_depth=16, cover_depth=24, mut_depth=12,
        mut_file="DitDahE2InstructionCache.sv",
        mut_pattern=r"(\bfillSingle\s*<=\s*)~reqLineAllowed(;)",
        mut_replacement=r"\g<1>1'h0\g<2>",
        mut_desc="disable non-uniform PMP single-word fill guard",
    )
    reg(
        "Fpu", "DitDahE2Fpu",
        lambda: build_unit({"enableFpu": True}, "DitDahE2Fpu", bundle / "Fpu"),
        prove_depth=12, cover_depth=16, mut_depth=10,
        mut_file="DitDahE2Fpu.sv",
        mut_pattern=r"(\bwire\s+response_valid_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>1'h1\g<3>",
        mut_desc="assert FPU response_valid while idle/cancelled",
    )
    reg(
        "FpuUnit", "DitDahE2FpuUnit",
        lambda: build_unit({"enableFpu": True}, "DitDahE2FpuUnit", bundle / "FpuUnit"),
        prove_depth=12, cover_depth=16, mut_depth=10,
        top_assume_only=True,
        mut_file="DitDahE2FpuUnit.sv",
        mut_pattern=r"(\bwire\s+fpLegal_0\s*=\s*[^;]+&\s*)fpEnabled(\s*&[^;]+;)",
        mut_replacement=r"\g<1>1'h1\g<2>",
        mut_desc="bypass mstatus.FS == 0 gating in FpuUnit",
    )
    reg(
        "DebugSystemBus", "DitDahE2DebugSystemBus",
        lambda: build_unit({"enableDebug": True, "enableSba": True}, "DitDahE2DebugSystemBus", bundle / "DebugSystemBus"),
        mut_file="DitDahE2DebugSystemBus.sv",
        mut_pattern=r"(\bwire\s+systemBus_response_ready_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>1'h1\g<3>",
        mut_desc="allow SBA response_ready while idle/requesting",
    )
    reg(
        "JtagDtm", "DitDahE2JtagDtm",
        lambda: build_unit({"enableDebug": True, "enableJtag": True, "jtagIdcode": 0xE2000001}, "DitDahE2JtagDtm", bundle / "JtagDtm"),
        clock="tck", reset="reset", reset_kind="jtag", multiclock=True,
        prove_depth=12, cover_depth=128, mut_depth=12,
        mut_file="DitDahE2JtagDtm.sv",
        mut_pattern=r"(\bassign\s+tdoEnable\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>1'h1\g<3>",
        mut_desc="assert JTAG tdoEnable outside Shift-DR/Shift-IR",
    )
    reg(
        "DmiBridge", "DitDahE2DmiBridge",
        lambda: build_unit({"enableDebug": True, "enableJtag": True, "jtagIdcode": 0xE2000001}, "DitDahE2DmiBridge", bundle / "DmiBridge"),
        clock="clock", reset="reset", reset_kind="dmi_bridge", multiclock=True,
        prove_depth=20, cover_depth=48, mut_depth=16,
        mut_file="DitDahE2DmiBridge.sv",
        mut_pattern=r"(\bwire\s+downstream_request_valid_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>1'h1\g<3>",
        mut_desc="force DmiBridge downstream_request_valid high while waiting/reset",
    )
    reg(
        "AxiLiteRouter", "DitDahE2AxiLiteRouter",
        lambda: build_custom_generator(
            "DitDahE2AxiLiteRouter", "DitDahE2AxiLiteRouter",
            {
                "addressBits": 32,
                "dataBits": 32,
                "periphRegion": {"name": "irq_periph", "base": "805306368", "size": "4096"},
                "memRegions": [
                    {"name": "rom", "base": "0", "size": "65536"},
                    {"name": "sram", "base": "536870912", "size": "65536"},
                ],
                "enableFormalLayers": True,
            },
            bundle / "AxiLiteRouter",
        ),
        clock="clock_clock", reset="reset_reset",
        mut_file="DitDahE2AxiLiteRouter.sv",
        mut_pattern=r"(\bwire\s+periph_ar_valid_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>mem_ar_valid_0\g<3>",
        mut_desc="break AXI4-Lite router one-hot AR slave decode",
    )
    reg(
        "DitDahE2Core", "DitDahE2",
        lambda: build_unit(
            {
                "enableM": False,
                "enableC": True,
                "protectedMode": True,
                "enableDebug": True,
                "triggerCount": 2,
                "enableTcm": True,
                "enableFpu": True,
                "iCacheBytes": 0,
            },
            "DitDahE2",
            bundle / "DitDahE2Core",
        ),
        clock="clock_clock", reset="reset_reset",
        prove_mode="bmc", prove_engine="abc bmc3", prove_depth=15, cover_depth=24, mut_depth=10,
        top_only=True,
        mut_file="DitDahE2.sv",
        mut_pattern=r"(\bwire\s+retire_writes_0\s*=\s*)([^;]+)(;)",
        mut_replacement=r"\g<1>retire_valid_0\g<3>",
        mut_desc="allow trap/x0 retirement to assert retire_writes",
    )
    workers = max(1, min(jobs, len(defs)))
    if workers <= 1:
        specs = []
        for _name, fn, meta in defs:
            meta["rtl"] = fn()
            specs.append(meta)
        return specs
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [(pool.submit(fn), meta) for _name, fn, meta in defs]
        specs = []
        for fut, meta in futs:
            meta["rtl"] = fut.result()
            specs.append(meta)
        return specs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("result/formal-layers"))
    parser.add_argument("--module", action="append", help="Filter to specific module name(s)")
    parser.add_argument("--jobs", type=int, default=formal_jobs())
    args = parser.parse_args()

    t0 = monotonic()
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ditdah-e2-formal-layers-") as d:
        bundle = Path(d)
        t_gen = monotonic()
        wanted = set(args.module) if args.module else None
        specs = module_specs(bundle, selected=wanted, jobs=args.jobs)
        if not specs:
            parser.error(f"No matching modules in {sorted(wanted or ())}")
        gen_s = round(monotonic() - t_gen, 2)
        print(f"Elaborated {len(specs)} Formal-layer targets in {gen_s}s", flush=True)

        work_dir = bundle / "sby"
        tasks: list[dict] = []
        for s in specs:
            common = dict(
                work_dir=work_dir,
                rtl_dir=s["rtl"],
                top=s["top"],
                clock_signal=s["clock"],
                reset_signal=s["reset"],
                reset_kind=s["reset_kind"],
                multiclock=s["multiclock"],
                top_only=s["top_only"],
                top_assume_only=s["top_assume_only"],
                extra_script_lines=s["extra_script_lines"],
            )
            tasks.append(dict(
                **common,
                tag=f"{s['name']}_{s['prove_mode']}",
                mode=s["prove_mode"],
                engine=s["prove_engine"],
                depth=s["prove_depth"],
                include_safety=True,
                include_assume=True,
                include_cover=False,
                expect_pass=True,
            ))
            tasks.append(dict(
                **common,
                tag=f"{s['name']}_cover",
                mode="cover",
                depth=s["cover_depth"],
                include_safety=False,
                include_assume=True,
                include_cover=True,
                expect_pass=True,
            ))
            mut = make_mutation(s["rtl"], s["mut_file"], s["mut_pattern"], s["mut_replacement"], s["mut_desc"])
            tasks.append(dict(
                **common,
                tag=f"{s['name']}_mutation",
                mode="bmc",
                depth=s["mut_depth"],
                include_safety=True,
                include_assume=True,
                include_cover=False,
                mutated_files=mut,
                expect_pass=False,
            ))

        workers = max(1, min(args.jobs, len(tasks)))
        results: list[dict] = []
        if workers <= 1:
            for spec in tasks:
                res = run_slang_sby_task(**spec)
                print(f"  {res['status']:6s} {res['tag']} ({res['mode']} d={res['depth']}, {res['seconds']}s)", flush=True)
                results.append(res)
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(run_slang_sby_task, **spec) for spec in tasks]
                for fut in as_completed(futs):
                    res = fut.result()
                    print(f"  {res['status']:6s} {res['tag']} ({res['mode']} d={res['depth']}, {res['seconds']}s)", flush=True)
                    results.append(res)
            results.sort(key=lambda r: r["tag"])

        total_s = round(monotonic() - t0, 2)
        summary = {
            "modules": len(specs),
            "tasks": len(results),
            "proveCount": sum(1 for r in results if r["mode"] == "prove" and r["status"] == "PASS"),
            "bmcCount": sum(1 for r in results if r["mode"] == "bmc" and r["status"] == "PASS"),
            "coverCount": sum(1 for r in results if r["mode"] == "cover" and r["status"] == "PASS"),
            "mutationCount": sum(1 for r in results if r["status"] == "CAUGHT"),
            "rtlGenSeconds": gen_s,
            "totalSeconds": total_s,
            "results": results,
        }
        (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(
            f"PASS: {summary['modules']} modules "
            f"({summary['proveCount']} prove, {summary['bmcCount']} bmc, "
            f"{summary['coverCount']} cover, {summary['mutationCount']} negative mutations caught) "
            f"in {total_s}s"
        )


if __name__ == "__main__":
    main()
