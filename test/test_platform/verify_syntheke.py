# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Verify native Syntheke negotiation, negative controls, and Verilator execution."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import build_syntheke_platform


NEGATIVE_CASES = (
    ("axi-width-mismatch", "dataBits"),
    ("address-overlap", "overlap"),
    ("clock-domain-mismatch", "clock domain"),
    ("irq-trigger-mismatch", "trigger"),
    ("jtag-tck-mismatch", "tck"),
)

REQUIRED_AXI_PORTS = (
    "mem_aw_valid",
    "mem_aw_ready",
    "mem_aw_bits_addr",
    "mem_aw_bits_prot",
    "mem_w_valid",
    "mem_w_ready",
    "mem_w_bits_data",
    "mem_w_bits_strb",
    "mem_b_valid",
    "mem_b_ready",
    "mem_b_bits_resp",
    "mem_ar_valid",
    "mem_ar_ready",
    "mem_ar_bits_addr",
    "mem_ar_bits_prot",
    "mem_r_valid",
    "mem_r_ready",
    "mem_r_bits_data",
    "mem_r_bits_resp",
)

REQUIRED_JTAG_PORTS = (
    "jtag_tck",
    "jtag_trstN",
    "jtag_tms",
    "jtag_tdi",
    "jtag_tdo",
    "jtag_tdoEnable",
)


def _u(val, bits):
    return val & ((1 << bits) - 1)


def lui(rd, imm20):
    return (_u(imm20, 20) << 12) | (rd << 7) | 0x37


def addi(rd, rs1, imm12):
    return (_u(imm12, 12) << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x13


def lw(rd, rs1, imm12):
    return (_u(imm12, 12) << 20) | (rs1 << 15) | (2 << 12) | (rd << 7) | 0x03


def sw(rs2, rs1, imm12):
    u = _u(imm12, 12)
    return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (2 << 12) | ((u & 0x1F) << 7) | 0x23


def sb(rs2, rs1, imm12):
    u = _u(imm12, 12)
    return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (0 << 12) | ((u & 0x1F) << 7) | 0x23


def beq(rs1, rs2, offset):
    u = _u(offset, 13)
    return (((u >> 12) & 1) << 31) | (((u >> 5) & 0x3F) << 25) | (rs2 << 20) | (rs1 << 15) | \
           (0 << 12) | (((u >> 1) & 0xF) << 8) | (((u >> 11) & 1) << 7) | 0x63


def bne(rs1, rs2, offset):
    u = _u(offset, 13)
    return (((u >> 12) & 1) << 31) | (((u >> 5) & 0x3F) << 25) | (rs2 << 20) | (rs1 << 15) | \
           (1 << 12) | (((u >> 1) & 0xF) << 8) | (((u >> 11) & 1) << 7) | 0x63


def jal(rd, offset):
    u = _u(offset, 21)
    return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3FF) << 21) | (((u >> 11) & 1) << 20) | \
           (((u >> 12) & 0xFF) << 12) | (rd << 7) | 0x6F


def csrrw(rd, csr, rs1):
    return (_u(csr, 12) << 20) | (rs1 << 15) | (1 << 12) | (rd << 7) | 0x73


def csrrs(rd, csr, rs1):
    return (_u(csr, 12) << 20) | (rs1 << 15) | (2 << 12) | (rd << 7) | 0x73


def mret():
    return 0x30200073


def load_imm32(rd, value):
    value &= 0xFFFFFFFF
    lo = value & 0xFFF
    hi = (value >> 12) & 0xFFFFF
    if lo >= 0x800:
        hi = (hi + 1) & 0xFFFFF
        lo -= 0x1000
    insns = [lui(rd, hi)]
    if lo != 0:
        insns.append(addi(rd, rd, lo))
    return insns


def build_test_program(periph_base=0x2000F000, ram_base=0x20000000, console_base=0x10000000):
    """Build an RV32I program exercising Syntheke AXI4-Lite router, IRQ peripheral, and console."""
    handler_pc = 0x100
    fail_pc = 0x180
    words = {}
    pc = 0

    def emit(insn):
        nonlocal pc
        words[pc] = insn
        pc += 4

    def emit_all(insns):
        for insn in insns:
            emit(insn)

    # s0 (x8) = periph_base, s1 (x9) = ram_base, s2 (x18) = console_base
    emit_all(load_imm32(8, periph_base))
    emit_all(load_imm32(9, ram_base))
    emit_all(load_imm32(18, console_base))

    # 1. Verify IRQ peripheral scratch ID (0x45324951) and read/write round-trip
    emit(lw(5, 8, 4))
    emit_all(load_imm32(6, 0x45324951))
    emit(bne(5, 6, fail_pc - pc))

    emit_all(load_imm32(6, 0xCAFEBABE))
    emit(sw(6, 8, 4))
    emit(lw(5, 8, 4))
    emit(bne(5, 6, fail_pc - pc))

    # Exercise per-byte WSTRB partial updates on scratch[15:8] (lane 1)
    emit(addi(7, 0, 0x12))
    emit(sb(7, 8, 5))
    emit(lw(5, 8, 4))
    emit_all(load_imm32(6, 0xCAFE12BE))
    emit(bne(5, 6, fail_pc - pc))

    # 2. Clear RAM flag, install mtvec = handler_pc, enable mie.MEIE (bit 11) and mstatus.MIE (bit 3)
    emit(sw(0, 9, 0))
    emit(addi(5, 0, handler_pc))
    emit(csrrw(0, 0x305, 5))
    emit(addi(5, 0, 1 << 11))
    emit(csrrs(0, 0x304, 5))
    emit(addi(5, 0, 1 << 3))
    emit(csrrs(0, 0x300, 5))

    # 3. Trigger external interrupt via Syntheke AXI4-Lite peripheral -> periph.irq -> platform.meip
    emit(addi(5, 0, 1))
    emit(sw(5, 8, 0))

    # 4. Spin until trap handler writes 0xA5A55A5A to ram_base[0]
    wait_pc = pc
    emit(lw(5, 9, 0))
    emit(beq(5, 0, wait_pc - pc))
    emit_all(load_imm32(6, 0xA5A55A5A))
    emit(bne(5, 6, fail_pc - pc))

    # 5. Print "SYNTHEKE\n" to console
    for ch in b"SYNTHEKE\n":
        emit(addi(5, 0, ch))
        emit(sw(5, 18, 0))

    done_pc = pc
    emit(jal(0, 0))
    assert pc < handler_pc, f"main program overflowed into handler: {pc:#x}"

    # External interrupt trap handler at 0x100
    pc = handler_pc
    emit(csrrs(10, 0x342, 0))  # a0 = mcause
    emit_all(load_imm32(11, 0x8000000B))
    emit(bne(10, 11, fail_pc - pc))
    emit(sw(0, 8, 0))  # clear irqPending
    emit_all(load_imm32(10, 0xA5A55A5A))
    emit(sw(10, 9, 0))
    emit(mret())

    # Failure trap loop at 0x180 (prints '!' and halts at fail_pc + 8)
    pc = fail_pc
    emit(addi(5, 0, ord("!")))
    emit(sw(5, 18, 0))
    emit(jal(0, 0))

    return words, done_pc


def run_negative_controls(work):
    env = dict(os.environ, DITDAH_E2_SOURCE=str((ROOT / "ditdah_e2/src").resolve()))
    results = []
    for case, expected_hint in NEGATIVE_CASES:
        out = work / f"neg-{case}"
        proc = subprocess.run(
            ["syntheke-ditdah-e2", "--mode", "negotiate", "--negative-test", case, "--output", str(out)],
            cwd=work, env=env, capture_output=True, text=True,
        )
        combined = proc.stdout + proc.stderr
        assert proc.returncode != 0, f"Negative test {case} unexpectedly succeeded"
        assert "NegotiationException" in combined, f"Negative test {case} did not raise NegotiationException:\n{combined}"
        assert expected_hint.lower() in combined.lower(), f"Negative test {case} missing '{expected_hint}':\n{combined}"
        results.append({"case": case, "rejected": True, "hint": expected_hint})
    return results


def verify_spec_and_ports(build_dir, *, expect_jtag=False):
    spec = json.loads((build_dir / "syntheke_spec.json").read_text())
    assert spec["topModule"] == "DitDahE2SynthekePlatform"
    assert spec["axi4Lite"] == {"addressBits": 32, "dataBits": 32}
    assert spec["hasJtag"] is expect_jtag
    names = {r["name"] for r in spec["memoryMap"]}
    assert {"rom", "sram", "irq_periph", "console", "timer"} <= names, f"Incomplete memory map: {names}"
    top_sv = (build_dir / "rtl/DitDahE2SynthekePlatform.sv").read_text()
    for port in ("clock_clock", "reset_reset", "tick_tick", *REQUIRED_AXI_PORTS):
        assert port in top_sv, f"Missing expected top port {port} in DitDahE2SynthekePlatform.sv"
    assert "DitDahE2Platform " in top_sv, "DitDahE2Platform must be instantiated directly without a CPU wrapper"
    if expect_jtag:
        for port in REQUIRED_JTAG_PORTS:
            assert port in top_sv, f"Missing JTAG port {port} in JTAG-enabled Syntheke top"
    return spec


def run_verilator(build_dir, spec, work):
    regions = {r["name"]: r for r in spec["memoryMap"]}
    rom = regions["rom"]
    sram = regions["sram"]
    periph = regions["irq_periph"]
    console = regions["console"]
    words, done_pc = build_test_program(
        periph_base=int(str(periph["base"]), 0),
        ram_base=int(str(sram["base"]), 0),
        console_base=int(str(console["base"]), 0),
    )
    image = work / "program.hex"
    image.write_text("".join(f"{a:08x} {w:08x}\n" for a, w in sorted(words.items())))

    rtl_dir = build_dir / "rtl"
    sv_files = [str((rtl_dir / name).resolve()) for name in sorted(p.name for p in rtl_dir.glob("*.sv"))]
    sim_cpp = str((ROOT / "test/test_platform/syntheke_sim.cpp").resolve())
    mdir = work / "verilator_obj"
    compile_cmd = [
        "verilator", "--cc", "--exe", "--build", "-j", "2",
        "--top-module", "DitDahE2SynthekePlatform",
        "--Mdir", str(mdir), "-CFLAGS", "-std=c++17",
        *sv_files, sim_cpp,
    ]
    comp = subprocess.run(compile_cmd, capture_output=True, text=True)
    if comp.returncode != 0:
        raise RuntimeError(f"Verilator compile failed:\n{comp.stdout}\n{comp.stderr}")

    binary = mdir / "VDitDahE2SynthekePlatform"
    run = subprocess.run(
        [str(binary), str(image), str(int(str(rom["base"]), 0)), str(int(str(rom["size"]), 0)),
         str(int(str(sram["base"]), 0)), str(int(str(sram["size"]), 0)), str(done_pc)],
        capture_output=True, text=True,
    )
    if run.returncode != 0:
        raise RuntimeError(f"Syntheke Verilator simulation failed:\n{run.stdout}\n{run.stderr}")

    out_bytes = bytearray()
    irqs = []
    traps = []
    summary_line = ""
    for line in run.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "BYTE":
            out_bytes.append(int(parts[1]))
        elif parts[0] == "IRQ":
            irqs.append({"cycle": int(parts[1]), "pc": int(parts[2], 16),
                         "target": int(parts[3], 16), "cause": int(parts[4], 16)})
        elif parts[0] == "TRAP":
            traps.append(line)
        elif parts[0] == "SUMMARY":
            summary_line = line

    console_text = out_bytes.decode("ascii")
    assert console_text == "SYNTHEKE\n", f"Unexpected console output: {console_text!r} ({summary_line})"
    assert len(irqs) == 1 and irqs[0]["cause"] == 0x8000000B, f"Expected 1 MEIP IRQ, got: {irqs}"
    assert not traps, f"Unexpected synchronous traps: {traps}"
    assert "ram0=a5a55a5a" in summary_line, f"RAM flag mismatch: {summary_line}"
    return {"console": console_text, "irqs": irqs, "summary": summary_line}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("result/syntheke-verification"))
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ditdah-e2-verify-syntheke-") as directory:
        work = Path(directory)
        negatives = run_negative_controls(work)
        default_build = output / "default"
        build_syntheke_platform.build(default_build)
        default_spec = verify_spec_and_ports(default_build, expect_jtag=False)

        jtag_build = output / "jtag"
        build_syntheke_platform.build(jtag_build, enable_jtag=True)
        verify_spec_and_ports(jtag_build, expect_jtag=True)

        sim_result = run_verilator(default_build, default_spec, work)

    report = {
        "exitStatus": 0,
        "scope": "native Syntheke negotiation, negative controls, JTAG elaboration, and Verilator execution",
        "negativeControls": negatives,
        "simulation": sim_result,
    }
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"PASS: Syntheke platform verified ({len(negatives)} negative controls, JTAG elaboration, Verilator IRQ+AXI4-Lite+console)")


if __name__ == "__main__":
    main()
