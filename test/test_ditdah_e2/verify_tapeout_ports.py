# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Verify trace gating, DFT hooks, warm reset, boot straps, NMI, and clock-gated wakeup."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]

LINKER_SCRIPT = """ENTRY(_start)
MEMORY {
  ROM (rx)  : ORIGIN = 0x00000000, LENGTH = 0x00010000
  RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 0x00010000
}
SECTIONS {
  .text : { *(.text.init) *(.text*) } > ROM
  .rodata : { *(.rodata*) } > ROM
  .data : { *(.data*) } > RAM AT > ROM
  .bss : { *(.bss*) } > RAM
}
"""


def run(cmd: list[str], cwd: Path) -> str:
    proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def build_rtl(work: Path, name: str, config: dict) -> Path:
    cfg = work / f"{name}.json"
    cfg.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    out = work / f"rtl_{name}"
    run(["python3", str(ROOT / "scripts/build_rtl.py"), "--config", str(cfg), "--output", str(out)], ROOT)
    return out


def count_module_pins(sv_path: Path, top: str = "DitDahE2") -> tuple[int, int, dict[str, tuple[str, int]]]:
    text = sv_path.read_text(encoding="utf-8")
    match = re.search(rf"\bmodule\s+{top}\s*\((.*?)\);", text, re.S)
    if not match:
        raise RuntimeError(f"Module header {top} not found in {sv_path}")
    ports: dict[str, tuple[str, int]] = {}
    cur_dir, cur_width = "", 1
    total_pins = 0
    for token in match.group(1).split(","):
        token = " ".join(token.split())
        if not token:
            continue
        pm = re.fullmatch(r"(input|output)\s*(?:\[(\d+):(\d+)\]\s*)?(\w+)", token)
        if pm:
            cur_dir = pm.group(1)
            cur_width = (int(pm.group(2)) - int(pm.group(3)) + 1) if pm.group(2) else 1
            name = pm.group(4)
        else:
            if not re.fullmatch(r"\w+", token):
                raise RuntimeError(f"Unparsed port declaration: {token}")
            name = token
        ports[name] = (cur_dir, cur_width)
        total_pins += cur_width
    return len(ports), total_pins, ports


def build_and_run_verilator(
    work: Path,
    name: str,
    rtl_dir: Path,
    asm_src: str,
    cpp_src: str,
    march: str = "rv32imc_zicsr",
    mabi: str = "ilp32",
) -> str:
    case_dir = work / name
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "link.ld").write_text(LINKER_SCRIPT, encoding="utf-8")
    asm_file = case_dir / f"{name}.S"
    cpp_file = case_dir / f"{name}.cpp"
    elf_file = case_dir / f"{name}.elf"
    bin_file = case_dir / f"{name}.bin"
    asm_file.write_text(asm_src, encoding="utf-8")
    cpp_file.write_text(cpp_src, encoding="utf-8")
    run(
        ["riscv32-none-elf-gcc", f"-march={march}", f"-mabi={mabi}", "-nostdlib",
         "-T", str(case_dir / "link.ld"), str(asm_file), "-o", str(elf_file)],
        case_dir,
    )
    run(["riscv32-none-elf-objcopy", "-O", "binary", str(elf_file), str(bin_file)], case_dir)
    sv_files = sorted(str(p) for p in rtl_dir.glob("*.sv"))
    obj_dir = case_dir / "obj"
    run(
        ["verilator", "--cc", "--exe", "--build", "-j", "4", "--Wno-fatal",
         "-Mdir", str(obj_dir), *sv_files, str(cpp_file),
         "--top-module", "DitDahE2", "-o", f"sim_{name}"],
        case_dir,
    )
    return run([str(obj_dir / f"sim_{name}"), str(bin_file)], case_dir)


NOTRACE_ASM = r"""
.section .text.init
.globl _start
_start:
  li a0, 1
  li a1, 10
  li a2, 0
1:
  add a2, a2, a0
  addi a0, a0, 1
  ble a0, a1, 1b
  li t0, 0x20000000
  sw a2, 0(t0)
  li t1, 0xCAFEBABE
  sw t1, 4(t0)
2: j 2b
"""

NOTRACE_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint8_t rom[0x10000], ram[0x10000];
static uint32_t rd32(uint32_t a) {
  uint32_t v = 0;
  if (a < 0x10000u) memcpy(&v, rom + a, 4);
  else if (a >= 0x20000000u && a < 0x20010000u) memcpy(&v, ram + (a - 0x20000000u), 4);
  return v;
}
static void wr32(uint32_t a, uint32_t d, uint8_t m) {
  if (a >= 0x20000000u && a < 0x20010000u) {
    uint32_t off = a - 0x20000000u;
    for (int b = 0; b < 4; b++) if (m & (1u << b)) ram[off + b] = (d >> (8 * b)) & 0xFF;
  }
}
int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb"); if (!f) return 1;
  size_t n = fread(rom, 1, sizeof(rom), f); (void)n; fclose(f);
  VDitDahE2 dut;
  dut.reset_reset = 1; dut.msip_lines = 0; dut.mtip_lines = 0; dut.meip_lines = 0; dut.timeValue = 0;
  dut.instruction_request_ready = 1; dut.instruction_response_valid = 0;
  dut.data_request_ready = 1; dut.data_response_valid = 0;
  for (int i = 0; i < 4; i++) { dut.clock_clock = 0; dut.eval(); dut.clock_clock = 1; dut.eval(); }
  dut.reset_reset = 0;
  bool ip = false, dp = false, done = false; uint32_t ir = 0, dr = 0;
  for (int c = 0; c < 10000; c++) {
    dut.clock_clock = 0;
    dut.instruction_response_valid = ip; dut.instruction_response_bits_data = ir; dut.instruction_response_bits_fault = 0;
    dut.data_response_valid = dp; dut.data_response_bits_data = dr; dut.data_response_bits_fault = 0;
    dut.eval();
    bool nip = false, ndp = false; uint32_t nir = 0, ndr = 0;
    if (dut.instruction_request_valid && dut.instruction_request_ready) { nip = true; nir = rd32(dut.instruction_request_bits_address & ~3u); }
    if (dut.data_request_valid && dut.data_request_ready) {
      ndp = true; uint32_t a = dut.data_request_bits_address & ~3u;
      if (dut.data_request_bits_write) wr32(a, dut.data_request_bits_data, dut.data_request_bits_mask);
      else ndr = rd32(a);
    }
    dut.clock_clock = 1; dut.eval();
    ip = nip; ir = nir; dp = ndp; dr = ndr;
    uint32_t flag = 0; memcpy(&flag, ram + 4, 4);
    if (flag == 0xCAFEBABEu) { done = true; break; }
  }
  uint32_t sum = 0; memcpy(&sum, ram, 4);
  if (!done || sum != 55u) { fprintf(stderr, "notrace failed done=%d sum=%u\n", done, sum); return 2; }
  printf("PASS notrace_exec sum=%u\n", sum);
  return 0;
}
"""

TAPEOUT_CFG_ASM = r"""
.section .text.init
.globl _start
_start:
  # Boot at 0x0000: write marker 0xB0070000, read straps, spin
  li t0, 0x20000000
  li t1, 0xB0070000
  sw t1, 0(t0)
  csrr t2, mhartid
  sw t2, 4(t0)
  csrr t3, mimpid
  sw t3, 8(t0)
1: j 1b

.org 0x400
.globl warm_entry
warm_entry:
  # Boot at 0x0400 (runtime resetVector): increment counter at RAM[0x10], save straps, then test NMI + WFI
  li s0, 0x20000000
  lw t1, 0x10(s0)
  addi t1, t1, 1
  sw t1, 0x10(s0)
  csrr t2, mhartid
  sw t2, 0x14(s0)
  csrr t3, mimpid
  sw t3, 0x18(s0)

  # Disable mstatus.MIE and mie, install mtvec = 0x600
  csrci mstatus, 8
  csrw mie, zero
  li t0, 0x00000600
  csrw mtvec, t0

  # Tell testbench we are ready for NMI with MIE=0 (RAM[0x20] = 1)
  li t1, 1
  sw t1, 0x20(s0)
wait_nmi:
  lw t2, 0x24(s0)
  beq t2, zero, wait_nmi

  # Confirm mstatus.MIE stayed 0 after NMI MRET
  csrr t3, mstatus
  sw t3, 0x28(s0)

  # Enable MTIE + MEIE + MIE for WFI wakeup tests
  li t0, (1 << 7) | (1 << 11)
  csrw mie, t0
  csrsi mstatus, 8

  # WFI wake on MTIP (RAM[0x30] = 1)
  li t1, 1
  sw t1, 0x30(s0)
  wfi
  li t1, 2
  sw t1, 0x30(s0)

  # WFI wake on MEIP (RAM[0x34] = 1)
  li t1, 1
  sw t1, 0x34(s0)
  wfi
  li t1, 2
  sw t1, 0x34(s0)

  # WFI wake on NMI with MIE=0 and mie=0 (RAM[0x38] = 1)
  csrci mstatus, 8
  csrw mie, zero
  sw zero, 0x24(s0)
  li t1, 1
  sw t1, 0x38(s0)
  wfi
  li t1, 2
  sw t1, 0x38(s0)

  # WFI loop while JTAG/SBA accesses occur (RAM[0x3C] = 1)
  li t1, 1
  sw t1, 0x3C(s0)
wfi_dbg:
  wfi
  lw t2, 0x40(s0)
  beq t2, zero, wfi_dbg

  # Trigger lockup by pointing mtvec to an illegal instruction at 0x900
  li t0, 0x00000900
  csrw mtvec, t0
  ecall

.org 0x600
irq_handler:
  csrr t4, mcause
  li s1, 0x20000000
  sw t4, 0x50(s1)
  # Clear IRQ stimulus via MMIO at 0x2000F000
  li t5, 0x2000F000
  sw zero, 0(t5)
  mret

.org 0x800
nmi_handler:
  csrr t4, mcause
  csrr t5, mepc
  li s1, 0x20000000
  sw t4, 0x60(s1)
  sw t5, 0x64(s1)
  li t6, 0x4E4D4921
  sw t6, 0x24(s1)
  mret

.org 0x900
lockup_trap:
  .word 0x00000000
"""

TAPEOUT_CFG_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint8_t rom[0x10000], ram[0x10000], itcm_mem[0x4000], dtcm_mem[0x8000];
static bool irq_mtip = false, irq_meip = false;

static uint32_t rd32(uint32_t a) {
  uint32_t v = 0;
  if (a < 0x10000u) memcpy(&v, rom + a, 4);
  else if (a >= 0x20000000u && a < 0x2000F000u) memcpy(&v, ram + (a - 0x20000000u), 4);
  return v;
}
static void wr32(uint32_t a, uint32_t d, uint8_t m) {
  if (a == 0x2000F000u) { irq_mtip = false; irq_meip = false; return; }
  if (a >= 0x20000000u && a < 0x2000F000u) {
    uint32_t off = a - 0x20000000u;
    for (int b = 0; b < 4; b++) if (m & (1u << b)) ram[off + b] = (d >> (8 * b)) & 0xFF;
  }
}
static uint32_t ram_u32(uint32_t off) {
  uint32_t v = 0; memcpy(&v, ram + off, 4); return v;
}

struct Sim {
  VDitDahE2 dut;
  bool ip = false, dp = false, sp = false;
  uint32_t ir = 0, dr = 0, sr = 0;
  uint32_t itcm_rd = 0, dtcm_rd = 0;
  bool use_icg = false;
  bool delay_icg_1cyc = false;
  bool prev_clk_en = true;
  int gated_cycles = 0;
  bool ext_warm = false;
  bool feedback_warm_reset = false;
  bool forbid_system_reset = false;
  bool saw_system_reset = false;
  bool hold_data_ready = false;
  bool hold_sba_resp = false;
  bool sba_held_valid = false;
  uint32_t sba_held_data = 0;
  bool prev_data_req_valid = false;
  bool saw_data_retract = false;

  Sim() {
    dut.clock_clock = 0;
    dut.aonClock_clock = 0;
    dut.reset_reset = 1;
    dut.warmReset_reset = 0;
    dut.dft_testMode = 0;
    dut.dft_scanEnable = 0;
    dut.resetVector = 0x00000000u;
    dut.resethaltreq = 0;
    dut.hartId = 0x0000002Au;
    dut.mimpid = 0x20260002u;
    dut.jtagIdcode = 0xE2001234u; // Even value: RTL must force IEEE 1149.1 LSB to 1 -> 0xE2001235
    dut.nmi = 0;
    dut.nmiVector = 0x00000800u;
    dut.jtag_tck = 0;
    dut.jtag_trstN = 0;
    dut.jtag_tms = 0;
    dut.jtag_tdi = 0;
    dut.msip_lines = 0;
    dut.mtip_lines = 0;
    dut.meip_lines = 0;
    dut.timeValue = 0;
    dut.instruction_request_ready = 1;
    dut.instruction_response_valid = 0;
    dut.data_request_ready = 1;
    dut.data_response_valid = 0;
    dut.systemBus_request_ready = 1;
    dut.systemBus_response_valid = 0;
    dut.itcm_readData = 0;
    dut.itcm_fault = 0;
    dut.dtcm_readData = 0;
    dut.dtcm_fault = 0;
  }

  void sys_tick() {
    dut.mtip_lines = irq_mtip ? 1 : 0;
    dut.meip_lines = irq_meip ? 1 : 0;
    dut.instruction_response_valid = ip;
    dut.instruction_response_bits_data = ir;
    dut.instruction_response_bits_fault = 0;
    dut.data_request_ready = hold_data_ready ? 0 : 1;
    dut.data_response_valid = dp;
    dut.data_response_bits_data = dr;
    dut.data_response_bits_fault = 0;
    if (!hold_sba_resp && sba_held_valid) {
      sp = true;
      sr = sba_held_data;
      sba_held_valid = false;
    }
    dut.systemBus_response_valid = sp;
    dut.systemBus_response_bits_data = sr;
    dut.systemBus_response_bits_fault = 0;
    dut.itcm_readData = itcm_rd;
    dut.dtcm_readData = dtcm_rd;

    dut.clock_clock = 0;
    dut.aonClock_clock = 0;
    dut.warmReset_reset = (ext_warm || (feedback_warm_reset && dut.systemReset_reset)) ? 1 : 0;
    dut.eval();
    // Re-evaluate once in case feedback_warm_reset updated warmReset_reset
    dut.warmReset_reset = (ext_warm || (feedback_warm_reset && dut.systemReset_reset)) ? 1 : 0;
    dut.eval();

    if (forbid_system_reset && dut.systemReset_reset) saw_system_reset = true;
    if (prev_data_req_valid && !dut.data_request_valid && !dut.reset_reset) saw_data_retract = true;

    bool raw_en = !use_icg || !(dut.status_sleeping && !dut.status_debugWake);
    bool clk_en = delay_icg_1cyc ? prev_clk_en : raw_en;
    prev_clk_en = raw_en;
    if (!clk_en) gated_cycles++;

    // Sample requests before posedge (aonClock always ticks; core clock ticks iff clk_en)
    bool nip = ip, ndp = dp, nsp = sp;
    uint32_t nir = ir, ndr = dr, nsr = sr;
    uint32_t nitcm = itcm_rd, ndtcm = dtcm_rd;

    if (dut.itcm_enable) {
      uint32_t off = (dut.itcm_address - 0x00010000u) & 0x3FFCu;
      if (dut.itcm_write) {
        for (int b = 0; b < 4; b++)
          if (dut.itcm_writeMask & (1u << b)) itcm_mem[off + b] = (dut.itcm_writeData >> (8 * b)) & 0xFF;
      } else {
        memcpy(&nitcm, itcm_mem + off, 4);
      }
    }
    if (dut.dtcm_enable) {
      uint32_t off = (dut.dtcm_address - 0x20010000u) & 0x7FFCu;
      if (dut.dtcm_write) {
        for (int b = 0; b < 4; b++)
          if (dut.dtcm_writeMask & (1u << b)) dtcm_mem[off + b] = (dut.dtcm_writeData >> (8 * b)) & 0xFF;
      } else {
        memcpy(&ndtcm, dtcm_mem + off, 4);
      }
    }

    if (clk_en) {
      nip = false; ndp = false; nir = 0; ndr = 0;
      if (dut.instruction_request_valid && dut.instruction_request_ready) {
        nip = true; nir = rd32(dut.instruction_request_bits_address & ~3u);
      }
      if (dut.data_request_valid && dut.data_request_ready) {
        ndp = true; uint32_t a = dut.data_request_bits_address & ~3u;
        if (dut.data_request_bits_write) wr32(a, dut.data_request_bits_data, dut.data_request_bits_mask);
        else ndr = rd32(a);
      }
    }
    // SBA external bus is clocked on aonClock
    if (sp && dut.systemBus_response_ready) { sp = false; nsp = false; }
    if (dut.systemBus_request_valid && dut.systemBus_request_ready) {
      uint32_t a = dut.systemBus_request_bits_address & ~3u;
      uint32_t val = 0;
      if (dut.systemBus_request_bits_write) wr32(a, dut.systemBus_request_bits_data, dut.systemBus_request_bits_mask);
      else val = rd32(a);
      if (hold_sba_resp) {
        sba_held_valid = true;
        sba_held_data = val;
      } else {
        nsp = true;
        nsr = val;
      }
    }

    prev_data_req_valid = dut.data_request_valid && !dut.data_request_ready;

    dut.aonClock_clock = 1;
    dut.clock_clock = clk_en ? 1 : 0;
    dut.eval();
    if (forbid_system_reset && dut.systemReset_reset) saw_system_reset = true;

    ip = nip; ir = nir; dp = ndp; dr = ndr; sp = nsp; sr = nsr;
    itcm_rd = nitcm; dtcm_rd = ndtcm;
  }

  uint8_t jtag_bit(uint8_t tms, uint8_t tdi) {
    dut.jtag_tms = tms;
    dut.jtag_tdi = tdi;
    dut.jtag_tck = 0;
    dut.eval();
    uint8_t out = dut.jtag_tdo;
    dut.jtag_tck = 1;
    dut.eval();
    sys_tick();
    dut.jtag_tck = 0;
    dut.eval();
    sys_tick();
    return out;
  }

  void jtag_reset_to_rti() {
    for (int i = 0; i < 6; i++) jtag_bit(1, 0);
    jtag_bit(0, 0);
  }

  uint32_t jtag_shift_ir(uint8_t ir_val) {
    jtag_bit(1, 0); // Select-DR
    jtag_bit(1, 0); // Select-IR
    jtag_bit(0, 0); // Capture-IR
    jtag_bit(0, 0); // Shift-IR
    uint32_t cap = 0;
    for (int i = 0; i < 5; i++) {
      uint8_t out = jtag_bit(i == 4 ? 1 : 0, (ir_val >> i) & 1);
      cap |= (uint32_t(out) << i);
    }
    jtag_bit(1, 0); // Update-IR
    jtag_bit(0, 0); // RTI
    return cap;
  }

  uint64_t jtag_shift_dr(uint64_t val, int bits) {
    jtag_bit(1, 0); // Select-DR
    jtag_bit(0, 0); // Capture-DR
    jtag_bit(0, 0); // Shift-DR
    uint64_t cap = 0;
    for (int i = 0; i < bits; i++) {
      uint8_t out = jtag_bit(i == bits - 1 ? 1 : 0, (val >> i) & 1);
      cap |= (uint64_t(out) << i);
    }
    jtag_bit(1, 0); // Update-DR
    jtag_bit(0, 0); // RTI
    for (int i = 0; i < 8; i++) sys_tick();
    return cap;
  }

  uint32_t dmi_op(uint8_t addr, uint32_t data, uint8_t op) {
    jtag_shift_ir(0x11);
    uint64_t req = (uint64_t(addr & 0x7F) << 34) | (uint64_t(data) << 2) | (op & 3);
    jtag_shift_dr(req, 41);
    for (int retry = 0; retry < 16; retry++) {
      uint64_t resp = jtag_shift_dr(0, 41);
      if ((resp & 3) == 0) return uint32_t((resp >> 2) & 0xFFFFFFFFu);
      for (int i = 0; i < 8; i++) sys_tick();
    }
    fprintf(stderr, "DMI timeout addr=0x%02x op=%u\n", addr, op);
    return 0xDEADDEADu;
  }

  uint32_t dmi_read(uint8_t addr) { return dmi_op(addr, 0, 1); }
  void dmi_write(uint8_t addr, uint32_t data) { dmi_op(addr, data, 2); }
};

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb"); if (!f) return 1;
  size_t n = fread(rom, 1, sizeof(rom), f); (void)n; fclose(f);

  Sim sim;

  // --- DFT testMode bypasses DebugReset.release & muxes jtag.tck ---
  sim.dut.dft_testMode = 1;
  sim.dut.dft_scanEnable = 0;
  sim.dut.reset_reset = 1;
  sim.dut.jtag_trstN = 0; // Must be ignored when testMode=1!
  sim.dut.jtag_tck = 0;   // Held static; aonClock drives TAP when testMode=1!
  sim.sys_tick();
  sim.dut.reset_reset = 0;
  // Walk TAP from TLR (0) -> RTI (1) -> Select-DR (2) -> Capture-DR (3) -> Shift-DR (4) using ONLY aonClock!
  const uint8_t tms_seq[4] = {0, 1, 0, 0};
  for (int i = 0; i < 4; i++) {
    sim.dut.jtag_tms = tms_seq[i];
    sim.sys_tick();
  }
  if (!sim.dut.jtag_tdoEnable) {
    fprintf(stderr, "FAIL dft_tck_mux: tdoEnable not asserted when clocking via sys_clk with testMode=1\n");
    return 10;
  }
  // Verify immediate async reset bypass (reset_reset=1 clears tdoEnable immediately)
  sim.dut.reset_reset = 1;
  sim.dut.eval();
  if (sim.dut.jtag_tdoEnable) {
    fprintf(stderr, "FAIL dft_reset_bypass: tdoEnable did not clear asynchronously on reset_reset=1 with testMode=1\n");
    return 11;
  }
  printf("PASS dft_testMode_bypass_and_tck_mux\n");

  // --- Cold reset with resethaltreq=1 halts at runtime resetVector before instruction 0 ---
  memset(ram, 0, sizeof(ram));
  sim.dut.dft_testMode = 0;
  sim.dut.jtag_trstN = 1;
  sim.dut.resetVector = 0x00000400u;
  sim.dut.resethaltreq = 1;
  sim.dut.reset_reset = 1;
  for (int i = 0; i < 6; i++) sim.sys_tick();
  sim.dut.reset_reset = 0;
  for (int i = 0; i < 40; i++) sim.sys_tick();
  if (!sim.dut.status_halted) {
    fprintf(stderr, "FAIL resethaltreq: core not halted after cold reset release\n");
    return 20;
  }
  if (ram_u32(0x10) != 0) {
    fprintf(stderr, "FAIL resethaltreq: instruction 0 executed! ram[0x10]=%u\n", ram_u32(0x10));
    return 21;
  }
  // Check runtime jtagIdcode strap over JTAG (testMode=0)
  sim.jtag_reset_to_rti();
  sim.jtag_shift_ir(0x01);
  uint32_t idcode = uint32_t(sim.jtag_shift_dr(0, 32));
  if (idcode != 0xE2001235u) {
    fprintf(stderr, "FAIL jtagIdcode strap: got 0x%08x exp 0xE2001235\n", idcode);
    return 22;
  }
  // Activate DM and verify dmstatus.allhalted==1 and dpc==0x400, dcsr.cause==5
  sim.dmi_write(0x10, 0x00000001u); // dmactive=1
  uint32_t dmstatus = sim.dmi_read(0x11);
  if (((dmstatus >> 9) & 1) != 1) {
    fprintf(stderr, "FAIL resethaltreq dmstatus=0x%08x\n", dmstatus);
    return 23;
  }
  sim.dmi_write(0x17, 0x002207B1u); // read dpc
  uint32_t dpc = sim.dmi_read(0x04);
  sim.dmi_write(0x17, 0x002207B0u); // read dcsr
  uint32_t dcsr = sim.dmi_read(0x04);
  if (dpc != 0x00000400u || ((dcsr >> 6) & 7) != 5) {
    fprintf(stderr, "FAIL resethaltreq dpc=0x%08x dcsr=0x%08x\n", dpc, dcsr);
    return 24;
  }
  printf("PASS resethaltreq_cold_halt dpc=0x%08x cause=%u idcode=0x%08x\n", dpc, (dcsr >> 6) & 7, idcode);

  // --- Warm reset: never pulses systemReset (odd & even widths), survives feedback wiring, aborts abstract cmd, and keeps SBA alive across TCM ---
  sim.dut.resethaltreq = 0;
  sim.dmi_write(0x04, 0x12345678u); // data0

  // Sub-check: warm reset mid-abstract-memory-command preserves Decoupled valid & returns cmderr=4
  sim.hold_data_ready = true;
  sim.saw_data_retract = false;
  sim.dmi_write(0x05, 0x20000000u); // data1 = address
  sim.dmi_write(0x17, 0x02200000u); // abstract memory read (word)
  bool saw_offer = false;
  for (int i = 0; i < 16; i++) {
    sim.sys_tick();
    if (sim.dut.data_request_valid) { saw_offer = true; break; }
  }
  if (!saw_offer) { fprintf(stderr, "FAIL warm_abstract_offer: no data_request_valid\n"); return 28; }
  sim.forbid_system_reset = true;
  sim.saw_system_reset = false;
  sim.ext_warm = true;
  for (int i = 0; i < 3; i++) sim.sys_tick(); // odd pulse width (3 cycles) while data_request_ready=0
  sim.ext_warm = false;
  sim.sys_tick();
  if (sim.saw_data_retract || !sim.dut.data_request_valid) {
    fprintf(stderr, "FAIL warm_abstract_decoupled: data_request_valid retracted while ready=0\n");
    return 29;
  }
  sim.hold_data_ready = false;
  for (int i = 0; i < 16; i++) sim.sys_tick();
  uint32_t abs_cs = sim.dmi_read(0x16);
  if (((abs_cs >> 8) & 7) != 4 || ((abs_cs >> 12) & 1) != 0 || sim.saw_system_reset) {
    fprintf(stderr, "FAIL warm_abstract_abort: abstractcs=0x%08x saw_sysrst=%d\n", abs_cs, sim.saw_system_reset);
    return 27;
  }
  sim.dmi_write(0x16, 0x00000700u); // clear cmderr=4
  sim.dmi_write(0x04, 0x12345678u); // restore data0

  // Sub-check: warm reset mid-SBA external read & DTCM access with enableTcm=true -> zero sbbusy hang!
  wr32(0x20000080u, 0x5BA05BA0u, 0xF);
  sim.dmi_write(0x38, 0x00140000u); // sbcs: sbreadonaddr=1, sbaccess=2
  sim.hold_sba_resp = true;
  sim.dmi_write(0x39, 0x20000080u); // triggers external SBA read
  sim.ext_warm = true;
  for (int i = 0; i < 3; i++) sim.sys_tick(); // pulse warmReset while SBA response is stalled
  sim.ext_warm = false;
  sim.hold_sba_resp = false;
  for (int i = 0; i < 16; i++) sim.sys_tick();
  uint32_t sbcs = sim.dmi_read(0x38);
  uint32_t sbdata = sim.dmi_read(0x3C);
  if (((sbcs >> 21) & 1) != 0 || ((sbcs >> 12) & 7) != 0 || sbdata != 0x5BA05BA0u) {
    fprintf(stderr, "FAIL warm_sba_ext: sbcs=0x%08x sbdata=0x%08x\n", sbcs, sbdata);
    return 26;
  }
  // SBA write + read to DTCM (0x20010004) while warmReset is asserted
  sim.ext_warm = true;
  sim.dmi_write(0x38, 0x00040000u); // sbaccess=2
  sim.dmi_write(0x39, 0x20010004u); // DTCM address
  sim.dmi_write(0x3C, 0x7C3D0001u); // write DTCM via SBA during warmReset
  sim.dmi_write(0x38, 0x00140000u); // sbreadonaddr=1
  sim.dmi_write(0x39, 0x20010004u); // read back DTCM via SBA during warmReset
  uint32_t dtcm_sb = sim.dmi_read(0x3C);
  sim.ext_warm = false;
  if (dtcm_sb != 0x7C3D0001u || sim.saw_system_reset) {
    fprintf(stderr, "FAIL warm_sba_dtcm: got=0x%08x saw_sysrst=%d\n", dtcm_sb, sim.saw_system_reset);
    return 25;
  }

  // First boot from 0x0000 via even-width (4 cycles) warm reset + feedback wiring (warmReset = ext_warm | systemReset)
  sim.feedback_warm_reset = true;
  sim.dut.resetVector = 0x00000000u;
  sim.ext_warm = true;
  for (int i = 0; i < 4; i++) sim.sys_tick();
  sim.ext_warm = false;
  for (int i = 0; i < 80; i++) sim.sys_tick();
  if (sim.saw_system_reset) {
    fprintf(stderr, "FAIL warm_reset_sysrst: systemReset asserted during warmReset\n");
    return 34;
  }
  if (ram_u32(0x00) != 0xB0070000u || ram_u32(0x04) != 0x2Au || ram_u32(0x08) != 0x20260002u) {
    fprintf(stderr, "FAIL warm_reset_0x0000: marker=0x%08x hartid=0x%x mimpid=0x%08x\n",
            ram_u32(0x00), ram_u32(0x04), ram_u32(0x08));
    return 30;
  }
  uint32_t dmctrl = sim.dmi_read(0x10);
  uint32_t data0 = sim.dmi_read(0x04);
  dmstatus = sim.dmi_read(0x11);
  if ((dmctrl & 1) != 1 || data0 != 0x12345678u || ((dmstatus >> 19) & 1) != 1) {
    fprintf(stderr, "FAIL warm_reset_dm_persist: dmctrl=0x%08x data0=0x%08x dmstatus=0x%08x\n",
            dmctrl, data0, dmstatus);
    return 31;
  }
  // Verify ndmreset under feedback wiring (warmReset = ext_warm | systemReset) has ZERO oscillation!
  sim.forbid_system_reset = false;
  sim.dmi_write(0x10, 0x10000003u); // ackhavereset + ndmreset=1 + dmactive=1
  for (int i = 0; i < 8; i++) sim.sys_tick();
  sim.dmi_write(0x10, 0x00000001u); // release ndmreset=0
  for (int i = 0; i < 20; i++) sim.sys_tick();
  if (sim.dut.systemReset_reset) {
    fprintf(stderr, "FAIL feedback_ndmreset: systemReset stuck/oscillating under warmReset feedback\n");
    return 35;
  }
  dmstatus = sim.dmi_read(0x11);
  if (((dmstatus >> 19) & 1) != 1 || ((dmstatus >> 12) & 1) != 0) {
    fprintf(stderr, "FAIL feedback_ndmreset_status: dmstatus=0x%08x\n", dmstatus);
    return 36;
  }
  sim.forbid_system_reset = true;
  sim.saw_system_reset = false;

  // Change straps & resetVector to 0x0400 and pulse odd-width (3 cycles) warm reset under feedback wiring!
  sim.dmi_write(0x10, 0x10000001u); // ackhavereset, keep dmactive=1
  memset(ram + 0x10, 0, 0x20);
  sim.dut.resetVector = 0x00000400u;
  sim.dut.hartId = 0x00000007u;
  sim.dut.mimpid = 0xDEADBEEFu;
  sim.ext_warm = true;
  for (int i = 0; i < 3; i++) sim.sys_tick();
  sim.ext_warm = false;
  for (int i = 0; i < 200; i++) {
    sim.sys_tick();
    if (ram_u32(0x20) == 1) break;
  }
  if (sim.saw_system_reset) {
    fprintf(stderr, "FAIL warm_reset_odd_sysrst: systemReset asserted on odd warmReset pulse\n");
    return 37;
  }
  if (ram_u32(0x10) != 1 || ram_u32(0x14) != 7u || ram_u32(0x18) != 0xDEADBEEFu || ram_u32(0x20) != 1) {
    fprintf(stderr, "FAIL warm_reset_0x0400: cnt=%u hartid=%u mimpid=0x%08x ready=%u\n",
            ram_u32(0x10), ram_u32(0x14), ram_u32(0x18), ram_u32(0x20));
    return 32;
  }
  dmctrl = sim.dmi_read(0x10);
  data0 = sim.dmi_read(0x04);
  if ((dmctrl & 1) != 1 || data0 != 0x12345678u) {
    fprintf(stderr, "FAIL warm_reset_dm_persist_2: dmctrl=0x%08x data0=0x%08x\n", dmctrl, data0);
    return 33;
  }
  printf("PASS warm_reset_preserves_dm_sba_abstract_and_straps\n");

  // --- NMI fires even with mstatus.MIE==0 and jumps to nmiVector ---
  sim.dut.nmi = 1;
  sim.sys_tick();
  sim.dut.nmi = 0;
  for (int i = 0; i < 200; i++) {
    sim.sys_tick();
    if (ram_u32(0x30) == 1) break;
  }
  if (ram_u32(0x24) != 0x4E4D4921u || ram_u32(0x60) != 0x80000000u || (ram_u32(0x28) & 8u) != 0u || ram_u32(0x30) != 1) {
    fprintf(stderr, "FAIL nmi_mie0: flag=0x%08x cause=0x%08x mstatus=0x%08x s1=%u\n",
            ram_u32(0x24), ram_u32(0x60), ram_u32(0x28), ram_u32(0x30));
    return 40;
  }
  printf("PASS nmi_bypasses_mie mcause=0x%08x mepc=0x%08x\n", ram_u32(0x60), ram_u32(0x64));

  // --- Clock-gating io.clock on (sleeping & !debugWake) with aonClock continuously active ---
  // Deactivate DM so debugWake goes 0 during WFI and io.clock stops completely!
  sim.dmi_write(0x10, 0x00000000u); // dmactive=0
  for (int i = 0; i < 20; i++) sim.sys_tick();
  sim.use_icg = true;
  sim.gated_cycles = 0;

  // Enter WFI -> verify clock gates -> wake on MTIP
  for (int i = 0; i < 40; i++) sim.sys_tick();
  if (sim.gated_cycles < 10) {
    fprintf(stderr, "FAIL icg_gate_mtip: clock did not gate (gated=%d)\n", sim.gated_cycles);
    return 50;
  }
  int gated_s1 = sim.gated_cycles;
  irq_mtip = true;
  for (int i = 0; i < 200; i++) {
    sim.sys_tick();
    if (ram_u32(0x34) == 1) break;
  }
  if (ram_u32(0x30) != 2 || ram_u32(0x50) != 0x80000007u || ram_u32(0x34) != 1) {
    fprintf(stderr, "FAIL icg_wake_mtip: s1=%u cause=0x%08x s2=%u\n", ram_u32(0x30), ram_u32(0x50), ram_u32(0x34));
    return 51;
  }

  // Enter WFI -> verify clock gates -> wake on MEIP
  int gated_before_s2 = sim.gated_cycles;
  for (int i = 0; i < 40; i++) sim.sys_tick();
  if (sim.gated_cycles - gated_before_s2 < 10) {
    fprintf(stderr, "FAIL icg_gate_meip: clock did not gate\n");
    return 52;
  }
  irq_meip = true;
  for (int i = 0; i < 200; i++) {
    sim.sys_tick();
    if (ram_u32(0x38) == 1) break;
  }
  if (ram_u32(0x34) != 2 || ram_u32(0x50) != 0x8000000Bu || ram_u32(0x38) != 1) {
    fprintf(stderr, "FAIL icg_wake_meip: s2=%u cause=0x%08x s3=%u\n", ram_u32(0x34), ram_u32(0x50), ram_u32(0x38));
    return 53;
  }

  // Enter WFI with MIE=0, mie=0 -> verify clock gates -> wake on 1-cycle NMI pulse EVEN with 1-cycle ICG delay!
  sim.delay_icg_1cyc = true;
  int gated_before_s3 = sim.gated_cycles;
  for (int i = 0; i < 40; i++) sim.sys_tick();
  if (sim.gated_cycles - gated_before_s3 < 10) {
    fprintf(stderr, "FAIL icg_gate_nmi: clock did not gate\n");
    return 54;
  }
  sim.dut.nmi = 1;
  sim.sys_tick(); // io.clock is STILL gated on this exact cycle; aonClock latches nmiEpochAon!
  sim.dut.nmi = 0;
  for (int i = 0; i < 200; i++) {
    sim.sys_tick();
    if (ram_u32(0x3C) == 1) break;
  }
  sim.delay_icg_1cyc = false;
  if (ram_u32(0x38) != 2 || ram_u32(0x24) != 0x4E4D4921u || ram_u32(0x3C) != 1) {
    fprintf(stderr, "FAIL icg_wake_nmi: s3=%u flag=0x%08x s4=%u\n", ram_u32(0x38), ram_u32(0x24), ram_u32(0x3C));
    return 55;
  }

  // Enter WFI with dmactive=0 and use_icg=true CONTINUOUSLY: verify io.clock STOPS, then wake via JTAG!
  int gated_before_jtag = sim.gated_cycles;
  for (int i = 0; i < 40; i++) sim.sys_tick();
  if (sim.gated_cycles - gated_before_jtag < 10) {
    fprintf(stderr, "FAIL icg_gate_jtag: clock did not gate before JTAG wake\n");
    return 56;
  }
  // NO use_icg=false! Attach debugger over JTAG while io.clock is STOPPED and dmactive==0!
  sim.dmi_write(0x10, 0x00000001u); // dmactive=1 wakes via aonClock DmiBridge -> debugWake!
  if (!sim.dut.status_debugWake) {
    fprintf(stderr, "FAIL icg_debugWake_dmactive: debugWake=0 after JTAG attach under ICG\n");
    return 57;
  }
  // Perform SBA write to RAM[0x40] = 1 and JTAG halt/resume while use_icg stays true!
  sim.dmi_write(0x38, 0x00040000u); // sbcs: sbaccess=2 (word)
  sim.dmi_write(0x39, 0x20000040u); // sbaddress0
  sim.dmi_write(0x3C, 0x00000001u); // sbdata0 -> writes RAM[0x40] = 1
  sim.dmi_write(0x10, 0x80000001u); // haltreq=1, dmactive=1
  if (!sim.dut.status_halted) {
    fprintf(stderr, "FAIL icg_jtag_halt: hart did not halt under continuous ICG\n");
    return 58;
  }
  // Resume over JTAG -> exits wfi_dbg -> triggers lockup check
  sim.dmi_write(0x10, 0x40000001u); // resumereq=1, dmactive=1
  bool saw_lockup = false;
  for (int i = 0; i < 300; i++) {
    sim.sys_tick();
    if (sim.dut.status_lockup) { saw_lockup = true; break; }
  }
  if (!saw_lockup) {
    fprintf(stderr, "FAIL lockup: double-fault trap at illegal mtvec did not set status_lockup\n");
    return 59;
  }
  printf("PASS icg_aon_wakeup_and_lockup gated_s1=%d total_gated=%d lockup=1\n", gated_s1, sim.gated_cycles);
  return 0;
}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=None)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ditdah_e2_tapeout_") as tmp:
        work = args.work if args.work is not None else Path(tmp)
        work.mkdir(parents=True, exist_ok=True)

        rtl_default = build_rtl(work, "default", {})
        rtl_notrace = build_rtl(work, "notrace", {"enableTrace": False})
        rtl_tapeout_cfg = build_rtl(
            work,
            "tapeout_cfg",
            {
                "enableTrace": False,
                "enableDft": True,
                "enableWarmReset": True,
                "enableBootStraps": True,
                "enableNmi": True,
                "enableAlwaysOnClock": True,
                "enableCoreStatus": True,
                "enableDebug": True,
                "enableJtag": True,
                "enableSba": True,
                "enableTcm": True,
            },
        )

        def_ports, def_pins, def_map = count_module_pins(rtl_default / "DitDahE2.sv")
        nt_ports, nt_pins, nt_map = count_module_pins(rtl_notrace / "DitDahE2.sv")
        _, _, cfg_map = count_module_pins(rtl_tapeout_cfg / "DitDahE2.sv")
        saved_pins = def_pins - nt_pins
        assert saved_pins >= 750, f"Expected >=750 pins saved, got {saved_pins}"
        for forbidden in ("retire_valid", "interrupt_valid", "mulDiv_start", "debugExecution_valid"):
            assert forbidden not in nt_map, f"Trace port {forbidden} leaked when enableTrace=false"
        for opt_port in ("status_halted", "status_lockup", "status_debugWake", "aonClock_clock", "dft_testMode"):
            assert opt_port not in def_map, f"Optional port {opt_port} leaked into default DitDahE2"
        assert "dft_ramBypass" not in cfg_map, "Unwired dft_ramBypass must not exist"
        assert "dft_testMode" in cfg_map and "dft_scanEnable" in cfg_map
        print(f"PASS pin_reduction default={def_pins} ({def_ports} ports) notrace={nt_pins} ({nt_ports} ports) saved={saved_pins}")

        print(build_and_run_verilator(work, "notrace_exec", rtl_notrace, NOTRACE_ASM, NOTRACE_CPP).strip())
        print(build_and_run_verilator(work, "tapeout_ports", rtl_tapeout_cfg, TAPEOUT_CFG_ASM, TAPEOUT_CFG_CPP).strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
