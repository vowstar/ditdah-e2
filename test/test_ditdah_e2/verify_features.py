# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]

LINKER_SCRIPT = """ENTRY(_start)
MEMORY {
  ROM (rx)  : ORIGIN = 0x00000000, LENGTH = 0x00010000
  RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 0x00020000
}
SECTIONS {
  .text : { *(.text.init) *(.text*) } > ROM
  .rodata : { *(.rodata*) } > ROM
  .data : { *(.data*) } > RAM AT > ROM
  .bss : { *(.bss*) } > RAM
  _stack_top = ORIGIN(RAM) + LENGTH(RAM) - 16;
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


def build_rtl(work: Path, name: str, config: str) -> Path:
    cfg = work / f"{name}.json"
    cfg.write_text(config, encoding="utf-8")
    out = work / f"rtl_{name}"
    run(["python3", str(ROOT / "scripts/build_rtl.py"), "--config", str(cfg), "--output", str(out)], ROOT)
    return out


def build_and_run_verilator(work: Path, name: str, rtl_dir: Path, asm_src: str, cpp_src: str, march: str, mabi: str) -> str:
    case_dir = work / name
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "link.ld").write_text(LINKER_SCRIPT, encoding="utf-8")
    asm_file = case_dir / f"{name}.S"
    cpp_file = case_dir / f"{name}.cpp"
    elf_file = case_dir / f"{name}.elf"
    bin_file = case_dir / f"{name}.bin"
    asm_file.write_text(asm_src, encoding="utf-8")
    cpp_file.write_text(cpp_src, encoding="utf-8")
    run(["riscv32-none-elf-gcc", f"-march={march}", f"-mabi={mabi}", "-nostdlib",
         "-T", str(case_dir / "link.ld"), str(asm_file), "-o", str(elf_file)], case_dir)
    run(["riscv32-none-elf-objcopy", "-O", "binary", str(elf_file), str(bin_file)], case_dir)
    sv_files = sorted(str(p) for p in rtl_dir.glob("*.sv"))
    obj_dir = case_dir / "obj"
    run(["verilator", "--cc", "--exe", "--build", "-j", "4", "--Wno-fatal",
         "-Mdir", str(obj_dir), *sv_files, str(cpp_file),
         "--top-module", "DitDahE2", "-o", f"sim_{name}"], case_dir)
    return run([str(obj_dir / f"sim_{name}"), str(bin_file)], case_dir)


ICACHE_PMP_ASM = r"""
.section .text.init
.globl _start
_start:
  li sp, 0x20017f00
  li s0, 0x20012000
  la t0, trap_handler
  csrw mtvec, t0

  # Populate external RAM lines for conflict-miss beat-2 fault and PMP NA4 boundary tests
  li t1, 0x20020000
  li t2, 0x11100513       # addi a0, zero, 0x111
  sw t2, 0(t1)
  li t2, 0x00008067       # ret
  sw t2, 4(t1)
  sw t2, 8(t1)
  sw t2, 12(t1)

  li t1, 0x20021000       # Same set 0 as 0x20020000; beat 2 (0x20021008) faults on bus
  li t2, 0x22200513       # addi a0, zero, 0x222
  sw t2, 0(t1)
  li t2, 0x00008067
  sw t2, 4(t1)
  sw t2, 8(t1)
  sw t2, 12(t1)

  li t1, 0x20020200       # Word 0/1 allowed in U-mode; word 2 (0x20020208) NA4 PMP-forbidden
  li t2, 0x77700513       # addi a0, zero, 0x777
  sw t2, 0(t1)
  li t2, 0x00000073       # ecall
  sw t2, 4(t1)
  li t2, 0x00000013       # nop (forbidden word)
  sw t2, 8(t1)
  sw t2, 12(t1)

  li t1, 0x20020300       # Uniform PMP-allowed 16B block
  li t2, 0x55500513       # addi a0, zero, 0x555
  sw t2, 0(t1)
  li t2, 0x00000073       # ecall
  sw t2, 4(t1)
  li t2, 0x00000013
  sw t2, 8(t1)
  sw t2, 12(t1)
  fence.i

  # Fill OldTag (0x20020000), confirm hit, trigger conflict fault at 0x20021000, confirm OldTag refetches
  li t3, 0x20020000
  jalr ra, t3, 0
  sw a0, 0(s0)
  addi s0, s0, 4
  jalr ra, t3, 0
  sw a0, 0(s0)
  addi s0, s0, 4

  li t3, 0x20021000
  jalr ra, t3, 0
  sw a0, 0(s0)
  addi s0, s0, 4

  li t3, 0x20020000
  jalr ra, t3, 0
  sw a0, 0(s0)
  addi s0, s0, 4

  # Configure PMP: entry0 NA4 forbid 0x20020208, entry1 NAPOT allow 0x20020000..0x20023FFF (RWX)
  li t0, (0x20020208 >> 2)
  csrw pmpaddr0, t0
  li t0, ((0x20020000 >> 2) | 0x07FF)
  csrw pmpaddr1, t0
  li t0, (0x1F << 8) | 0x10
  csrw pmpcfg0, t0
  fence.i

  # U-mode execution at 0x20020200 must bypass line fill (zero reads to 0x20020208/0x2002020C)
  la t0, u_mode_return_1
  mv s2, t0
  li t0, 0x20020200
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret
u_mode_return_1:
  sw a0, 0(s0)
  addi s0, s0, 4

  # Uniform PMP-allowed block at 0x20020300 allocates on 1st call and hits on 2nd call
  la t0, u_mode_return_2
  mv s2, t0
  li t0, 0x20020300
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret
u_mode_return_2:
  sw a0, 0(s0)
  addi s0, s0, 4

  la t0, u_mode_return_3
  mv s2, t0
  li t0, 0x20020300
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret
u_mode_return_3:
  sw a0, 0(s0)
  addi s0, s0, 4

  li t0, 0x20011ff0
  sw s0, 0(t0)
  li t1, 0xCAFEBABE
  sw t1, 4(t0)
1: j 1b

.align 2
trap_handler:
  csrr t4, mcause
  li t5, 8
  beq t4, t5, on_u_ecall
  j done_trap
on_u_ecall:
  csrw mepc, s2
  li t5, 0x1800
  csrs mstatus, t5
  mret
done_trap:
  j done_trap
"""

ICACHE_PMP_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint8_t rom[0x10000], ram[0x10000], extram[0x4000];
static uint32_t rd32(uint32_t a, bool &flt) {
  if (a == 0x20021008u) { flt = true; return 0; }
  uint32_t v = 0;
  if (a < 0x10000u) memcpy(&v, rom + a, 4);
  else if (a >= 0x20010000u && a < 0x20020000u) memcpy(&v, ram + (a - 0x20010000u), 4);
  else if (a >= 0x20020000u && a < 0x20024000u) memcpy(&v, extram + (a - 0x20020000u), 4);
  else flt = true;
  return v;
}
static void wr32(uint32_t a, uint32_t d, uint8_t m, bool &flt) {
  uint8_t *base = nullptr; uint32_t off = 0;
  if (a >= 0x20010000u && a < 0x20020000u) { base = ram; off = a - 0x20010000u; }
  else if (a >= 0x20020000u && a < 0x20024000u) { base = extram; off = a - 0x20020000u; }
  else { flt = true; return; }
  for (int b = 0; b < 4; b++) if (m & (1u << b)) base[off + b] = (d >> (8 * b)) & 0xFF;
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
  bool ip = false, iflt = false, dp = false, dflt = false;
  uint32_t ir = 0, dr = 0;
  int reads_oldtag_0 = 0, reads_forbidden = 0, reads_uniform = 0;
  bool done = false;
  for (int c = 0; c < 100000; c++) {
    dut.clock_clock = 0;
    dut.instruction_request_ready = !ip; dut.data_request_ready = 1;
    dut.instruction_response_valid = ip ? 1 : 0; dut.instruction_response_bits_data = ir; dut.instruction_response_bits_fault = iflt ? 1 : 0;
    dut.data_response_valid = dp ? 1 : 0; dut.data_response_bits_data = dr; dut.data_response_bits_fault = dflt ? 1 : 0;
    dut.eval();
    bool nip = ip && !dut.instruction_response_ready, nif = iflt; uint32_t nir = ir;
    if (!nip && dut.instruction_request_valid && dut.instruction_request_ready) {
      uint32_t a = dut.instruction_request_bits_address & ~3u;
      if (a == 0x20020000u) reads_oldtag_0++;
      if (a == 0x20020208u) reads_forbidden++;
      if (a == 0x20020300u) reads_uniform++;
      nip = true; nif = false; nir = rd32(a, nif);
    }
    bool ndp = dp && !dut.data_response_ready, ndf = dflt; uint32_t ndr = dr;
    if (!ndp && dut.data_request_valid && dut.data_request_ready) {
      ndp = true; ndf = false; uint32_t a = dut.data_request_bits_address & ~3u;
      if (dut.data_request_bits_write) wr32(a, dut.data_request_bits_data, dut.data_request_bits_mask, ndf);
      else ndr = rd32(a, ndf);
    }
    dut.clock_clock = 1; dut.eval();
    ip = nip; iflt = nif; ir = nir; dp = ndp; dflt = ndf; dr = ndr;
    uint32_t flag = 0; memcpy(&flag, ram + 0x1ff4, 4);
    if (flag == 0xCAFEBABEu) { done = true; break; }
  }
  if (!done) return 2;
  const uint32_t exp[7] = {0x111, 0x111, 0x222, 0x111, 0x777, 0x555, 0x555};
  for (int i = 0; i < 7; i++) {
    uint32_t v; memcpy(&v, ram + 0x2000 + i * 4, 4);
    if (v != exp[i]) { fprintf(stderr, "sig[%d]=%08x exp=%08x\n", i, v, exp[i]); return 3; }
  }
  if (reads_oldtag_0 != 2 || reads_forbidden != 0 || reads_uniform != 1) {
    fprintf(stderr, "counts oldtag=%d forbid=%d uniform=%d\n", reads_oldtag_0, reads_forbidden, reads_uniform);
    return 4;
  }
  printf("PASS icache_pmp oldtag=%d forbid=%d uniform=%d\n", reads_oldtag_0, reads_forbidden, reads_uniform);
  return 0;
}
"""

TAILCHAIN_PMP_ASM = r"""
.section .text.init
.globl _start
_start:
  li sp, 0x20017f00
  li s0, 0x20012000
  li s1, 0
  li s2, 0

  # PMP: entry0 M-only 0x400..0x4FF (U X=0), entry1 U-allowed ROM 0x0..0x3FF, entry2 U-allowed RAM 0x20010000..0x20017FFF
  li t0, ((0x00000400 >> 2) | 0x1F)
  csrw pmpaddr0, t0
  li t0, ((0x00000000 >> 2) | 0x7F)
  csrw pmpaddr1, t0
  li t0, ((0x20010000 >> 2) | 0x0FFF)
  csrw pmpaddr2, t0
  li t0, (0x1B << 16) | (0x1D << 8) | 0x18
  csrw pmpcfg0, t0

  # Vectored mtvec at 0x400 (inside M-only PMP region)
  li t0, 0x00000401
  csrw mtvec, t0
  li t0, (1 << 7) | (1 << 3)
  csrw mie, t0

  # Case A: M->U MRET with MPIE=1 and MTIP pending -> tail-chain into M-only vec7
  li t1, 0x20013000
  li t2, 1
  sw t2, 0(t1)
  la t0, u_target_a
  csrw mepc, t0
  li t0, 0x00000080
  csrw mstatus, t0
  mret

.globl u_target_a
u_target_a:
  ecall

.globl setup_case_b
setup_case_b:
  # Case B: M->U MRET with MPIE=0 and MSIP pending -> U-mode always has MIE enabled so tail-chain fires
  li t1, 0x20013004
  li t2, 1
  sw t2, 0(t1)
  la t0, u_target_b
  csrw mepc, t0
  csrw mstatus, zero
  mret

.globl u_target_b
u_target_b:
  li t0, 0x00000440
  jr t0

.org 0x400
.globl vec_table
vec_table:
  j vec_exc
  .org 0x40c
  j vec_msip
  .org 0x41c
  j vec_mtip

.org 0x440
vec_exc:
  csrr t4, mcause
  csrr t5, mtval
  li t6, 8
  beq t4, t6, exc_ecall
  sw t4, 0(s0)
  sw t5, 4(s0)
  addi s0, s0, 8
  li t0, 0x20011ff0
  sw s0, 0(t0)
  li t1, 0xCAFEBABE
  sw t1, 4(t0)
1: j 1b

exc_ecall:
  li t0, 0xAAAA0003
  sw t0, 0(s0)
  addi s0, s0, 4
  j setup_case_b

vec_mtip:
  li t0, 0xAAAA0001
  sw t0, 0(s0)
  addi s0, s0, 4
  li t1, 0x20013000
  sw zero, 0(t1)
  mret

vec_msip:
  li t0, 0xAAAA0002
  sw t0, 0(s0)
  addi s0, s0, 4
  li t1, 0x20013004
  sw zero, 0(t1)
  mret
"""

TAILCHAIN_PMP_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint8_t rom[0x10000], ram[0x10000];
static bool irq_mtip = false, irq_msip = false;
static uint32_t rd32(uint32_t a) {
  uint32_t v = 0;
  if (a < 0x10000u) memcpy(&v, rom + a, 4);
  else if (a >= 0x20010000u && a < 0x20020000u) memcpy(&v, ram + (a - 0x20010000u), 4);
  return v;
}
static void wr32(uint32_t a, uint32_t d, uint8_t m) {
  if (a == 0x20013000u) { irq_mtip = (d != 0); return; }
  if (a == 0x20013004u) { irq_msip = (d != 0); return; }
  if (a >= 0x20010000u && a < 0x20020000u) {
    uint32_t off = a - 0x20010000u;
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
  bool ip = false, dp = false; uint32_t ir = 0, dr = 0; bool done = false;
  for (int c = 0; c < 50000; c++) {
    dut.clock_clock = 0;
    dut.mtip_lines = irq_mtip ? 1 : 0; dut.msip_lines = irq_msip ? 1 : 0;
    dut.instruction_request_ready = 1; dut.data_request_ready = 1;
    dut.instruction_response_valid = ip ? 1 : 0; dut.instruction_response_bits_data = ir; dut.instruction_response_bits_fault = 0;
    dut.data_response_valid = dp ? 1 : 0; dut.data_response_bits_data = dr; dut.data_response_bits_fault = 0;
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
    uint32_t flag = 0; memcpy(&flag, ram + 0x1ff4, 4);
    if (flag == 0xCAFEBABEu) { done = true; break; }
  }
  if (!done) return 2;
  const uint32_t exp[5] = {0xAAAA0001u, 0xAAAA0003u, 0xAAAA0002u, 1u, 0x440u};
  for (int i = 0; i < 5; i++) {
    uint32_t v; memcpy(&v, ram + 0x2000 + i * 4, 4);
    if (v != exp[i]) { fprintf(stderr, "sig[%d]=%08x exp=%08x\n", i, v, exp[i]); return 3; }
  }
  printf("PASS tailchain_pmp\n");
  return 0;
}
"""

TCM_ATOMIC_ASM = r"""
.section .text.init
.globl _start
_start:
  li sp, 0x20017f00
  li s0, 0x20012000
  la t0, trap_handler
  csrw mtvec, t0

  li t1, 0x20010000
  li t2, 0x12345678
  sw t2, 0(t1)
  li t1, 0x00010000
  li t2, 0x87654321
  sw t2, 0(t1)
  li t1, 0x20020000
  li t2, 0x00000010
  sw t2, 0(t1)

  li a0, 0x20010000
  li a1, 5
  lr.w a2, (a0)
  sc.w a2, a1, (a0)
  amoadd.w a2, a1, (a0)
  amoswap.w a2, a1, (a0)
  lw t3, 0(a0)
  sw t3, 0(s0)
  addi s0, s0, 4

  li a0, 0x00010000
  lr.w a2, (a0)
  sc.w a2, a1, (a0)
  amoadd.w a2, a1, (a0)
  lw t3, 0(a0)
  sw t3, 0(s0)
  addi s0, s0, 4

  li a0, 0x20020000
  li a1, 7
  amoadd.w a2, a1, (a0)
  sw a2, 0(s0)
  lw t3, 0(a0)
  sw t3, 4(s0)
  lr.w a2, (a0)
  addi a2, a2, 1
  sc.w a3, a2, (a0)
  sw a3, 8(s0)
  lw t3, 0(a0)
  sw t3, 12(s0)
  addi s0, s0, 16

  li t0, 0x20011ff0
  sw s0, 0(t0)
  li t1, 0xCAFEBABE
  sw t1, 4(t0)
1: j 1b

.align 2
trap_handler:
  csrr t4, mcause
  csrr t5, mtval
  sw t4, 0(s0)
  sw t5, 4(s0)
  addi s0, s0, 8
  csrr t6, mepc
  addi t6, t6, 4
  csrw mepc, t6
  mret
"""

TCM_ATOMIC_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint8_t rom[0x10000], itcm[0x4000], dtcm[0x8000], extram[0x4000];
static bool lr_valid = false; static uint32_t lr_addr = 0;

static uint32_t rd_ext(uint32_t a, bool &flt) {
  uint32_t v = 0;
  if (a < 0x10000u) memcpy(&v, rom + a, 4);
  else if (a >= 0x20020000u && a < 0x20024000u) memcpy(&v, extram + (a - 0x20020000u), 4);
  else flt = true;
  return v;
}
static void wr_ext(uint32_t a, uint32_t d, uint8_t m, bool &flt) {
  if (a >= 0x20020000u && a < 0x20024000u) {
    uint32_t off = a - 0x20020000u;
    for (int b = 0; b < 4; b++) if (m & (1u << b)) extram[off + b] = (d >> (8 * b)) & 0xFF;
  } else flt = true;
}
int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb"); if (!f) return 1;
  size_t n = fread(rom, 1, sizeof(rom), f); (void)n; fclose(f);
  VDitDahE2 dut;
  dut.reset_reset = 1; dut.msip_lines = 0; dut.mtip_lines = 0; dut.meip_lines = 0; dut.timeValue = 0;
  dut.instruction_request_ready = 1; dut.instruction_response_valid = 0;
  dut.data_request_ready = 1; dut.data_response_valid = 0;
  dut.itcm_readData = 0; dut.itcm_fault = 0; dut.dtcm_readData = 0; dut.dtcm_fault = 0;
  for (int i = 0; i < 4; i++) { dut.clock_clock = 0; dut.eval(); dut.clock_clock = 1; dut.eval(); }
  dut.reset_reset = 0;
  bool ip = false, iflt = false, dp = false, dflt = false;
  uint32_t ir = 0, dr = 0, itcm_rd = 0, dtcm_rd = 0;
  int ext_tcm_leaks = 0; bool done = false;
  for (int c = 0; c < 100000; c++) {
    dut.clock_clock = 0;
    dut.instruction_request_ready = 1; dut.data_request_ready = 1;
    dut.instruction_response_valid = ip ? 1 : 0; dut.instruction_response_bits_data = ir; dut.instruction_response_bits_fault = iflt ? 1 : 0;
    dut.data_response_valid = dp ? 1 : 0; dut.data_response_bits_data = dr; dut.data_response_bits_fault = dflt ? 1 : 0;
    dut.itcm_readData = itcm_rd; dut.itcm_fault = 0;
    dut.dtcm_readData = dtcm_rd; dut.dtcm_fault = 0;
    dut.eval();
    uint32_t nitcm = itcm_rd, ndtcm = dtcm_rd;
    if (dut.itcm_enable) {
      uint32_t off = (dut.itcm_address - 0x00010000u) & ~3u;
      if (dut.itcm_write) { for (int b = 0; b < 4; b++) if (dut.itcm_writeMask & (1u << b)) itcm[off + b] = (dut.itcm_writeData >> (8 * b)) & 0xFF; }
      else memcpy(&nitcm, itcm + off, 4);
    }
    if (dut.dtcm_enable) {
      uint32_t off = (dut.dtcm_address - 0x20010000u) & ~3u;
      if (dut.dtcm_write) { for (int b = 0; b < 4; b++) if (dut.dtcm_writeMask & (1u << b)) dtcm[off + b] = (dut.dtcm_writeData >> (8 * b)) & 0xFF; }
      else memcpy(&ndtcm, dtcm + off, 4);
    }
    bool nip = false, nif = false, ndp = false, ndf = false; uint32_t nir = 0, ndr = 0;
    if (dut.instruction_request_valid && dut.instruction_request_ready) { nip = true; nir = rd_ext(dut.instruction_request_bits_address & ~3u, nif); }
    if (dut.data_request_valid && dut.data_request_ready) {
      uint32_t a = dut.data_request_bits_address & ~3u;
      if ((a >= 0x00010000u && a < 0x00014000u) || (a >= 0x20010000u && a < 0x20018000u)) ext_tcm_leaks++;
      ndp = true; uint8_t op = dut.data_request_bits_operation;
      if (op == 0) { if (dut.data_request_bits_write) wr_ext(a, dut.data_request_bits_data, dut.data_request_bits_mask, ndf); else ndr = rd_ext(a, ndf); }
      else if (op == 1) { ndr = rd_ext(a, ndf); if (!ndf) { lr_valid = true; lr_addr = a; } }
      else if (op == 2) { if (lr_valid && lr_addr == a) { wr_ext(a, dut.data_request_bits_data, 0xF, ndf); ndr = 0; } else ndr = 1; lr_valid = false; }
      else if (op == 4) { uint32_t old = rd_ext(a, ndf); if (!ndf) wr_ext(a, old + dut.data_request_bits_data, 0xF, ndf); ndr = old; lr_valid = false; }
      else { ndf = true; }
    }
    dut.clock_clock = 1; dut.eval();
    ip = nip; iflt = nif; ir = nir; dp = ndp; dflt = ndf; dr = ndr; itcm_rd = nitcm; dtcm_rd = ndtcm;
    uint32_t flag = 0; memcpy(&flag, dtcm + 0x1ff4, 4);
    if (flag == 0xCAFEBABEu) { done = true; break; }
  }
  if (!done || ext_tcm_leaks != 0) return 2;
  const uint32_t exp[20] = {
    5, 0x20010000u, 7, 0x20010000u, 7, 0x20010000u, 7, 0x20010000u, 0x12345678u,
    5, 0x00010000u, 7, 0x00010000u, 7, 0x00010000u, 0x87654321u,
    0x10u, 0x17u, 0u, 0x18u
  };
  for (int i = 0; i < 20; i++) {
    uint32_t v; memcpy(&v, dtcm + 0x2000 + i * 4, 4);
    if (v != exp[i]) { fprintf(stderr, "sig[%d]=%08x exp=%08x\n", i, v, exp[i]); return 3; }
  }
  printf("PASS tcm_atomic leaks=%d\n", ext_tcm_leaks);
  return 0;
}
"""

FPU_TRACE_ASM = r"""
.section .text.init
.globl _start
_start:
  li sp, 0x20017f00
  li t0, 0x00002000
  csrw mstatus, t0
  li a0, 0x3fc00000
  li a1, 0x40200000
  fmv.w.x f1, a0
  fmv.w.x f2, a1
  fadd.s f3, f1, f2
  fmadd.s f4, f1, f2, f3
  c.fswsp f4, 0(sp)
  c.flwsp f7, 0(sp)
  fmv.x.w t1, f3
  fmv.x.w t2, f7
  li s0, 0x20012000
  sw t1, 0(s0)
  sw t2, 4(s0)
  li t6, 0xCAFEBABE
  li s1, 0x20011ff4
  sw t6, 0(s1)
1: j 1b
"""

FPU_TRACE_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint8_t rom[0x10000], ram[0x10000];
static uint32_t rd32(uint32_t a) {
  uint32_t v = 0;
  if (a < 0x10000u) memcpy(&v, rom + a, 4);
  else if (a >= 0x20010000u && a < 0x20020000u) memcpy(&v, ram + (a - 0x20010000u), 4);
  return v;
}
static void wr32(uint32_t a, uint32_t d, uint8_t m) {
  if (a >= 0x20010000u && a < 0x20020000u) {
    uint32_t off = a - 0x20010000u;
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
  bool ip = false, dp = false, saw_mask = false, done = false; uint32_t ir = 0, dr = 0;
  for (int c = 0; c < 50000; c++) {
    dut.clock_clock = 0; dut.instruction_request_ready = 1; dut.data_request_ready = 1;
    dut.instruction_response_valid = ip ? 1 : 0; dut.instruction_response_bits_data = ir; dut.instruction_response_bits_fault = 0;
    dut.data_response_valid = dp ? 1 : 0; dut.data_response_bits_data = dr; dut.data_response_bits_fault = 0;
    dut.eval();
    if (dut.retire_valid &&
        (dut.retire_csrMstatus_before & 0x80006000u) == 0x00002000u &&
        (dut.retire_csrMstatus_after  & 0x80006000u) == 0x80006000u) {
      if (dut.retire_csrMstatus_writeMask != 0x80006000u) return 2;
      saw_mask = true;
    }
    bool nip = false, ndp = false; uint32_t nir = 0, ndr = 0;
    if (dut.instruction_request_valid && dut.instruction_request_ready) { nip = true; nir = rd32(dut.instruction_request_bits_address & ~3u); }
    if (dut.data_request_valid && dut.data_request_ready) {
      ndp = true; uint32_t a = dut.data_request_bits_address & ~3u;
      if (dut.data_request_bits_write) wr32(a, dut.data_request_bits_data, dut.data_request_bits_mask);
      else ndr = rd32(a);
    }
    dut.clock_clock = 1; dut.eval();
    ip = nip; ir = nir; dp = ndp; dr = ndr;
    uint32_t flag = 0; memcpy(&flag, ram + 0x1ff4, 4);
    if (flag == 0xCAFEBABEu) { done = true; break; }
  }
  uint32_t r0 = 0, r1 = 0; memcpy(&r0, ram + 0x2000, 4); memcpy(&r1, ram + 0x2004, 4);
  if (!done || !saw_mask || r0 != 0x40800000u || r1 != 0x40f80000u) return 3;
  printf("PASS fpu_trace writeMask=80006000\n");
  return 0;
}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify TCM, FPU, I-Cache, and tail-chaining PMP contracts")
    parser.add_argument("--work", type=Path, default=None)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ditdah_e2_features_") as tmp:
        work = args.work if args.work is not None else Path(tmp)
        work.mkdir(parents=True, exist_ok=True)
        rtl_icache_pmp = build_rtl(work, "icache_pmp", '{"enableM":true,"enableC":true,"protectedMode":true,"iCacheBytes":4096}')
        rtl_prot = build_rtl(work, "prot", '{"enableM":true,"enableC":true,"protectedMode":true}')
        rtl_tcm_a = build_rtl(work, "tcm_a", '{"enableM":true,"enableC":true,"enableTcm":true,"enableA":true}')
        rtl_fpu = build_rtl(work, "fpu", '{"enableM":true,"enableC":true,"enableFpu":true}')

        print(build_and_run_verilator(work, "icache_pmp", rtl_icache_pmp, ICACHE_PMP_ASM, ICACHE_PMP_CPP, "rv32imac_zicsr_zifencei", "ilp32").strip())
        print(build_and_run_verilator(work, "tailchain_pmp", rtl_prot, TAILCHAIN_PMP_ASM, TAILCHAIN_PMP_CPP, "rv32imac_zicsr_zifencei", "ilp32").strip())
        print(build_and_run_verilator(work, "tcm_atomic", rtl_tcm_a, TCM_ATOMIC_ASM, TCM_ATOMIC_CPP, "rv32imac_zicsr_zifencei", "ilp32").strip())
        print(build_and_run_verilator(work, "fpu_trace", rtl_fpu, FPU_TRACE_ASM, FPU_TRACE_CPP, "rv32imfc_zicsr", "ilp32f").strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
