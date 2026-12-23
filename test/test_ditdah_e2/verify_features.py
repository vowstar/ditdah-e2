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


RVC_CROSS_PAGE_ICACHE_ASM = r"""
.section .text.init
.option norelax
.globl _start
_start:
  li sp, 0x20017f00
  li s0, 0x20012000
  la t0, trap_handler
  csrw mtvec, t0

  # Case A: 0x0FF0..0x0FFF cacheable (NAPOT X=1), 0x1000..0x100F denied (NAPOT X=0) in U-mode.
  li t0, ((0x00000000 >> 2) | 0x01FF)
  csrw pmpaddr0, t0
  li t0, ((0x00001000 >> 2) | 0x0001)
  csrw pmpaddr1, t0
  li t0, ((0x20010000 >> 2) | 0x0FFF)
  csrw pmpaddr2, t0
  li t0, (0x1B << 16) | (0x18 << 8) | 0x1D
  csrw pmpcfg0, t0
  fence.i

  la s2, after_case_a
  li a0, 0
  li t0, 0x00000FF0
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret

after_case_a:
  sw a0, 0(s0)
  addi s0, s0, 4

  # Case B: NA4 X=0 at 0x1000, NAPOT X=1 on 0x0000..0x1FFF in U-mode.
  li t0, (0x00001000 >> 2)
  csrw pmpaddr0, t0
  li t0, ((0x00000000 >> 2) | 0x03FF)
  csrw pmpaddr1, t0
  li t0, ((0x20010000 >> 2) | 0x0FFF)
  csrw pmpaddr2, t0
  li t0, (0x1B << 16) | (0x1D << 8) | 0x10
  csrw pmpcfg0, t0
  fence.i

  # B1: Enter 0x0FFE straddle directly (0x0FF0..0x0FFF fills; 0x1000 denied with zero bus read).
  la s2, after_case_b1
  li a0, 0x42
  li t0, 0x00000FFE
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret

after_case_b1:
  sw a0, 0(s0)
  addi s0, s0, 4

  # B2: Execute 0x1004 inside partially-allowed 16B line 0x1000..0x100F (must bypass line fill).
  la s2, after_case_b2
  li a0, 0
  li t0, 0x00001004
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret

after_case_b2:
  sw a0, 0(s0)
  addi s0, s0, 4

  li t0, 0x20011ff0
  sw s0, 0(t0)
  li t1, 0xCAFEBABE
  sw t1, 4(t0)
1: j 1b

.org 0x0FF0
.option push
.option rvc
u_page_a:
  c.li a0, 15
  c.nop
  c.nop
  c.nop
  c.nop
  c.nop
  c.nop
.if (. - u_page_a) != 14
  .error "u_page_a must reach 0x0FFE"
.endif
.option norvc
straddle_0ffe:
  addi a0, a0, 7
.if (. - straddle_0ffe) != 4
  .error "straddle_0ffe must be 4 bytes"
.endif
.option pop

.org 0x1004
.option push
.option norvc
u_partial_1004:
  addi a0, zero, 0x333
  ecall
.option pop

.org 0x1200
.align 2
trap_handler:
  csrr t4, mcause
  csrr t5, mepc
  csrr t6, mtval
  sw t4, 0(s0)
  sw t5, 4(s0)
  sw t6, 8(s0)
  addi s0, s0, 12
  csrw mepc, s2
  li t4, 0x1800
  csrs mstatus, t4
  mret
"""

RVC_CROSS_PAGE_ICACHE_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint8_t rom[0x10000], ram[0x10000];
static uint32_t rd32(uint32_t a, bool &flt) {
  uint32_t v = 0;
  if (a < 0x10000u) memcpy(&v, rom + a, 4);
  else if (a >= 0x20010000u && a < 0x20020000u) memcpy(&v, ram + (a - 0x20010000u), 4);
  else flt = true;
  return v;
}
static void wr32(uint32_t a, uint32_t d, uint8_t m, bool &flt) {
  if (a >= 0x20010000u && a < 0x20020000u) {
    uint32_t off = a - 0x20010000u;
    for (int b = 0; b < 4; b++) if (m & (1u << b)) ram[off + b] = (d >> (8 * b)) & 0xFF;
  } else flt = true;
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
  int reads_0ff0_line = 0, reads_1000 = 0, reads_1004 = 0, straddle_faults = 0;
  bool done = false;
  for (int c = 0; c < 100000; c++) {
    dut.clock_clock = 0;
    dut.instruction_request_ready = !ip; dut.data_request_ready = 1;
    dut.instruction_response_valid = ip ? 1 : 0; dut.instruction_response_bits_data = ir; dut.instruction_response_bits_fault = iflt ? 1 : 0;
    dut.data_response_valid = dp ? 1 : 0; dut.data_response_bits_data = dr; dut.data_response_bits_fault = dflt ? 1 : 0;
    dut.eval();
    if (dut.retire_valid && dut.retire_trap && dut.retire_cause == 1u) {
      if (dut.retire_pc != 0x0FFEu || dut.retire_tval != 0x1000u ||
          dut.retire_csrMepc_after != 0x0FFEu || dut.retire_csrMtval_after != 0x1000u) {
        fprintf(stderr, "straddle trap mismatch pc=%08x tval=%08x mepc=%08x mtval=%08x\n",
                dut.retire_pc, dut.retire_tval, dut.retire_csrMepc_after, dut.retire_csrMtval_after);
        return 5;
      }
      straddle_faults++;
    }
    bool nip = ip && !dut.instruction_response_ready, nif = iflt; uint32_t nir = ir;
    if (!nip && dut.instruction_request_valid && dut.instruction_request_ready) {
      uint32_t a = dut.instruction_request_bits_address & ~3u;
      if (a >= 0x0FF0u && a <= 0x0FFCu) reads_0ff0_line++;
      if (a == 0x1000u) reads_1000++;
      if (a == 0x1004u) reads_1004++;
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
  const uint32_t exp[12] = {
    1u, 0x0FFEu, 0x1000u, 15u,
    1u, 0x0FFEu, 0x1000u, 0x42u,
    8u, 0x1008u, 0u, 0x333u
  };
  for (int i = 0; i < 12; i++) {
    uint32_t v; memcpy(&v, ram + 0x2000 + i * 4, 4);
    if (v != exp[i]) { fprintf(stderr, "sig[%d]=%08x exp=%08x\n", i, v, exp[i]); return 3; }
  }
  if (reads_1000 != 0 || reads_0ff0_line != 8 || reads_1004 < 1 || straddle_faults != 2) {
    fprintf(stderr, "counts line=%d r1000=%d r1004=%d faults=%d\n",
            reads_0ff0_line, reads_1000, reads_1004, straddle_faults);
    return 4;
  }
  printf("PASS rvc_cross_page_icache line=%d r1000=%d r1004=%d faults=%d\n",
         reads_0ff0_line, reads_1000, reads_1004, straddle_faults);
  return 0;
}
"""

RVC_CROSS_PAGE_BTB_ASM = r"""
.section .text.init
.option norelax
.globl _start
_start:
  li sp, 0x20017f00
  li s0, 0x20012000
  la t0, trap_handler
  csrw mtvec, t0

  # Case A: 16-bit backward c.beqz at 0x0FFE (BTB train, hits, and mispredict exit to 0x1000).
  li a0, 5
  li a1, 0
  la s3, done_2a
  li t0, 0x00000FF2
  jr t0

done_2a:
  sw a1, 0(s0)
  sw a0, 4(s0)
  addi s0, s0, 8

  # Copy 32-bit straddling backward bne template into 0x0FF0..0x100F and clear BTB with fence.i.
  li t0, 0x1400
  li t1, 0x0FF0
  li t2, 8
copy_2b:
  lw t3, 0(t0)
  sw t3, 0(t1)
  addi t0, t0, 4
  addi t1, t1, 4
  addi t2, t2, -1
  bne t2, zero, copy_2b
  fence.i

  # Case B: 32-bit straddling backward bne at 0x0FFE..0x1001 (BTB train, hits, and exit to 0x1002).
  li a0, 5
  li a1, 0
  la s3, done_2b
  li t0, 0x00000FF6
  jr t0

done_2b:
  sw a1, 0(s0)
  sw a0, 4(s0)
  addi s0, s0, 8

  # Case C: Arm bus fault on 3rd fetch of 0x1000 so BTB holds a live entry for 0x0FFE when 0x1000 faults.
  fence.i
  li t0, 0x20013000
  li t1, 3
  sw t1, 0(t0)
  li a0, 5
  li a1, 0
  la s2, done_2c
  li t0, 0x00000FF6
  jr t0

done_2c:
  sw a1, 0(s0)
  sw a0, 4(s0)
  addi s0, s0, 8

  li t0, 0x20011ff0
  sw s0, 0(t0)
  li t1, 0xCAFEBABE
  sw t1, 4(t0)
1: j 1b

.org 0x0FF0
.option push
.option rvc
page_2a_base:
  c.nop
loop_2a:
  c.addi a1, 1
  c.addi a0, -1
.option norvc
  sltiu s1, a0, 1
.option rvc
  c.nop
  c.nop
br_2a_0ffe:
  c.beqz s1, loop_2a
.org 0x1000
after_2a_1000:
  c.jr s3
.option pop

.org 0x1200
.align 2
trap_handler:
  csrr t4, mcause
  csrr t5, mepc
  csrr t6, mtval
  sw t4, 0(s0)
  sw t5, 4(s0)
  sw t6, 8(s0)
  addi s0, s0, 12
  li t4, 0x20013000
  sw zero, 0(t4)
  csrw mepc, s2
  li t4, 0x1800
  csrs mstatus, t4
  mret

.org 0x1400
.option push
.option rvc
template_2b:
  c.nop
  c.nop
  c.nop
loop_2b_tpl:
  c.addi a1, 1
  c.addi a0, -1
  c.nop
  c.nop
br_2b_tpl:
.option norvc
  bne a0, zero, loop_2b_tpl
.org 0x1412
.option rvc
  c.jr s3
  c.nop
  c.nop
  c.nop
  c.nop
  c.nop
  c.nop
.option pop
"""

RVC_CROSS_PAGE_BTB_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint8_t rom[0x10000], ram[0x10000];
static int fault_1000_after = 0;
static int fetches_1000 = 0;
static bool fault_window_active = false;
static int false_btb_redirects = 0;

static uint32_t rd32(uint32_t a, bool is_inst, bool &flt) {
  if (is_inst && a == 0x1000u && fault_1000_after > 0) {
    fetches_1000++;
    if (fetches_1000 >= fault_1000_after) {
      flt = true;
      fault_window_active = true;
      return 0;
    }
  }
  uint32_t v = 0;
  if (a < 0x10000u) memcpy(&v, rom + a, 4);
  else if (a >= 0x20010000u && a < 0x20020000u) memcpy(&v, ram + (a - 0x20010000u), 4);
  else flt = true;
  return v;
}
static void wr32(uint32_t a, uint32_t d, uint8_t m, bool &flt) {
  if (a == 0x20013000u) {
    fault_1000_after = static_cast<int>(d);
    fetches_1000 = 0;
    fault_window_active = false;
    return;
  }
  if (a >= 0x0FF0u && a < 0x1010u) {
    for (int b = 0; b < 4; b++) if (m & (1u << b)) rom[a + b] = (d >> (8 * b)) & 0xFF;
  } else if (a >= 0x20010000u && a < 0x20020000u) {
    uint32_t off = a - 0x20010000u;
    for (int b = 0; b < 4; b++) if (m & (1u << b)) ram[off + b] = (d >> (8 * b)) & 0xFF;
  } else flt = true;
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
  bool ip = false, iflt = false, dp = false, dflt = false, prev_redirect = false;
  uint32_t ir = 0, dr = 0;
  int btb_hits_2a = 0, btb_hits_2b_2c = 0, fault_traps = 0;
  bool done = false;
  for (int c = 0; c < 100000; c++) {
    dut.clock_clock = 0;
    dut.instruction_request_ready = 1; dut.data_request_ready = 1;
    dut.instruction_response_valid = ip ? 1 : 0; dut.instruction_response_bits_data = ir; dut.instruction_response_bits_fault = iflt ? 1 : 0;
    dut.data_response_valid = dp ? 1 : 0; dut.data_response_bits_data = dr; dut.data_response_bits_fault = dflt ? 1 : 0;
    dut.eval();
    if (dut.retire_valid && dut.retire_pc == 0x0FFEu) {
      if (dut.retire_trap) {
        if (dut.retire_cause != 1u || dut.retire_tval != 0x1000u ||
            dut.retire_csrMepc_after != 0x0FFEu || dut.retire_csrMtval_after != 0x1000u) {
          fprintf(stderr, "btb fault trap mismatch cause=%u tval=%08x mepc=%08x mtval=%08x\n",
                  dut.retire_cause, dut.retire_tval, dut.retire_csrMepc_after, dut.retire_csrMtval_after);
          return 5;
        }
        fault_traps++;
      } else if (!prev_redirect) {
        if (dut.retire_nextPc == 0x0FF2u) btb_hits_2a++;
        if (dut.retire_nextPc == 0x0FF6u) btb_hits_2b_2c++;
      }
    }
    bool cur_redirect = (dut.status_redirect != 0);
    bool nip = false, nif = false, ndp = false, ndf = false; uint32_t nir = 0, ndr = 0;
    if (dut.instruction_request_valid && dut.instruction_request_ready) {
      uint32_t a = dut.instruction_request_bits_address & ~3u;
      if (fault_window_active) {
        if (a == 0x0FF4u) false_btb_redirects++;
        if (a == 0x1200u) fault_window_active = false;
      }
      nip = true; nir = rd32(a, true, nif);
    }
    if (dut.data_request_valid && dut.data_request_ready) {
      ndp = true; uint32_t a = dut.data_request_bits_address & ~3u;
      if (dut.data_request_bits_write) wr32(a, dut.data_request_bits_data, dut.data_request_bits_mask, ndf);
      else ndr = rd32(a, false, ndf);
    }
    dut.clock_clock = 1; dut.eval();
    ip = nip; iflt = nif; ir = nir; dp = ndp; dflt = ndf; dr = ndr;
    prev_redirect = cur_redirect;
    uint32_t flag = 0; memcpy(&flag, ram + 0x1ff4, 4);
    if (flag == 0xCAFEBABEu) { done = true; break; }
  }
  if (!done) return 2;
  const uint32_t exp[9] = {
    5u, 0u,
    5u, 0u,
    1u, 0x0FFEu, 0x1000u, 3u, 2u
  };
  for (int i = 0; i < 9; i++) {
    uint32_t v; memcpy(&v, ram + 0x2000 + i * 4, 4);
    if (v != exp[i]) { fprintf(stderr, "sig[%d]=%08x exp=%08x\n", i, v, exp[i]); return 3; }
  }
  if (btb_hits_2a < 3 || btb_hits_2b_2c < 4 || fault_traps != 1 || false_btb_redirects != 0) {
    fprintf(stderr, "btb counts hits2a=%d hits2bc=%d traps=%d false_redir=%d\n",
            btb_hits_2a, btb_hits_2b_2c, fault_traps, false_btb_redirects);
    return 4;
  }
  printf("PASS rvc_cross_page_btb hits2a=%d hits2bc=%d traps=%d false_redir=%d\n",
         btb_hits_2a, btb_hits_2b_2c, fault_traps, false_btb_redirects);
  return 0;
}
"""

RVC_CROSS_PAGE_SHORT_TRAP_ASM = r"""
.section .text.init
.option norelax
.globl _start
_start:
  li sp, 0x20017f00
  sw zero, 0(sp)
  li s0, 0x20012000
  la t0, trap_handler
  csrw mtvec, t0

  # Save the initial 0x0FFC word (c.nop + c.j cj_target_0fe0).
  li t0, 0x00000FFC
  lw s6, 0(t0)

  # U-mode PMP-denied at 0x1000: Entry 0 NAPOT 0x0000..0x0FFF R|X, Entry 1 NA4 0x1000 none, Entry 2 RAM R|W.
  li t0, ((0x00000000 >> 2) | 0x01FF)
  csrw pmpaddr0, t0
  li t0, (0x00001000 >> 2)
  csrw pmpaddr1, t0
  li t0, ((0x20010000 >> 2) | 0x0FFF)
  csrw pmpaddr2, t0
  li t0, (0x1B << 16) | (0x10 << 8) | 0x1D
  csrw pmpcfg0, t0
  fence.i

  # 3A: U-mode c.j at 0x0FFE with 0x1000 PMP-denied.
  li s4, 0xA1
  li s5, 1
  la s2, after_3a
  li t0, 0x00000FF8
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret
after_3a:
  sw a0, 0(s0)
  addi s0, s0, 4

  # 3B: U-mode c.ebreak at 0x0FFE with 0x1000 PMP-denied.
  li t0, 0x00000FFC
  li t1, 0x90020001
  sw t1, 0(t0)
  fence.i
  la s2, after_3b
  li t0, 0x00000FF8
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret
after_3b:

  # Allow 0x0000..0x1FFF in PMP and enable external bus fault at 0x1000.
  li t0, ((0x00000000 >> 2) | 0x03FF)
  csrw pmpaddr0, t0
  li t0, (0x1B << 16) | (0x00 << 8) | 0x1D
  csrw pmpcfg0, t0
  li t0, 0x00000FFC
  sw s6, 0(t0)
  fence.i
  li t0, 0x20013000
  li t1, 1
  sw t1, 0(t0)

  # 3C: U-mode c.j at 0x0FFE with 0x1000 bus-faulting.
  li s4, 0xA2
  li s5, 1
  la s2, after_3c
  li t0, 0x00000FF8
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret
after_3c:
  sw a0, 0(s0)
  addi s0, s0, 4

  # 3D: U-mode c.ebreak at 0x0FFE with 0x1000 bus-faulting.
  li t0, 0x00000FFC
  li t1, 0x90020001
  sw t1, 0(t0)
  fence.i
  la s2, after_3d
  li t0, 0x00000FF8
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  mret
after_3d:

  # 3E: M-mode c.j at 0x0FFE with 0x1000 bus-faulting.
  li t0, 0x00000FFC
  sw s6, 0(t0)
  fence.i
  li s4, 0xA3
  li s5, 0
  la s2, after_3e
  li t0, 0x00000FF8
  jr t0
after_3e:
  sw a0, 0(s0)
  addi s0, s0, 4

  # 3F: M-mode c.ebreak at 0x0FFE with 0x1000 bus-faulting.
  li t0, 0x00000FFC
  li t1, 0x90020001
  sw t1, 0(t0)
  fence.i
  la s2, after_3f
  li t0, 0x00000FF8
  jr t0
after_3f:

  # M-mode locked NA4 X=0 at 0x1000 (Entry 0 = 0x90) and disable bus fault to check zero bus leaks.
  li t0, 0x00000FFC
  sw s6, 0(t0)
  li t0, (0x00001000 >> 2)
  csrw pmpaddr0, t0
  li t0, ((0x00000000 >> 2) | 0x03FF)
  csrw pmpaddr1, t0
  li t0, ((0x20010000 >> 2) | 0x0FFF)
  csrw pmpaddr2, t0
  li t0, (0x1B << 16) | (0x1D << 8) | 0x90
  csrw pmpcfg0, t0
  fence.i
  li t0, 0x20013000
  sw zero, 0(t0)

  # 3G: M-mode c.j at 0x0FFE with 0x1000 locked PMP-denied.
  li s4, 0xA4
  li s5, 0
  la s2, after_3g
  li t0, 0x00000FF8
  jr t0
after_3g:
  sw a0, 0(s0)
  addi s0, s0, 4

  # 3H: M-mode c.ebreak at 0x0FFE with 0x1000 locked PMP-denied.
  li t0, 0x00000FFC
  li t1, 0x90020001
  sw t1, 0(t0)
  fence.i
  la s2, after_3h
  li t0, 0x00000FF8
  jr t0
after_3h:

  li t0, 0x20011ff0
  sw s0, 0(t0)
  li t1, 0xCAFEBABE
  sw t1, 4(t0)
1: j 1b

.org 0x0FE0
.option push
.option norvc
cj_target_0fe0:
  mv a0, s4
  beq s5, zero, cj_m_ret
  ecall
cj_m_ret:
  jr s2
.option pop

.org 0x0FF8
.option push
.option norvc
entry_0ff8:
  lw t0, 0(sp)
.option rvc
  c.nop
slot_0ffe:
  c.j cj_target_0fe0
.org 0x1000
.option pop

.org 0x1200
.align 2
trap_handler:
  csrr t4, mcause
  csrr t5, mepc
  csrr t6, mtval
  csrr t3, mstatus
  li t2, 0x1800
  and t3, t3, t2
  sw t4, 0(s0)
  sw t5, 4(s0)
  sw t6, 8(s0)
  sw t3, 12(s0)
  addi s0, s0, 16
  csrw mepc, s2
  csrs mstatus, t2
  mret
"""

RVC_CROSS_PAGE_SHORT_TRAP_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint8_t rom[0x10000], ram[0x10000];
static bool bus_fault_1000 = false;
static int bus_faults_1000 = 0;
static int pmp_denied_leaks_1000 = 0;

static uint32_t rd32(uint32_t a, bool is_inst, bool &flt) {
  if (is_inst && a == 0x1000u) {
    if (bus_fault_1000) {
      bus_faults_1000++;
      flt = true;
      return 0;
    }
    pmp_denied_leaks_1000++;
  }
  uint32_t v = 0;
  if (a < 0x10000u) memcpy(&v, rom + a, 4);
  else if (a >= 0x20010000u && a < 0x20020000u) memcpy(&v, ram + (a - 0x20010000u), 4);
  else flt = true;
  return v;
}
static void wr32(uint32_t a, uint32_t d, uint8_t m, bool &flt) {
  if (a == 0x20013000u) {
    bus_fault_1000 = (d != 0);
    return;
  }
  if (a == 0x0FFCu) {
    for (int b = 0; b < 4; b++) if (m & (1u << b)) rom[a + b] = (d >> (8 * b)) & 0xFF;
  } else if (a >= 0x20010000u && a < 0x20020000u) {
    uint32_t off = a - 0x20010000u;
    for (int b = 0; b < 4; b++) if (m & (1u << b)) ram[off + b] = (d >> (8 * b)) & 0xFF;
  } else flt = true;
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
  int access_faults = 0, ebreak_traps = 0;
  bool done = false;
  for (int c = 0; c < 100000; c++) {
    dut.clock_clock = 0;
    dut.instruction_request_ready = 1; dut.data_request_ready = 1;
    dut.instruction_response_valid = ip ? 1 : 0; dut.instruction_response_bits_data = ir; dut.instruction_response_bits_fault = iflt ? 1 : 0;
    dut.data_response_valid = dp ? 1 : 0; dut.data_response_bits_data = dr; dut.data_response_bits_fault = dflt ? 1 : 0;
    dut.eval();
    if (dut.retire_valid && dut.retire_trap) {
      if (dut.retire_cause == 1u) access_faults++;
      if (dut.retire_cause == 3u) {
        if (dut.retire_pc != 0x0FFEu || dut.retire_tval != 0x0FFEu ||
            dut.retire_csrMepc_after != 0x0FFEu || dut.retire_csrMtval_after != 0x0FFEu) {
          fprintf(stderr, "ebreak trap mismatch pc=%08x tval=%08x mepc=%08x mtval=%08x\n",
                  dut.retire_pc, dut.retire_tval, dut.retire_csrMepc_after, dut.retire_csrMtval_after);
          return 5;
        }
        ebreak_traps++;
      }
    }
    bool nip = false, nif = false, ndp = false, ndf = false; uint32_t nir = 0, ndr = 0;
    if (dut.instruction_request_valid && dut.instruction_request_ready) {
      nip = true; nir = rd32(dut.instruction_request_bits_address & ~3u, true, nif);
    }
    if (dut.data_request_valid && dut.data_request_ready) {
      ndp = true; uint32_t a = dut.data_request_bits_address & ~3u;
      if (dut.data_request_bits_write) wr32(a, dut.data_request_bits_data, dut.data_request_bits_mask, ndf);
      else ndr = rd32(a, false, ndf);
    }
    dut.clock_clock = 1; dut.eval();
    ip = nip; iflt = nif; ir = nir; dp = ndp; dflt = ndf; dr = ndr;
    uint32_t flag = 0; memcpy(&flag, ram + 0x1ff4, 4);
    if (flag == 0xCAFEBABEu) { done = true; break; }
  }
  if (!done) return 2;
  const uint32_t exp[28] = {
    8u, 0x0FE8u, 0u, 0x0000u, 0xA1u,
    3u, 0x0FFEu, 0x0FFEu, 0x0000u,
    8u, 0x0FE8u, 0u, 0x0000u, 0xA2u,
    3u, 0x0FFEu, 0x0FFEu, 0x0000u,
    0xA3u,
    3u, 0x0FFEu, 0x0FFEu, 0x1800u,
    0xA4u,
    3u, 0x0FFEu, 0x0FFEu, 0x1800u
  };
  for (int i = 0; i < 28; i++) {
    uint32_t v; memcpy(&v, ram + 0x2000 + i * 4, 4);
    if (v != exp[i]) { fprintf(stderr, "sig[%d]=%08x exp=%08x\n", i, v, exp[i]); return 3; }
  }
  if (pmp_denied_leaks_1000 != 0 || bus_faults_1000 < 4 || access_faults != 0 || ebreak_traps != 4) {
    fprintf(stderr, "counts leaks=%d bus_faults=%d acc_faults=%d ebreaks=%d\n",
            pmp_denied_leaks_1000, bus_faults_1000, access_faults, ebreak_traps);
    return 4;
  }
  printf("PASS rvc_cross_page_short_trap leaks=%d bus_faults=%d ebreaks=%d\n",
         pmp_denied_leaks_1000, bus_faults_1000, ebreak_traps);
  return 0;
}
"""


ALL_CASES = (
    "icache_pmp",
    "rvc_cross_page_icache",
    "tailchain_pmp",
    "rvc_cross_page_btb",
    "rvc_cross_page_short_trap",
    "tcm_atomic",
    "fpu_trace",
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify TCM, FPU, I-Cache, RVC cross-page, and tail-chaining PMP contracts")
    parser.add_argument("--work", type=Path, default=None)
    parser.add_argument("--case", action="append", choices=ALL_CASES, default=None)
    args = parser.parse_args()
    selected = set(args.case) if args.case else set(ALL_CASES)
    with tempfile.TemporaryDirectory(prefix="ditdah_e2_features_") as tmp:
        work = args.work if args.work is not None else Path(tmp)
        work.mkdir(parents=True, exist_ok=True)
        if selected & {"icache_pmp", "rvc_cross_page_icache"}:
            rtl_icache_pmp = build_rtl(work, "icache_pmp", '{"enableM":true,"enableC":true,"protectedMode":true,"iCacheBytes":4096}')
            if "icache_pmp" in selected:
                print(build_and_run_verilator(work, "icache_pmp", rtl_icache_pmp, ICACHE_PMP_ASM, ICACHE_PMP_CPP, "rv32imac_zicsr_zifencei", "ilp32").strip())
            if "rvc_cross_page_icache" in selected:
                print(build_and_run_verilator(work, "rvc_cross_page_icache", rtl_icache_pmp, RVC_CROSS_PAGE_ICACHE_ASM, RVC_CROSS_PAGE_ICACHE_CPP, "rv32imac_zicsr_zifencei", "ilp32").strip())
        if selected & {"tailchain_pmp", "rvc_cross_page_btb", "rvc_cross_page_short_trap"}:
            rtl_prot = build_rtl(work, "prot", '{"enableM":true,"enableC":true,"protectedMode":true}')
            if "tailchain_pmp" in selected:
                print(build_and_run_verilator(work, "tailchain_pmp", rtl_prot, TAILCHAIN_PMP_ASM, TAILCHAIN_PMP_CPP, "rv32imac_zicsr_zifencei", "ilp32").strip())
            if "rvc_cross_page_btb" in selected:
                print(build_and_run_verilator(work, "rvc_cross_page_btb", rtl_prot, RVC_CROSS_PAGE_BTB_ASM, RVC_CROSS_PAGE_BTB_CPP, "rv32imac_zicsr_zifencei", "ilp32").strip())
            if "rvc_cross_page_short_trap" in selected:
                print(build_and_run_verilator(work, "rvc_cross_page_short_trap", rtl_prot, RVC_CROSS_PAGE_SHORT_TRAP_ASM, RVC_CROSS_PAGE_SHORT_TRAP_CPP, "rv32imac_zicsr_zifencei", "ilp32").strip())
        if "tcm_atomic" in selected:
            rtl_tcm_a = build_rtl(work, "tcm_a", '{"enableM":true,"enableC":true,"enableTcm":true,"enableA":true}')
            print(build_and_run_verilator(work, "tcm_atomic", rtl_tcm_a, TCM_ATOMIC_ASM, TCM_ATOMIC_CPP, "rv32imac_zicsr_zifencei", "ilp32").strip())
        if "fpu_trace" in selected:
            rtl_fpu = build_rtl(work, "fpu", '{"enableM":true,"enableC":true,"enableFpu":true}')
            print(build_and_run_verilator(work, "fpu_trace", rtl_fpu, FPU_TRACE_ASM, FPU_TRACE_CPP, "rv32imfc_zicsr", "ilp32f").strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
