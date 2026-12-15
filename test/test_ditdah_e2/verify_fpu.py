# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Persistent RV32F/RV32FC verification suite: unit oracle, Spike diff, cancellation, negative controls."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import glob
import math
import os
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
JOBS = str(min(4, os.cpu_count() or 1))
SEED = 0xE2F07541

# FPU exception flag bits: {NV, DZ, OF, UF, NX}
FLAG_NV = 0x10
FLAG_DZ = 0x08
FLAG_OF = 0x04
FLAG_UF = 0x02
FLAG_NX = 0x01
QNAN = 0x7FC00000

OP_FADD = 0
OP_FSUB = 1
OP_FMUL = 2
OP_FDIV = 3
OP_FSQRT = 4
OP_FMADD = 5
OP_FMSUB = 6
OP_FNMSUB = 7
OP_FNMADD = 8
OP_FSGNJ = 9
OP_FSGNJN = 10
OP_FSGNJX = 11
OP_FMIN = 12
OP_FMAX = 13
OP_FEQ = 14
OP_FLT = 15
OP_FLE = 16
OP_FCLASS = 17
OP_FMVXW = 18
OP_FMVWX = 19
OP_FCVTWS = 20
OP_FCVTWUS = 21
OP_FCVTSW = 22
OP_FCVTSWU = 23

ALL_RM = (0, 1, 2, 3, 4)


def run(cmd: list[str], cwd: Path, *, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def find_spike(explicit: Path | None = None) -> str:
    if explicit is not None:
        return str(explicit)
    env_spike = os.environ.get("SPIKE")
    if env_spike:
        return env_spike
    found = shutil.which("spike")
    if found:
        return found
    candidates = sorted(p for p in glob.glob("/nix/store/*-spike-*/bin/spike") if os.access(p, os.X_OK))
    if candidates:
        return candidates[-1]
    raise RuntimeError("spike not found; put spike on PATH or set SPIKE")


# ---------------------------------------------------------------------------
# Exact IEEE-754 binary32 / RISC-V F oracle (arbitrary-precision integer math)
# ---------------------------------------------------------------------------

def unpack_f32(w: int) -> tuple[int, int, int, bool, bool, bool, bool, bool]:
    w &= 0xFFFFFFFF
    s = (w >> 31) & 1
    e = (w >> 23) & 0xFF
    f = w & 0x7FFFFF
    is_zero = e == 0 and f == 0
    is_sub = e == 0 and f != 0
    is_inf = e == 0xFF and f == 0
    is_nan = e == 0xFF and f != 0
    is_snan = is_nan and ((f & 0x400000) == 0)
    return s, e, f, is_zero, is_sub, is_inf, is_nan, is_snan


def f32_exact_mp(w: int) -> tuple[int, int]:
    """Return signed (m, p) such that finite non-zero w == m * 2^p."""
    s, e, f, is_zero, is_sub, _, _, _ = unpack_f32(w)
    if is_zero:
        return 0, 0
    if is_sub:
        m, p = f, -149
    else:
        m, p = (1 << 23) | f, e - 150
    return (-m if s else m), p


def round_inc(sign: int, lsb: int, cmp_half: int, inexact: bool, rm: int) -> bool:
    if not inexact:
        return False
    if rm == 0:  # RNE
        return cmp_half > 0 or (cmp_half == 0 and lsb == 1)
    if rm == 1:  # RTZ
        return False
    if rm == 2:  # RDN
        return sign == 1
    if rm == 3:  # RUP
        return sign == 0
    if rm == 4:  # RMM
        return cmp_half >= 0
    raise ValueError(f"Illegal rm {rm}")


def _cmp_pow2(num: int, den: int, k: int) -> int:
    lhs, rhs = (num, den << k) if k >= 0 else (num << (-k), den)
    return -1 if lhs < rhs else (1 if lhs > rhs else 0)


def round_rational_f32(sign: int, num: int, den: int, rm: int) -> tuple[int, int]:
    """Round exact positive rational num/den with RISC-V tininess-after-rounding."""
    assert num > 0 and den > 0
    e = num.bit_length() - den.bit_length()
    while _cmp_pow2(num, den, e) < 0:
        e -= 1
    while _cmp_pow2(num, den, e + 1) >= 0:
        e += 1
    sh = 23 - e
    n_sc, d_sc = (num << sh, den) if sh >= 0 else (num, den << (-sh))
    q, r = divmod(n_sc, d_sc)
    inexact = r != 0
    two_r = r << 1
    cmp_half = -1 if two_r < d_sc else (0 if two_r == d_sc else 1)
    inc = 1 if round_inc(sign, q & 1, cmp_half, inexact, rm) else 0
    if e >= -126:
        mant = q + inc
        ef = e
        if mant == (1 << 24):
            mant >>= 1
            ef += 1
        if ef > 127:
            to_inf = (rm in (0, 4)) or (rm == 3 and sign == 0) or (rm == 2 and sign == 1)
            return (sign << 31) | (0x7F800000 if to_inf else 0x7F7FFFFF), FLAG_OF | FLAG_NX
        return (sign << 31) | ((ef + 127) << 23) | (mant & 0x7FFFFF), (FLAG_NX if inexact else 0)
    # Subnormal range: check IEEE-754 tininess AFTER rounding (unbounded exponent)
    tiny_after = not (e == -127 and (q + inc) == (1 << 24))
    q_sub, r_sub = divmod(num << 149, den)
    inexact_sub = r_sub != 0
    two_rs = r_sub << 1
    cmp_hs = -1 if two_rs < den else (0 if two_rs == den else 1)
    inc_sub = 1 if round_inc(sign, q_sub & 1, cmp_hs, inexact_sub, rm) else 0
    mant_sub = q_sub + inc_sub
    if mant_sub == (1 << 23):
        res = (sign << 31) | (1 << 23)
    else:
        res = (sign << 31) | mant_sub
    flags = (FLAG_NX if inexact_sub else 0) | (FLAG_UF if (tiny_after and inexact_sub) else 0)
    return res, flags


def _fma_oracle(a: int, b: int, c: int, rm: int, neg_prod: bool, neg_c: bool) -> tuple[int, int]:
    sa, _, _, az, _, ai, an, asn = unpack_f32(a)
    sb, _, _, bz, _, bi, bn, bsn = unpack_f32(b)
    sc, _, _, cz, _, ci, cn, csn = unpack_f32(c)
    prod_s = sa ^ sb ^ (1 if neg_prod else 0)
    c_s = sc ^ (1 if neg_c else 0)
    inv_prod = (ai and bz) or (az and bi)
    prod_inf = (ai or bi) and not inv_prod
    prod_zero = (az or bz) and not inv_prod
    any_nan = an or bn or cn
    any_snan = asn or bsn or csn
    inv_inf_sub = (not any_nan) and prod_inf and ci and (prod_s != c_s)
    if any_nan or inv_prod or inv_inf_sub:
        return QNAN, (FLAG_NV if (any_snan or inv_prod or inv_inf_sub) else 0)
    if prod_inf or ci:
        inf_s = prod_s if prod_inf else c_s
        return (inf_s << 31) | 0x7F800000, 0
    if prod_zero and cz:
        z_s = prod_s if prod_s == c_s else (1 if rm == 2 else 0)
        return z_s << 31, 0
    ma, pa = f32_exact_mp(a)
    mb, pb = f32_exact_mp(b)
    mc, pc = f32_exact_mp(c)
    mp_val = ma * mb
    if neg_prod:
        mp_val = -mp_val
    pp = pa + pb
    if neg_c:
        mc = -mc
    if mp_val == 0:
        num_s, p_min = mc, pc
    elif mc == 0:
        num_s, p_min = mp_val, pp
    else:
        p_min = min(pp, pc)
        num_s = (mp_val << (pp - p_min)) + (mc << (pc - p_min))
    if num_s == 0:
        return (1 << 31) if rm == 2 else 0, 0
    sign = 1 if num_s < 0 else 0
    mag = -num_s if sign else num_s
    if p_min >= 0:
        return round_rational_f32(sign, mag << p_min, 1, rm)
    return round_rational_f32(sign, mag, 1 << (-p_min), rm)


def oracle_fpu(op: int, rm: int, a: int, b: int, c: int) -> tuple[int, int]:
    a &= 0xFFFFFFFF
    b &= 0xFFFFFFFF
    c &= 0xFFFFFFFF
    if op == OP_FADD:
        return _fma_oracle(a, 0x3F800000, b, rm, False, False)
    if op == OP_FSUB:
        return _fma_oracle(a, 0x3F800000, b, rm, False, True)
    if op == OP_FMUL:
        mul_zero = ((a ^ b) & 0x80000000)
        return _fma_oracle(a, b, mul_zero, rm, False, False)
    if op == OP_FMADD:
        return _fma_oracle(a, b, c, rm, False, False)
    if op == OP_FMSUB:
        return _fma_oracle(a, b, c, rm, False, True)
    if op == OP_FNMSUB:
        return _fma_oracle(a, b, c, rm, True, False)
    if op == OP_FNMADD:
        return _fma_oracle(a, b, c, rm, True, True)
    if op == OP_FDIV:
        sa, _, _, az, _, ai, an, asn = unpack_f32(a)
        sb, _, _, bz, _, bi, bn, bsn = unpack_f32(b)
        ds = sa ^ sb
        inv = (ai and bi) or (az and bz)
        if an or bn or inv:
            return QNAN, (FLAG_NV if (asn or bsn or inv) else 0)
        if ai:
            return (ds << 31) | 0x7F800000, 0
        if bz:
            return (ds << 31) | 0x7F800000, FLAG_DZ
        if az or bi:
            return ds << 31, 0
        ma, pa = f32_exact_mp(a)
        mb, pb = f32_exact_mp(b)
        ma, mb = abs(ma), abs(mb)
        dp = pa - pb
        if dp >= 0:
            return round_rational_f32(ds, ma << dp, mb, rm)
        return round_rational_f32(ds, ma, mb << (-dp), rm)
    if op == OP_FSQRT:
        sa, _, _, az, _, ai, an, asn = unpack_f32(a)
        if an:
            return QNAN, (FLAG_NV if asn else 0)
        if az:
            return a, 0
        if sa:
            return QNAN, FLAG_NV
        if ai:
            return a, 0
        ma, pa = f32_exact_mp(a)
        ea = pa + ma.bit_length() - 1
        es = ea >> 1
        shift = pa + 48 - 2 * es
        m_sc = ma << shift
        r = math.isqrt(m_sc)
        q = r >> 1
        half_bit = r & 1
        exact_sq = (r * r) == m_sc
        inexact = not (half_bit == 0 and exact_sq)
        cmp_h = -1 if half_bit == 0 else (0 if exact_sq else 1)
        inc = 1 if round_inc(0, q & 1, cmp_h, inexact, rm) else 0
        mant = q + inc
        ef = es
        if mant == (1 << 24):
            mant >>= 1
            ef += 1
        return ((ef + 127) << 23) | (mant & 0x7FFFFF), (FLAG_NX if inexact else 0)
    if op == OP_FSGNJ:
        return (b & 0x80000000) | (a & 0x7FFFFFFF), 0
    if op == OP_FSGNJN:
        return ((~b) & 0x80000000) | (a & 0x7FFFFFFF), 0
    if op == OP_FSGNJX:
        return ((a ^ b) & 0x80000000) | (a & 0x7FFFFFFF), 0
    if op in (OP_FMIN, OP_FMAX):
        sa, _, _, az, _, _, an, asn = unpack_f32(a)
        sb, _, _, bz, _, _, bn, bsn = unpack_f32(b)
        flags = FLAG_NV if (asn or bsn) else 0
        if an and bn:
            return QNAN, flags
        if an:
            return b, flags
        if bn:
            return a, flags
        if az and bz:
            return (0x80000000 if (op == OP_FMIN and (sa or sb)) or (op == OP_FMAX and (sa and sb)) else 0), flags
        a_lt_b = (sa > sb) if sa != sb else ((a & 0x7FFFFFFF) > (b & 0x7FFFFFFF) if sa else (a & 0x7FFFFFFF) < (b & 0x7FFFFFFF))
        pick_a = a_lt_b if op == OP_FMIN else not a_lt_b
        return (a if pick_a else b), flags
    if op in (OP_FEQ, OP_FLT, OP_FLE):
        sa, _, _, az, _, _, an, asn = unpack_f32(a)
        sb, _, _, bz, _, _, bn, bsn = unpack_f32(b)
        any_nan = an or bn
        if op == OP_FEQ:
            flags = FLAG_NV if (asn or bsn) else 0
            if any_nan:
                return 0, flags
            return (1 if (a == b or (az and bz)) else 0), flags
        flags = FLAG_NV if any_nan else 0
        if any_nan:
            return 0, flags
        both_z = az and bz
        a_lt_b = (sa > sb) if sa != sb else ((a & 0x7FFFFFFF) > (b & 0x7FFFFFFF) if sa else (a & 0x7FFFFFFF) < (b & 0x7FFFFFFF))
        if op == OP_FLT:
            return (1 if (not both_z and a_lt_b) else 0), flags
        return (1 if (a == b or both_z or a_lt_b) else 0), flags
    if op == OP_FCLASS:
        sa, _, _, az, asub, ai, an, asn = unpack_f32(a)
        if an:
            return (1 << 8) if asn else (1 << 9), 0
        if ai:
            return (1 << 0) if sa else (1 << 7), 0
        if az:
            return (1 << 3) if sa else (1 << 4), 0
        if asub:
            return (1 << 2) if sa else (1 << 5), 0
        return (1 << 1) if sa else (1 << 6), 0
    if op in (OP_FMVXW, OP_FMVWX):
        return a, 0
    if op in (OP_FCVTWS, OP_FCVTWUS):
        unsigned = op == OP_FCVTWUS
        max_pos = 0xFFFFFFFF if unsigned else 0x7FFFFFFF
        max_neg = 0 if unsigned else 0x80000000
        sa, _, _, az, _, ai, an, _ = unpack_f32(a)
        if an:
            return max_pos, FLAG_NV
        if ai:
            return (max_neg if sa else max_pos), FLAG_NV
        if az:
            return 0, 0
        ma, pa = f32_exact_mp(a)
        mag = abs(ma)
        if pa >= 0:
            q, inexact, cmp_h = mag << pa, False, -1
        else:
            sh = -pa
            den = 1 << sh
            q, r = divmod(mag, den)
            inexact = r != 0
            two_r = r << 1
            cmp_h = -1 if two_r < den else (0 if two_r == den else 1)
        inc = 1 if round_inc(sa, q & 1, cmp_h, inexact, rm) else 0
        mag_r = q + inc
        val = -mag_r if sa else mag_r
        if unsigned:
            if val < 0:
                return 0, FLAG_NV
            if val > 0xFFFFFFFF:
                return 0xFFFFFFFF, FLAG_NV
            return val & 0xFFFFFFFF, (FLAG_NX if inexact else 0)
        if val < -(1 << 31):
            return 0x80000000, FLAG_NV
        if val > 0x7FFFFFFF:
            return 0x7FFFFFFF, FLAG_NV
        return val & 0xFFFFFFFF, (FLAG_NX if inexact else 0)
    if op in (OP_FCVTSW, OP_FCVTSWU):
        if a == 0:
            return 0, 0
        if op == OP_FCVTSW and (a & 0x80000000):
            return round_rational_f32(1, (1 << 32) - a, 1, rm)
        return round_rational_f32(0, a, 1, rm)
    raise ValueError(f"Unknown FPU op {op}")


def encode_fp_insn(op: int, rm: int, rs1: int = 1, rs2: int = 2, rs3: int = 3, rd: int = 4) -> int:
    if op == OP_FADD:
        return (0x00 << 25) | (rs2 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x53
    if op == OP_FSUB:
        return (0x04 << 25) | (rs2 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x53
    if op == OP_FMUL:
        return (0x08 << 25) | (rs2 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x53
    if op == OP_FDIV:
        return (0x0C << 25) | (rs2 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x53
    if op == OP_FSQRT:
        return (0x2C << 25) | (0 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x53
    if op == OP_FMADD:
        return (rs3 << 27) | (0 << 25) | (rs2 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x43
    if op == OP_FMSUB:
        return (rs3 << 27) | (0 << 25) | (rs2 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x47
    if op == OP_FNMSUB:
        return (rs3 << 27) | (0 << 25) | (rs2 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x4B
    if op == OP_FNMADD:
        return (rs3 << 27) | (0 << 25) | (rs2 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x4F
    if op == OP_FSGNJ:
        return (0x10 << 25) | (rs2 << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x53
    if op == OP_FSGNJN:
        return (0x10 << 25) | (rs2 << 20) | (rs1 << 15) | (1 << 12) | (rd << 7) | 0x53
    if op == OP_FSGNJX:
        return (0x10 << 25) | (rs2 << 20) | (rs1 << 15) | (2 << 12) | (rd << 7) | 0x53
    if op == OP_FMIN:
        return (0x14 << 25) | (rs2 << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x53
    if op == OP_FMAX:
        return (0x14 << 25) | (rs2 << 20) | (rs1 << 15) | (1 << 12) | (rd << 7) | 0x53
    if op == OP_FLE:
        return (0x50 << 25) | (rs2 << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x53
    if op == OP_FLT:
        return (0x50 << 25) | (rs2 << 20) | (rs1 << 15) | (1 << 12) | (rd << 7) | 0x53
    if op == OP_FEQ:
        return (0x50 << 25) | (rs2 << 20) | (rs1 << 15) | (2 << 12) | (rd << 7) | 0x53
    if op == OP_FCLASS:
        return (0x70 << 25) | (0 << 20) | (rs1 << 15) | (1 << 12) | (rd << 7) | 0x53
    if op == OP_FMVXW:
        return (0x70 << 25) | (0 << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x53
    if op == OP_FMVWX:
        return (0x78 << 25) | (0 << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x53
    if op == OP_FCVTWS:
        return (0x60 << 25) | (0 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x53
    if op == OP_FCVTWUS:
        return (0x60 << 25) | (1 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x53
    if op == OP_FCVTSW:
        return (0x68 << 25) | (0 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x53
    if op == OP_FCVTSWU:
        return (0x68 << 25) | (1 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | 0x53
    raise ValueError(f"Unknown op {op}")


# ---------------------------------------------------------------------------
# Part A: DitDahE2FpuUnit Exhaustive/Corner + Seeded Random Vector Gate
# ---------------------------------------------------------------------------

SPECIAL_F32 = [
    0x00000000,  # +0.0
    0x80000000,  # -0.0
    0x00000001,  # +min subnormal (2^-149)
    0x80000001,  # -min subnormal
    0x007FFFFF,  # +max subnormal
    0x807FFFFF,  # -max subnormal
    0x00800000,  # +min normal (2^-126)
    0x80800000,  # -min normal
    0x00800001,  # +min normal + 1 ulp
    0x3E800000,  # +0.25
    0x3F000000,  # +0.5
    0xBF000000,  # -0.5
    0xBF666666,  # -0.9f
    0x3F7FFFFF,  # 1.0 - ulp
    0x3F800000,  # +1.0
    0x3F800001,  # 1.0 + ulp
    0xBF800000,  # -1.0
    0x3FC00000,  # +1.5
    0xBFC00000,  # -1.5
    0x40000000,  # +2.0
    0x40200000,  # +2.5
    0x40600000,  # +3.5
    0x4B000000,  # 2^23
    0x4B800000,  # 2^24
    0x4EFFFFFF,  # 2^31 - 128
    0x4F000000,  # 2^31
    0xCF000000,  # -2^31
    0xCF000001,  # -2^31 - 256
    0x4F7FFFFF,  # 2^32 - 256
    0x4F800000,  # 2^32
    0x7F7FFFFF,  # +max finite
    0xFF7FFFFF,  # -max finite
    0x7F800000,  # +Inf
    0xFF800000,  # -Inf
    0x7FC00000,  # canonical qNaN
    0xFFC12345,  # negative payload qNaN
    0x7F800001,  # +sNaN
    0xFFBFFFFF,  # -sNaN
]

SPECIAL_INT32 = [
    0, 1, 2, 3, 7, 15, 0x00FFFFFF, 0x01000000, 0x01000001, 0x01000002, 0x01000003,
    0x7FFFFF80, 0x7FFFFFC0, 0x7FFFFFFE, 0x7FFFFFFF,
    0x80000000, 0x80000001, 0x80000080, 0xFFFFFFFE, 0xFFFFFFFF,
    0xFEFFFFFF, 0xFF000000, 0xFF000001, 0x12345678, 0x9ABCDEF0,
]


def _rand_f32(rng: random.Random) -> int:
    kind = rng.randrange(10)
    if kind == 0:
        return rng.choice(SPECIAL_F32)
    if kind == 1:  # subnormals
        return (rng.getrandbits(1) << 31) | rng.randrange(1, 1 << 23)
    if kind == 2:  # near subnormal / min-normal boundary
        return (rng.getrandbits(1) << 31) | (rng.randrange(0, 4) << 23) | rng.getrandbits(23)
    if kind == 3:  # near overflow boundary
        return (rng.getrandbits(1) << 31) | (rng.randrange(251, 255) << 23) | rng.getrandbits(23)
    if kind == 4:  # moderate exponents for FMA/add/sub/cvt
        return (rng.getrandbits(1) << 31) | (rng.randrange(115, 162) << 23) | rng.getrandbits(23)
    return rng.getrandbits(32)


def build_unit_vectors() -> bytes:
    """Generate >= 60,000 corner + seeded random vectors packed for sim_fpu_unit."""
    rng = random.Random(SEED)
    buf = bytearray()
    pack = struct.Struct("<IIIIIIII").pack
    count = 0

    def emit(op: int, rm: int, a: int, b: int, c: int, *, use_dyn: bool = False) -> None:
        nonlocal count
        exp_data, exp_flags = oracle_fpu(op, rm, a, b, c)
        insn_rm = 7 if use_dyn else rm
        insn = encode_fp_insn(op, insn_rm)
        uses_int_a = 1 if op in (OP_FCVTSW, OP_FCVTSWU, OP_FMVWX) else 0
        buf.extend(pack(insn, rm, a & 0xFFFFFFFF, b & 0xFFFFFFFF, c & 0xFFFFFFFF, exp_data, exp_flags, uses_int_a))
        count += 1

    # 1. Targeted IEEE-754 / RISC-V corner vectors across all 5 rounding modes
    tininess_cases = [
        # Tininess-after-rounding sharp boundary:
        # 0x00ffffff * 0x3f000001 = (2 - 2^-23)*2^-126 * (0.5 + 2^-24) = (1 - 2^-25 - 2^-47)*2^-126
        (OP_FMUL, 0x00FFFFFF, 0x3F000001, 0),
        (OP_FMUL, 0x80FFFFFF, 0x3F000001, 0),
        # (2 - 2^-23)*2^-126 * (0.5 + 2^-25?) via 0x00fffffe * 0x3f000001 -> subnormal promotes to normal with UF=1 under RNE!
        (OP_FMUL, 0x00FFFFFE, 0x3F000001, 0),
        (OP_FMUL, 0x00800000, 0x3F7FFFFF, 0),  # 2^-126 * (1 - 2^-24)
        (OP_FMUL, 0x00800001, 0x3F7FFFFE, 0),
        (OP_FMUL, 0x007FFFFF, 0x3F800001, 0),
        (OP_FDIV, 0x007FFFFF, 0x3F7FFFFF, 0),
        (OP_FDIV, 0x00800000, 0x3F800001, 0),
        (OP_FMADD, 0x007FFFFF, 0x3F800000, 0x00000001),
        (OP_FMADD, 0x007FFFFF, 0x3F800000, 0x00000000),
        (OP_FMADD, 0x00800000, 0x3F7FFFFF, 0x00000001),
        (OP_FMADD, 0x00000001, 0x3F000000, 0x007FFFFF),
        # 0 * Inf + qNaN must raise NV=1
        (OP_FMADD, 0x00000000, 0x7F800000, 0x7FC00000),
        (OP_FMADD, 0x80000000, 0xFF800000, 0xFFC12345),
        (OP_FMSUB, 0x7F800000, 0x00000000, 0x7FC00000),
        (OP_FNMSUB, 0xFF800000, 0x80000000, 0x7FC00000),
        (OP_FNMADD, 0x00000000, 0xFF800000, 0x7FC00000),
        # ±Inf / ±0.0 -> DZ=0
        (OP_FDIV, 0x7F800000, 0x00000000, 0),
        (OP_FDIV, 0x7F800000, 0x80000000, 0),
        (OP_FDIV, 0xFF800000, 0x00000000, 0),
        (OP_FDIV, 0xFF800000, 0x80000000, 0),
        # Exact zero cancellation signs
        (OP_FADD, 0x3F800000, 0xBF800000, 0),
        (OP_FSUB, 0x3F800000, 0x3F800000, 0),
        (OP_FSUB, 0xBF800000, 0xBF800000, 0),
        (OP_FMADD, 0x3F800000, 0xBF800000, 0x3F800000),
        (OP_FMSUB, 0x3F800000, 0x3F800000, 0x3F800000),
        # sqrt(-0.0) = -0.0, sqrt(-x) = qNaN NV=1
        (OP_FSQRT, 0x80000000, 0, 0),
        (OP_FSQRT, 0x00000000, 0, 0),
        (OP_FSQRT, 0x80000001, 0, 0),
        (OP_FSQRT, 0xBF800000, 0, 0),
        (OP_FSQRT, 0xFF800000, 0, 0),
        # fcvt.w/wu.s negative-sub-1 & saturation edges
        (OP_FCVTWUS, 0xBF666666, 0, 0),  # -0.9f
        (OP_FCVTWUS, 0xBF000000, 0, 0),  # -0.5f
        (OP_FCVTWUS, 0xBEFFFFFE, 0, 0),  # -0.49999994f
        (OP_FCVTWUS, 0xBF000001, 0, 0),  # -0.50000006f
        (OP_FCVTWUS, 0xBF800000, 0, 0),  # -1.0f
        (OP_FCVTWS, 0xBF666666, 0, 0),
        (OP_FCVTWS, 0xBF800000, 0, 0),
    ]
    for op, a, b, c in tininess_cases:
        for rm in ALL_RM:
            emit(op, rm, a, b, c, use_dyn=False)
            emit(op, rm, a, b, c, use_dyn=True)

    # 2. Exhaustive Cartesian products on SPECIAL_F32 for binary/unary ops
    core_special = SPECIAL_F32[:18] + SPECIAL_F32[29:]  # 27 rich corner values
    for a in SPECIAL_F32:
        emit(OP_FCLASS, 0, a, 0, 0)
        emit(OP_FMVXW, 0, a, 0, 0)
        emit(OP_FMVWX, 0, a, 0, 0)
        for rm in ALL_RM:
            emit(OP_FSQRT, rm, a, 0, 0)
            emit(OP_FCVTWS, rm, a, 0, 0)
            emit(OP_FCVTWUS, rm, a, 0, 0)

    for a in SPECIAL_INT32:
        for rm in ALL_RM:
            emit(OP_FCVTSW, rm, a, 0, 0)
            emit(OP_FCVTSWU, rm, a, 0, 0)

    for op in (OP_FSGNJ, OP_FSGNJN, OP_FSGNJX, OP_FMIN, OP_FMAX, OP_FEQ, OP_FLT, OP_FLE):
        for a in core_special:
            for b in core_special:
                emit(op, 0, a, b, 0)

    small_special = [
        0x00000000, 0x80000000, 0x00000001, 0x807FFFFF, 0x00800000,
        0x3F800000, 0xBF800000, 0x3FC00000, 0x7F7FFFFF, 0x7F800000,
        0xFF800000, 0x7FC00000, 0x7F800001,
    ]
    for op in (OP_FADD, OP_FSUB, OP_FMUL, OP_FDIV):
        for a in small_special:
            for b in small_special:
                for rm in ALL_RM:
                    emit(op, rm, a, b, 0)

    fma_special = [
        0x00000000, 0x80000000, 0x00000001, 0x00800000, 0x3F800000,
        0xBF800000, 0x7F7FFFFF, 0x7F800000, 0x7FC00000, 0x7F800001,
    ]
    for op in (OP_FMADD, OP_FMSUB, OP_FNMSUB, OP_FNMADD):
        for a in fma_special:
            for b in fma_special:
                for c in fma_special:
                    emit(op, (a + b + c) % 5, a, b, c)

    # 3. Deterministic seeded random vectors covering all 24 compute ops + near-cancellation FMA
    op_weights = [
        (OP_FADD, 4500), (OP_FSUB, 4500), (OP_FMUL, 4500), (OP_FDIV, 4500), (OP_FSQRT, 3500),
        (OP_FMADD, 5000), (OP_FMSUB, 3000), (OP_FNMSUB, 3000), (OP_FNMADD, 3000),
        (OP_FSGNJ, 600), (OP_FSGNJN, 600), (OP_FSGNJX, 600),
        (OP_FMIN, 1200), (OP_FMAX, 1200),
        (OP_FEQ, 1000), (OP_FLT, 1000), (OP_FLE, 1000),
        (OP_FCLASS, 600), (OP_FMVXW, 400), (OP_FMVWX, 400),
        (OP_FCVTWS, 3000), (OP_FCVTWUS, 3000), (OP_FCVTSW, 2000), (OP_FCVTSWU, 2000),
    ]
    for op, n in op_weights:
        for i in range(n):
            rm = rng.randrange(5)
            use_dyn = (i & 7) == 0
            if op in (OP_FCVTSW, OP_FCVTSWU):
                a = rng.getrandbits(32)
                b, c = 0, 0
            elif op in (OP_FMADD, OP_FMSUB, OP_FNMSUB, OP_FNMADD) and (i % 4 == 0):
                # Near-cancellation FMA: c ≈ ±a*b within ±few ULPs
                a = (rng.getrandbits(1) << 31) | (rng.randrange(110, 145) << 23) | rng.getrandbits(23)
                b = (rng.getrandbits(1) << 31) | (rng.randrange(110, 145) << 23) | rng.getrandbits(23)
                prod_approx, _ = oracle_fpu(OP_FMUL, 0, a, b, 0)
                flip_c = 0x80000000 if (op in (OP_FMADD, OP_FNMADD)) else 0
                c = (prod_approx ^ flip_c) + rng.randint(-4, 4)
            elif op in (OP_FADD, OP_FSUB) and (i % 4 == 0):
                a = (rng.getrandbits(1) << 31) | (rng.randrange(1, 250) << 23) | rng.getrandbits(23)
                b = (a ^ (0x80000000 if op == OP_FADD else 0)) + rng.randint(-8, 8)
                c = 0
            else:
                a = _rand_f32(rng)
                b = _rand_f32(rng)
                c = _rand_f32(rng)
            emit(op, rm, a, b, c, use_dyn=use_dyn)

    return bytes(buf), count


FPU_UNIT_CPP = r"""
#include "VDitDahE2FpuUnit.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

struct Vec {
  uint32_t insn, frm, a, b, c, exp_data, exp_flags, uses_int_a;
};

static inline void tick(VDitDahE2FpuUnit &dut) {
  dut.clock = 0; dut.eval();
  dut.clock = 1; dut.eval();
}

static void write_freg(VDitDahE2FpuUnit &dut, uint8_t rd, uint32_t val, bool as_load = false) {
  dut.commitWrite = 1;
  dut.mRd = rd;
  dut.mFpLoad = as_load ? 1 : 0;
  dut.mValue = as_load ? 0u : val;
  dut.loadValue = as_load ? val : 0u;
  dut.canStart = 0;
  dut.advance = 0;
  tick(dut);
  dut.commitWrite = 0;
}

static bool run_directed_unit_checks(VDitDahE2FpuUnit &dut) {
  // 1. FLW / FSW decode + full 32-register file including f0 non-zero!
  for (uint8_t r = 0; r < 32; r++) {
    uint32_t pattern = 0x3F800000u ^ (uint32_t(r) * 0x01010101u) ^ 0xA55A0000u;
    write_freg(dut, r, pattern, true);
  }
  dut.fpEnabled = 1;
  dut.frm = 0;
  dut.mValid = 0; dut.mTrap = 0; dut.mFpWrites = 0; dut.mFpLoad = 0; dut.returnedLoad = 0;
  for (uint8_t r = 0; r < 32; r++) {
    uint32_t expected = 0x3F800000u ^ (uint32_t(r) * 0x01010101u) ^ 0xA55A0000u;
    // FSW f[r], 0(x2)
    dut.decoded = (uint32_t(r) << 20) | (2u << 15) | (2u << 12) | 0x27u;
    dut.eval();
    if (!dut.isFsw || !dut.fpLegal || dut.fpWritesRd || !dut.fpUsesIntRs1 || dut.fpStoreData != expected) {
      fprintf(stderr, "FAIL directed fsw reg f%u got=%08x exp=%08x\n", r, dut.fpStoreData, expected);
      return false;
    }
    // FLW f[r], 0(x2)
    dut.decoded = (2u << 15) | (2u << 12) | (uint32_t(r) << 7) | 0x07u;
    dut.eval();
    if (!dut.isFlw || !dut.fpLegal || !dut.fpWritesRd || !dut.fpUsesIntRs1) {
      fprintf(stderr, "FAIL directed flw decode f%u\n", r);
      return false;
    }
  }
  // 2. fpLoadUse hazard & M->X forwarding check (including f0!)
  dut.decoded = (0x00u << 25) | (0u << 20) | (0u << 15) | (0u << 12) | (4u << 7) | 0x53u; // fadd.s f4, f0, f0
  dut.mValid = 1; dut.mTrap = 0; dut.mRd = 0; dut.mFpWrites = 1; dut.mFpLoad = 1; dut.returnedLoad = 0;
  dut.eval();
  if (!dut.fpLoadUse) { fprintf(stderr, "FAIL directed fpLoadUse on f0 not asserted\n"); return false; }
  dut.returnedLoad = 1; dut.loadValue = 0x40000000u;
  dut.eval();
  if (dut.fpLoadUse) { fprintf(stderr, "FAIL directed fpLoadUse did not clear on returnedLoad\n"); return false; }
  dut.mValid = 0; dut.mFpWrites = 0; dut.mFpLoad = 0; dut.returnedLoad = 0;

  // 3. fpEnabled == 0 rejects FLW, FSW, FADD, FMADD, FMV, FCLASS
  dut.fpEnabled = 0;
  const uint32_t gated_insns[6] = {
    0x00012087u, // flw f1, 0(x2)
    0x00112027u, // fsw f1, 0(x2)
    0x002081D3u, // fadd.s f3, f1, f2, rne
    0x182081C3u, // fmadd.s f3, f1, f2, f3, rne
    0xE0008153u, // fmv.x.w x2, f1
    0xE0009153u, // fclass.s x2, f1
  };
  for (uint32_t insn : gated_insns) {
    dut.decoded = insn;
    dut.eval();
    if (dut.fpLegal) { fprintf(stderr, "FAIL fpEnabled=0 accepted insn=%08x\n", insn); return false; }
  }

  // 4. Illegal rm=5/6 and rm=7 with frm=5/6/7
  dut.fpEnabled = 1;
  for (uint32_t bad_rm : {5u, 6u}) {
    dut.decoded = (bad_rm << 12) | (2u << 20) | (1u << 15) | (4u << 7) | 0x53u;
    dut.frm = 0;
    dut.eval();
    if (dut.fpLegal) { fprintf(stderr, "FAIL illegal static rm=%u accepted\n", bad_rm); return false; }
  }
  for (uint32_t bad_frm : {5u, 6u, 7u}) {
    dut.decoded = (7u << 12) | (2u << 20) | (1u << 15) | (4u << 7) | 0x53u;
    dut.frm = bad_frm;
    dut.eval();
    if (dut.fpLegal) { fprintf(stderr, "FAIL illegal dynamic frm=%u accepted\n", bad_frm); return false; }
  }

  // 5. Mid-flight cancel on fdiv.s leaves zero stale state
  write_freg(dut, 1, 0x3F800000u); // 1.0
  write_freg(dut, 2, 0x40400000u); // 3.0
  dut.frm = 0;
  dut.decoded = (0x0Cu << 25) | (2u << 20) | (1u << 15) | (0u << 12) | (4u << 7) | 0x53u;
  dut.canStart = 1;
  tick(dut);
  dut.canStart = 0;
  for (int k = 0; k < 10; k++) tick(dut);
  dut.cancel = 1;
  tick(dut);
  dut.cancel = 0;
  dut.eval();
  if (dut.fpuReady) { fprintf(stderr, "FAIL fpuReady still high after cancel\n"); return false; }
  return true;
}

int main(int argc, char **argv) {
  if (argc != 2) { fprintf(stderr, "usage: sim_fpu_unit vectors.bin\n"); return 2; }
  FILE *f = fopen(argv[1], "rb");
  if (!f) { perror("fopen"); return 2; }
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  size_t n = size_t(sz) / sizeof(Vec);
  std::vector<Vec> vecs(n);
  if (fread(vecs.data(), sizeof(Vec), n, f) != n) { fprintf(stderr, "short read\n"); return 2; }
  fclose(f);

  VDitDahE2FpuUnit dut;
  dut.reset = 1; dut.cancel = 0; dut.decoded = 0; dut.intRs1Data = 0;
  dut.fpEnabled = 1; dut.frm = 0; dut.canStart = 0; dut.advance = 0;
  dut.mValid = 0; dut.mTrap = 0; dut.mRd = 0; dut.mFpWrites = 0; dut.mFpLoad = 0;
  dut.mValue = 0; dut.loadValue = 0; dut.returnedLoad = 0; dut.commitWrite = 0;
  for (int i = 0; i < 4; i++) tick(dut);
  dut.reset = 0;

  if (!run_directed_unit_checks(dut)) return 3;

  uint32_t cur_a = 0xFFFFFFFFu, cur_b = 0xFFFFFFFFu, cur_c = 0xFFFFFFFFu;
  bool loaded_a = false, loaded_b = false, loaded_c = false;
  uint64_t total_cycles = 0;

  for (size_t i = 0; i < n; i++) {
    const Vec &v = vecs[i];
    if (!v.uses_int_a && (!loaded_a || cur_a != v.a)) {
      write_freg(dut, 1, v.a); cur_a = v.a; loaded_a = true;
    }
    if (!loaded_b || cur_b != v.b) {
      write_freg(dut, 2, v.b); cur_b = v.b; loaded_b = true;
    }
    if (!loaded_c || cur_c != v.c) {
      write_freg(dut, 3, v.c); cur_c = v.c; loaded_c = true;
    }
    dut.fpEnabled = 1;
    dut.frm = v.frm;
    dut.decoded = v.insn;
    dut.intRs1Data = v.uses_int_a ? v.a : 0u;
    dut.canStart = 1;
    dut.advance = 0;
    dut.eval();
    if (!dut.fpLegal || !dut.isFpuExec) {
      fprintf(stderr, "FAIL vec[%zu] insn=%08x frm=%u not legal/exec\n", i, v.insn, v.frm);
      return 4;
    }
    tick(dut);
    total_cycles++;
    dut.canStart = 0;
    int wait = 0;
    while (!dut.fpuReady && wait < 40) {
      tick(dut);
      total_cycles++;
      wait++;
    }
    if (!dut.fpuReady) {
      fprintf(stderr, "FAIL vec[%zu] timeout insn=%08x\n", i, v.insn);
      return 5;
    }
    uint32_t got_d = dut.fpuValue;
    uint32_t got_f = dut.fpuFlags;
    if (got_d != v.exp_data || got_f != v.exp_flags) {
      fprintf(stderr,
              "MISMATCH vec[%zu] insn=%08x frm=%u a=%08x b=%08x c=%08x: "
              "got=(%08x, flags=%02x) exp=(%08x, flags=%02x)\n",
              i, v.insn, v.frm, v.a, v.b, v.c, got_d, got_f, v.exp_data, v.exp_flags);
      return 1;
    }
    dut.advance = 1;
    tick(dut);
    total_cycles++;
    dut.advance = 0;
  }
  printf("PASS fpu_unit vectors=%zu cycles=%llu\n", n, (unsigned long long)total_cycles);
  return 0;
}
"""


# ---------------------------------------------------------------------------
# Part B: Full-Core RV32IMFC Verilator vs Spike Bit-for-Bit Differential Gate
# ---------------------------------------------------------------------------

CORE_LINKER_SCRIPT = """ENTRY(_start)
MEMORY {
  RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 0x00040000
}
SECTIONS {
  .text : { *(.text.init) *(.text*) } > RAM
  .rodata : ALIGN(16) { *(.rodata*) } > RAM
  .data : ALIGN(16) { *(.data*) } > RAM
  .bss : ALIGN(16) { *(.bss*) } > RAM
  .tohost : ALIGN(64) { tohost = .; . += 4; fromhost = .; . += 4; } > RAM
  .signature : ALIGN(16) { begin_signature = .; . += 0x1000; end_signature = .; } > RAM
  _stack_top = ORIGIN(RAM) + LENGTH(RAM) - 16;
}
"""

DIFF_RV32IMFC_ASM = r"""
.section .text.init
.option norvc
.globl _start
_start:
  la sp, _stack_top
  la s0, begin_signature
  la t0, trap_handler
  csrw mtvec, t0
  la s1, scratch_buf

  # Record misa (bit 5 = F)
  csrr t0, misa
  sw t0, 0(s0); addi s0, s0, 4

  # -----------------------------------------------------------------------
  # 1. mstatus.FS == Off (0): EVERY FP op, FLW/FSW, RV32FC, FMV, FCLASS, FP-CSR traps mcause=2
  # -----------------------------------------------------------------------
  li t0, 0x6000
  csrc mstatus, t0
  csrr t1, mstatus
  sw t1, 0(s0); addi s0, s0, 4

  fadd.s f1, f2, f3
  fmadd.s f1, f2, f3, f4
  fdiv.s f1, f2, f3
  fsqrt.s f1, f2
  fsgnj.s f1, f2, f3
  fmin.s f1, f2, f3
  feq.s t0, f2, f3
  fcvt.w.s t0, f2, rne
  fcvt.s.w f1, t0, rne
  flw f1, 0(s1)
  fsw f1, 0(s1)
  fmv.x.w t0, f1
  fmv.w.x f1, t0
  fclass.s t0, f1
  csrr t0, fflags
  csrw fflags, zero
  csrr t0, frm
  csrw frm, zero
  csrr t0, fcsr
  csrw fcsr, zero
.option rvc
  c.flw f8, 0(s1)
  c.fsw f8, 0(s1)
  c.flwsp f0, 0(sp)
  c.flwsp f5, 0(sp)
  c.fswsp f5, 0(sp)
.option norvc

  # -----------------------------------------------------------------------
  # 2. Enable FP (FS = Initial = 1), exercise ALL 26 RV32F ops + ALL 4 RV32FC ops
  # -----------------------------------------------------------------------
  li t0, 0x2000
  csrs mstatus, t0
  csrw fcsr, zero

  # Populate scratch_buf with test floats
  li t0, 0x3FC00000        # 1.5
  li t1, 0x40200000        # 2.5
  li t2, 0xBF400000        # -0.75
  li t3, 0x40400000        # 3.0
  sw t0, 0(s1)
  sw t1, 4(s1)
  sw t2, 8(s1)
  sw t3, 12(s1)

  # FLW / FSW + f0 writeback & M->X forwarding + fpLoadUse hazards
  flw f0, 0(s1)            # load into f0 (must NOT be hardwired zero!)
  fadd.s f1, f0, f0        # immediate rs1+rs2 fpLoadUse on f0 -> 3.0
  flw f2, 4(s1)            # 2.5
  fadd.s f3, f1, f2        # immediate rs2 fpLoadUse -> 5.5
  flw f4, 8(s1)            # -0.75
  fmadd.s f5, f0, f2, f4   # immediate rs3 fpLoadUse -> 1.5*2.5 - 0.75 = 3.0
  flw f6, 12(s1)           # 3.0
  fsw f6, 16(s1)           # immediate store-data fpLoadUse
  lw t4, 16(s1)
  fmv.x.w t0, f0
  fmv.x.w t1, f1
  fmv.x.w t2, f3
  fmv.x.w t3, f5
  sw t0, 0(s0); sw t1, 4(s0); sw t2, 8(s0); sw t3, 12(s0); sw t4, 16(s0)
  addi s0, s0, 20

  # M->X compute forwarding on f0 (non-load producer -> immediate consumer)
  li t0, 0x40800000        # 4.0
  fmv.w.x f0, t0
  fadd.s f7, f0, f0        # 8.0
  fmadd.s f8, f0, f7, f0   # 4*8 + 4 = 36.0
  fsw f0, 20(s1)
  lw t1, 20(s1)
  fmv.x.w t2, f7
  fmv.x.w t3, f8
  sw t1, 0(s0); sw t2, 4(s0); sw t3, 8(s0)
  addi s0, s0, 12

  # All 4 RV32FC compressed ops: c.flw, c.fsw, c.flwsp (f0 AND non-zero), c.fswsp
  addi sp, sp, -32
  li t0, 0x41200000        # 10.0
  li t1, 0xC1400000        # -12.0
  fmv.w.x f9, t0
  fmv.w.x f0, t1
.option rvc
  c.fsw f9, 4(s1)
  c.flw f10, 4(s1)
  c.fswsp f0, 8(sp)
  c.flwsp f0, 8(sp)
  c.fswsp f9, 12(sp)
  c.flwsp f17, 12(sp)
.option norvc
  addi sp, sp, 32
  fmv.x.w t0, f10
  fmv.x.w t1, f0
  fmv.x.w t2, f17
  sw t0, 0(s0); sw t1, 4(s0); sw t2, 8(s0)
  addi s0, s0, 12

  # All arithmetic/sign/min/max/cmp/cvt/class ops + fflags
  csrw fflags, zero
  li a0, 0x3F800000        # 1.0
  li a1, 0x40400000        # 3.0
  li a2, 0xBF800000        # -1.0
  fmv.w.x f1, a0
  fmv.w.x f2, a1
  fmv.w.x f3, a2
  fadd.s f10, f1, f2       # 4.0
  fsub.s f11, f1, f2       # -2.0
  fmul.s f12, f2, f3       # -3.0
  fdiv.s f13, f1, f2       # 1/3 (NX=1)
  fsqrt.s f14, f2          # sqrt(3) (NX=1)
  fmadd.s f15, f1, f2, f3  # 1*3 - 1 = 2.0
  fmsub.s f16, f2, f2, f1  # 3*3 - 1 = 8.0
  fnmsub.s f17, f2, f2, f1 # -(3*3) + 1 = -8.0
  fnmadd.s f18, f2, f2, f1 # -(3*3) - 1 = -10.0
  csrr t5, fflags
  fmv.x.w t0, f10; sw t0, 0(s0)
  fmv.x.w t0, f11; sw t0, 4(s0)
  fmv.x.w t0, f12; sw t0, 8(s0)
  fmv.x.w t0, f13; sw t0, 12(s0)
  fmv.x.w t0, f14; sw t0, 16(s0)
  fmv.x.w t0, f15; sw t0, 20(s0)
  fmv.x.w t0, f16; sw t0, 24(s0)
  fmv.x.w t0, f17; sw t0, 28(s0)
  fmv.x.w t0, f18; sw t0, 32(s0)
  sw t5, 36(s0)
  addi s0, s0, 40

  # Sign injection, min/max (-0/+0/qNaN/sNaN), comparisons, fclass
  csrw fflags, zero
  li t0, 0x00000000        # +0.0
  li t1, 0x80000000        # -0.0
  li t2, 0x7FC00000        # qNaN
  li t3, 0x7F800001        # sNaN
  fmv.w.x f20, t0
  fmv.w.x f21, t1
  fmv.w.x f22, t2
  fmv.w.x f23, t3
  fsgnj.s  f24, f1, f3
  fsgnjn.s f25, f1, f3
  fsgnjx.s f26, f3, f3
  fmin.s   f27, f20, f21   # -0.0
  fmax.s   f28, f20, f21   # +0.0
  fmin.s   f29, f22, f1    # 1.0 (no NV)
  fmax.s   f30, f23, f1    # 1.0 (NV=1)
  csrr t5, fflags
  fmv.x.w t4, f24; sw t4, 0(s0)
  fmv.x.w t4, f25; sw t4, 4(s0)
  fmv.x.w t4, f26; sw t4, 8(s0)
  fmv.x.w t4, f27; sw t4, 12(s0)
  fmv.x.w t4, f28; sw t4, 16(s0)
  fmv.x.w t4, f29; sw t4, 20(s0)
  fmv.x.w t4, f30; sw t4, 24(s0)
  sw t5, 28(s0)
  addi s0, s0, 32

  csrw fflags, zero
  feq.s t0, f20, f21       # 1 (-0 == +0)
  flt.s t1, f21, f20       # 0
  fle.s t2, f20, f21       # 1
  feq.s t3, f22, f1        # 0 (no NV)
  csrr t4, fflags
  flt.s t5, f22, f1        # 0 (NV=1)
  csrr t6, fflags
  sw t0, 0(s0); sw t1, 4(s0); sw t2, 8(s0); sw t3, 12(s0)
  sw t4, 16(s0); sw t5, 20(s0); sw t6, 24(s0)
  addi s0, s0, 28

  # fclass across all 10 classes
  li t0, 0xFF800000; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 0(s0)
  li t0, 0xBF800000; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 4(s0)
  li t0, 0x80000001; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 8(s0)
  li t0, 0x80000000; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 12(s0)
  li t0, 0x00000000; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 16(s0)
  li t0, 0x00000001; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 20(s0)
  li t0, 0x3F800000; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 24(s0)
  li t0, 0x7F800000; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 28(s0)
  li t0, 0x7F800001; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 32(s0)
  li t0, 0x7FC00000; fmv.w.x f1, t0; fclass.s t1, f1; sw t1, 36(s0)
  addi s0, s0, 40

  # Conversions (signed/unsigned both directions) + static & dynamic rounding modes
  li t0, 0xBF666666        # -0.9f
  fmv.w.x f1, t0
  csrw fflags, zero; fcvt.wu.s t1, f1, rtz; csrr t2, fflags  # 0, NX=1, NV=0
  sw t1, 0(s0); sw t2, 4(s0)
  csrw fflags, zero; fcvt.wu.s t1, f1, rne; csrr t2, fflags  # 0, NV=1
  sw t1, 8(s0); sw t2, 12(s0)
  li t0, 0xBF800000        # -1.0f
  fmv.w.x f1, t0
  csrw fflags, zero; fcvt.wu.s t1, f1, rtz; csrr t2, fflags  # 0, NV=1
  sw t1, 16(s0); sw t2, 20(s0)
  li t0, -123456789
  csrw fflags, zero; fcvt.s.w f2, t0, rne; fmv.x.w t1, f2; csrr t2, fflags
  sw t1, 24(s0); sw t2, 28(s0)
  li t0, 0xFFFFFFF5
  csrw fflags, zero; fcvt.s.wu f2, t0, rdn; fmv.x.w t1, f2; csrr t2, fflags
  sw t1, 32(s0); sw t2, 36(s0)
  addi s0, s0, 40

  # Dynamic rm=7 with frm=0..4 on fcvt.w.s(-1.5)
  li t0, 0xBFC00000        # -1.5
  fmv.w.x f1, t0
  li t3, 0
dyn_rm_loop:
  csrw frm, t3
  csrw fflags, zero
  fcvt.w.s t1, f1, dyn
  csrr t2, fflags
  sw t1, 0(s0); sw t2, 4(s0); addi s0, s0, 8
  addi t3, t3, 1
  li t4, 5
  blt t3, t4, dyn_rm_loop

  # Illegal static rm=5, 6 and illegal dynamic frm=5, 6, 7 traps (mcause=2)
  csrw frm, zero
  .word 0x0020D1D3         # fadd.s f3, f1, f2, rm=5 (illegal)
  .word 0x0020E1D3         # fadd.s f3, f1, f2, rm=6 (illegal)
  li t3, 5
bad_frm_loop:
  csrw frm, t3
  fadd.s f3, f1, f2, dyn   # traps mcause=2
  fmadd.s f3, f1, f2, f3, dyn # traps mcause=2
  # Non-rm ops MUST still succeed with frm=5/6/7:
  fsgnj.s f4, f1, f2
  fmv.x.w t1, f4
  sw t1, 0(s0); addi s0, s0, 4
  addi t3, t3, 1
  li t4, 8
  blt t3, t4, bad_frm_loop
  csrw frm, zero

  # -----------------------------------------------------------------------
  # 3. mstatus.FS Clean (2) -> Dirty (3) & SD (bit 31) accuracy
  # -----------------------------------------------------------------------
  .macro SET_FS_CLEAN
    li t0, 0x6000
    csrc mstatus, t0
    li t0, 0x4000
    csrs mstatus, t0
  .endm
  .macro REC_FS
    csrr t0, mstatus
    sw t0, 0(s0)
    addi s0, s0, 4
  .endm

  li t0, 0x42280000        # 42.0f (exact int)
  fmv.w.x f1, t0
  li t0, 0x3FC00000        # 1.5f (inexact int)
  fmv.w.x f2, t0
  li t0, 0x7F800001        # sNaN
  fmv.w.x f3, t0
  li t0, 0x7FC00000        # qNaN
  fmv.w.x f4, t0
  csrw fflags, zero

  # Ops that MUST keep FS == Clean (SD=0)
  SET_FS_CLEAN; fsw f1, 0(s1);             REC_FS
  SET_FS_CLEAN; fmv.x.w t1, f1;            REC_FS
  SET_FS_CLEAN; fclass.s t1, f1;           REC_FS
  SET_FS_CLEAN; feq.s t1, f1, f2;          REC_FS
  SET_FS_CLEAN; flt.s t1, f2, f1;          REC_FS
  SET_FS_CLEAN; fle.s t1, f2, f1;          REC_FS
  SET_FS_CLEAN; feq.s t1, f4, f1;          REC_FS  # qNaN feq -> flags=0
  SET_FS_CLEAN; fcvt.w.s t1, f1, rne;      REC_FS  # exact 42.0 -> flags=0
  SET_FS_CLEAN; csrr t1, fflags;           REC_FS
  SET_FS_CLEAN; csrr t1, frm;              REC_FS
  SET_FS_CLEAN; csrr t1, fcsr;             REC_FS
  SET_FS_CLEAN
.option rvc
  c.fsw f8, 0(s1)
.option norvc
  REC_FS

  # Ops that MUST transition FS == Clean -> Dirty (SD=1)
  SET_FS_CLEAN; flw f5, 0(s1);             REC_FS
  SET_FS_CLEAN; fadd.s f5, f1, f2;         REC_FS
  SET_FS_CLEAN; fmv.w.x f5, t1;            REC_FS
  SET_FS_CLEAN; feq.s t1, f3, f1;          REC_FS  # sNaN sets NV -> Dirty
  SET_FS_CLEAN; flt.s t1, f4, f1;          REC_FS  # qNaN flt sets NV -> Dirty
  SET_FS_CLEAN; fcvt.w.s t1, f2, rne;      REC_FS  # 1.5 sets NX -> Dirty
  SET_FS_CLEAN; csrw fflags, zero;         REC_FS
  SET_FS_CLEAN; csrw frm, zero;            REC_FS
  SET_FS_CLEAN; csrw fcsr, zero;           REC_FS
  SET_FS_CLEAN
.option rvc
  c.flw f8, 0(s1)
.option norvc
  REC_FS

  # -----------------------------------------------------------------------
  # 4. FLW / FSW misaligned & bus access faults (dst reg & memory untouched)
  # -----------------------------------------------------------------------
  li t0, 0xCAFE1234
  fmv.w.x f10, t0
  fmv.w.x f11, t0
  addi t2, s1, 2
  flw f10, 0(t2)           # mcause=4, mtval=s1+2
  fsw f10, 0(t2)           # mcause=6, mtval=s1+2
  li t2, 0x90000000
  flw f11, 0(t2)           # mcause=5, mtval=0x90000000
  fsw f11, 0(t2)           # mcause=7, mtval=0x90000000
  fmv.x.w t0, f10
  fmv.x.w t1, f11
  sw t0, 0(s0); sw t1, 4(s0); addi s0, s0, 8

  # -----------------------------------------------------------------------
  # 5. Realistic DSP / FOC kernel: 8-tap dot product, 2nd-order biquad, Clarke-Park
  # -----------------------------------------------------------------------
  csrw fcsr, zero
  la t0, dsp_vec_a
  la t1, dsp_vec_b
  li t2, 8
  fmv.w.x f0, zero         # acc = 0.0
dot_loop:
  flw f1, 0(t0)
  flw f2, 0(t1)
  fmadd.s f0, f1, f2, f0
  addi t0, t0, 4
  addi t1, t1, 4
  addi t2, t2, -1
  bnez t2, dot_loop
  fmv.x.w t3, f0
  csrr t4, fflags
  sw t3, 0(s0); sw t4, 4(s0); addi s0, s0, 8

  # 2nd-order IIR biquad: y[n] = b0*x[n] + b1*x[n-1] + b2*x[n-2] - a1*y[n-1] - a2*y[n-2]
  csrw fflags, zero
  la t0, biquad_coeff
  flw f10, 0(t0)           # b0
  flw f11, 4(t0)           # b1
  flw f12, 8(t0)           # b2
  flw f13, 12(t0)          # a1
  flw f14, 16(t0)          # a2
  fmv.w.x f15, zero        # x1
  fmv.w.x f16, zero        # x2
  fmv.w.x f17, zero        # y1
  fmv.w.x f18, zero        # y2
  la t1, dsp_vec_a
  li t2, 8
biquad_loop:
  flw f19, 0(t1)           # x0
  fmul.s  f20, f10, f19
  fmadd.s f20, f11, f15, f20
  fmadd.s f20, f12, f16, f20
  fnmsub.s f20, f13, f17, f20   # -(a1*y1) + acc
  fnmsub.s f20, f14, f18, f20   # -(a2*y2) + acc
  fmv.s f16, f15
  fmv.s f15, f19
  fmv.s f18, f17
  fmv.s f17, f20
  fmv.x.w t3, f20
  sw t3, 0(s0); addi s0, s0, 4
  addi t1, t1, 4
  addi t2, t2, -1
  bnez t2, biquad_loop
  csrr t4, fflags
  sw t4, 0(s0); addi s0, s0, 4

  # Clarke-Park FOC transform:
  # Ia=0.8660254, Ib=-0.5, cos=0.8, sin=0.6, inv_sqrt3=1/sqrt(3)
  csrw fflags, zero
  la t0, foc_data
  flw f1, 0(t0)            # Ia
  flw f2, 4(t0)            # Ib
  flw f3, 8(t0)            # cos_theta
  flw f4, 12(t0)           # sin_theta
  flw f5, 16(t0)           # 2.0
  flw f6, 20(t0)           # 3.0
  fsqrt.s f7, f6           # sqrt(3)
  fmv.s   f8, f1           # I_alpha = Ia
  fmadd.s f9, f5, f2, f1   # Ia + 2*Ib
  fdiv.s  f9, f9, f7       # I_beta = (Ia + 2*Ib) / sqrt(3)
  fmul.s  f10, f8, f3
  fmadd.s f10, f9, f4, f10 # Id = I_alpha*cos + I_beta*sin
  fmul.s  f11, f9, f3
  fnmsub.s f11, f8, f4, f11 # Iq = -I_alpha*sin + I_beta*cos
  fmul.s  f12, f10, f10
  fmadd.s f12, f11, f11, f12
  fsqrt.s f12, f12         # |I| = sqrt(Id^2 + Iq^2)
  csrr t4, fflags
  fmv.x.w t1, f8;  sw t1, 0(s0)
  fmv.x.w t1, f9;  sw t1, 4(s0)
  fmv.x.w t1, f10; sw t1, 8(s0)
  fmv.x.w t1, f11; sw t1, 12(s0)
  fmv.x.w t1, f12; sw t1, 16(s0)
  sw t4, 20(s0)
  addi s0, s0, 24

  # Record final signature cursor
  sw s0, 0(s0)

  # Signal HTIF completion to Spike and Verilator
  la t0, tohost
  li t1, 1
  sw t1, 0(t0)
done_spin:
  j done_spin

.align 2
trap_handler:
  csrr t4, mcause
  csrr t5, mepc
  csrr t6, mtval
  sw t4, 0(s0)
  sw t5, 4(s0)
  # Only record mtval for load/store misaligned/access faults (mcause 4,5,6,7)
  # because mtval for illegal instructions is implementation-defined in RV32 (0 vs raw insn).
  li a7, 2
  beq t4, a7, 1f
  sw t6, 8(s0)
  j 2f
1:
  sw zero, 8(s0)
2:
  addi s0, s0, 12
  # Advance mepc by 2 if compressed (bits[1:0] != 3), else 4
  lhu a6, 0(t5)
  andi a6, a6, 3
  li a7, 3
  beq a6, a7, 3f
  addi t5, t5, 2
  j 4f
3:
  addi t5, t5, 4
4:
  csrw mepc, t5
  mret

.section .rodata
.align 4
dsp_vec_a:
  .word 0x3F800000, 0xBFC00000, 0x40100000, 0xBE800000
  .word 0x40555555, 0xBF99999A, 0x3E4CCCCD, 0xC0880000
dsp_vec_b:
  .word 0x3F000000, 0x3FA00000, 0xBF400000, 0x40400000
  .word 0xBE2AAAAB, 0x3F666666, 0x40A00000, 0x3DCCCCCD
biquad_coeff:
  .word 0x3E800000, 0x3F000000, 0x3E800000, 0xBECCCCCD, 0x3E19999A
foc_data:
  .word 0x3F5DB3D7, 0xBF000000, 0x3F4CCCCD, 0x3F19999A, 0x40000000, 0x40400000

.section .data
.align 4
scratch_buf:
  .space 64
"""

DIFF_UMODE_ASM = r"""
.section .text.init
.option norvc
.globl _start
_start:
  la sp, _stack_top
  la s0, begin_signature
  la t0, trap_handler
  csrw mtvec, t0

  # PMP entry 0: NAPOT allow all 32-bit RWX for U-mode
  li t0, 0x7FFFFFFF
  csrw pmpaddr0, t0
  li t0, 0x1F
  csrw pmpcfg0, t0

  # 1. Enter U-mode with FS = Off (0) -> U-mode fadd.s must trap mcause=2
  li t0, 0x7800
  csrc mstatus, t0         # MPP=0 (U), FS=0 (Off)
  la t0, u_off_entry
  csrw mepc, t0
  mret

u_off_entry:
  fadd.s f1, f2, f3        # traps mcause=2 into M-mode
  ecall                    # traps mcause=8 back to M-mode

m_after_off:
  # 2. Enter U-mode with FS = Clean (2) -> execute FP compute + RV32FC -> returns with FS=Dirty
  li t0, 0x7800
  csrc mstatus, t0
  li t0, 0x4000            # FS=Clean, MPP=U
  csrs mstatus, t0
  la t0, u_on_entry
  csrw mepc, t0
  mret

u_on_entry:
  li a0, 0x3FC00000        # 1.5
  li a1, 0x40200000        # 2.5
  fmv.w.x f1, a0
  fmv.w.x f2, a1
  fmadd.s f3, f1, f2, f1   # 5.25
  addi sp, sp, -16
.option rvc
  c.fswsp f3, 0(sp)
  c.flwsp f0, 0(sp)
.option norvc
  addi sp, sp, 16
  fmv.x.w a2, f0
  csrr a3, fflags
  ecall

m_finish:
  csrr t0, mstatus
  sw a2, 0(s0)
  sw a3, 4(s0)
  sw t0, 8(s0)
  addi s0, s0, 12
  la t0, tohost
  li t1, 1
  sw t1, 0(t0)
1: j 1b

.align 2
trap_handler:
  csrr t4, mcause
  csrr t5, mepc
  sw t4, 0(s0); sw t5, 4(s0); addi s0, s0, 8
  li t6, 8
  beq t4, t6, on_ecall
  addi t5, t5, 4
  csrw mepc, t5
  mret
on_ecall:
  la t6, u_off_entry
  addi t6, t6, 4
  beq t5, t6, go_m_after_off
  la t5, m_finish
  j ret_to_m
go_m_after_off:
  la t5, m_after_off
ret_to_m:
  li t6, 0x1800
  csrs mstatus, t6         # MPP=M
  csrw mepc, t5
  mret
"""

CORE_SIM_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static constexpr uint32_t RAM_BASE = 0x80000000u;
static constexpr uint32_t RAM_SIZE = 0x00040000u;
static uint8_t ram[RAM_SIZE];

static uint32_t rd32(uint32_t a, bool &flt) {
  if (a >= RAM_BASE && a + 4 <= RAM_BASE + RAM_SIZE) {
    uint32_t v = 0;
    memcpy(&v, ram + (a - RAM_BASE), 4);
    return v;
  }
  flt = true;
  return 0;
}

static void wr32(uint32_t a, uint32_t d, uint8_t m, bool &flt) {
  if (a >= RAM_BASE && a + 4 <= RAM_BASE + RAM_SIZE) {
    uint32_t off = a - RAM_BASE;
    for (int b = 0; b < 4; b++) if (m & (1u << b)) ram[off + b] = (d >> (8 * b)) & 0xFF;
  } else {
    flt = true;
  }
}

int main(int argc, char **argv) {
  if (argc != 6) {
    fprintf(stderr, "usage: sim_core bin tohost begin_sig end_sig out_sig\n");
    return 2;
  }
  FILE *f = fopen(argv[1], "rb");
  if (!f) { perror("fopen bin"); return 2; }
  size_t n = fread(ram, 1, RAM_SIZE, f);
  (void)n;
  fclose(f);

  const uint32_t tohost = strtoul(argv[2], nullptr, 0);
  const uint32_t begin_sig = strtoul(argv[3], nullptr, 0);
  const uint32_t end_sig = strtoul(argv[4], nullptr, 0);

  VDitDahE2 dut;
  dut.reset_reset = 1;
  dut.msip_lines = 0; dut.mtip_lines = 0; dut.meip_lines = 0; dut.timeValue = 0;
  dut.instruction_request_ready = 1; dut.instruction_response_valid = 0;
  dut.data_request_ready = 1; dut.data_response_valid = 0;
  for (int i = 0; i < 4; i++) { dut.clock_clock = 0; dut.eval(); dut.clock_clock = 1; dut.eval(); }
  dut.reset_reset = 0;

  bool ip = false, iflt = false, dp = false, dflt = false, done = false;
  uint32_t ir = 0, dr = 0;
  uint64_t cycles = 0, retired = 0;
  for (uint64_t c = 0; c < 300000; c++) {
    dut.clock_clock = 0;
    dut.instruction_request_ready = 1; dut.data_request_ready = 1;
    dut.instruction_response_valid = ip ? 1 : 0;
    dut.instruction_response_bits_data = ir;
    dut.instruction_response_bits_fault = iflt ? 1 : 0;
    dut.data_response_valid = dp ? 1 : 0;
    dut.data_response_bits_data = dr;
    dut.data_response_bits_fault = dflt ? 1 : 0;
    dut.eval();
    if (dut.retire_valid) retired++;

    bool nip = false, nif = false, ndp = false, ndf = false;
    uint32_t nir = 0, ndr = 0;
    if (dut.instruction_request_valid && dut.instruction_request_ready) {
      nip = true;
      nir = rd32(dut.instruction_request_bits_address & ~3u, nif);
    }
    if (dut.data_request_valid && dut.data_request_ready) {
      ndp = true;
      uint32_t a = dut.data_request_bits_address & ~3u;
      if (dut.data_request_bits_write) wr32(a, dut.data_request_bits_data, dut.data_request_bits_mask, ndf);
      else ndr = rd32(a, ndf);
    }
    dut.clock_clock = 1; dut.eval();
    ip = nip; iflt = nif; ir = nir; dp = ndp; dflt = ndf; dr = ndr;
    cycles = c + 1;

    uint32_t th = 0;
    memcpy(&th, ram + (tohost - RAM_BASE), 4);
    if (th == 1u) { done = true; break; }
  }
  if (!done) {
    fprintf(stderr, "FAIL core timeout after %llu cycles (%llu retired)\n",
            (unsigned long long)cycles, (unsigned long long)retired);
    return 3;
  }
  FILE *out = fopen(argv[5], "w");
  if (!out) { perror("fopen sig"); return 2; }
  for (uint32_t a = begin_sig; a < end_sig; a += 4) {
    uint32_t w = 0;
    memcpy(&w, ram + (a - RAM_BASE), 4);
    fprintf(out, "%08x\n", w);
  }
  fclose(out);
  printf("PASS core_sim cycles=%llu retired=%llu words=%u\n",
         (unsigned long long)cycles, (unsigned long long)retired, (end_sig - begin_sig) / 4);
  return 0;
}
"""


# ---------------------------------------------------------------------------
# Part C.1: Mid-Flight Interrupt Cancellation (fdiv.s, fsqrt.s, fmadd.s)
# ---------------------------------------------------------------------------

CANCEL_IRQ_ASM = r"""
.section .text.init
.option norvc
.globl _start, pc_fdiv, pc_fsqrt, pc_fmadd
_start:
  la sp, _stack_top
  la s0, begin_signature
  la t0, irq_handler
  csrw mtvec, t0
  li t0, 0x2000            # FS = Initial
  csrs mstatus, t0
  li t0, 0x880             # MEIE | MTIE
  csrw mie, t0
  li t0, 0x8               # MIE = 1
  csrs mstatus, t0

  li t0, 0x3F800000        # 1.0
  li t1, 0x40400000        # 3.0
  li t2, 0x40000000        # 2.0
  li t3, 0x3F333333        # 0.7f
  fmv.w.x f1, t0
  fmv.w.x f2, t1
  fmv.w.x f3, t2
  fmv.w.x f4, t3
  li s2, 0xDEADBEEF        # sentinel for f5
  li s3, 0x90000000        # MMIO IRQ trigger control

  # Sweep 4 mid-flight delays for fdiv.s (meip): 4, 9, 15, 21 cycles
  li s4, 4
  jal ra, run_fdiv_case
  li s4, 9
  jal ra, run_fdiv_case
  li s4, 15
  jal ra, run_fdiv_case
  li s4, 21
  jal ra, run_fdiv_case

  # Sweep 4 mid-flight delays for fsqrt.s (mtip): 4, 10, 16, 22 cycles
  li s4, 4
  jal ra, run_fsqrt_case
  li s4, 10
  jal ra, run_fsqrt_case
  li s4, 16
  jal ra, run_fsqrt_case
  li s4, 22
  jal ra, run_fsqrt_case

  # Sweep 3 mid-flight delays for fmadd.s (meip): 2, 3, 4 cycles
  li s4, 2
  jal ra, run_fmadd_case
  li s4, 3
  jal ra, run_fmadd_case
  li s4, 4
  jal ra, run_fmadd_case

  la t0, tohost
  li t1, 1
  sw t1, 0(t0)
1: j 1b

run_fdiv_case:
  fmv.w.x f5, s2           # f5 = sentinel
  csrw fflags, zero
  sw s4, 0(s3)             # arm MEIP after s4 cycles
pc_fdiv:
  fdiv.s f5, f1, f2        # 1.0 / 3.0 = 0x3EAAAAAB, NX=1
  fmv.x.w t0, f5
  csrr t1, fflags
  sw t0, 0(s0); sw t1, 4(s0); addi s0, s0, 8
  ret

run_fsqrt_case:
  fmv.w.x f5, s2
  csrw fflags, zero
  sw s4, 4(s3)             # arm MTIP after s4 cycles
pc_fsqrt:
  fsqrt.s f5, f3           # sqrt(2.0) = 0x3FB504F3, NX=1
  fmv.x.w t0, f5
  csrr t1, fflags
  sw t0, 0(s0); sw t1, 4(s0); addi s0, s0, 8
  ret

run_fmadd_case:
  fmv.w.x f5, s2
  csrw fflags, zero
  sw s4, 0(s3)             # arm MEIP after s4 cycles
pc_fmadd:
  fmadd.s f5, f2, f4, f1   # 3.0 * 0.7f + 1.0 = 3.1f = 0x40466666, NX=1
  fmv.x.w t0, f5
  csrr t1, fflags
  sw t0, 0(s0); sw t1, 4(s0); addi s0, s0, 8
  ret

.align 2
irq_handler:
  fmv.x.w t4, f5           # MUST still be 0xDEADBEEF!
  csrr t5, fflags          # MUST still be 0!
  csrr t6, mepc            # MUST point at interrupted FP op!
  csrr a5, mcause
  sw t4, 0(s0); sw t5, 4(s0); sw t6, 8(s0); sw a5, 12(s0)
  addi s0, s0, 16
  sw zero, 8(s3)           # clear MEIP & MTIP
  mret
"""

CANCEL_IRQ_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static constexpr uint32_t RAM_BASE = 0x80000000u;
static constexpr uint32_t RAM_SIZE = 0x00040000u;
static uint8_t ram[RAM_SIZE];

int main(int argc, char **argv) {
  if (argc != 8) {
    fprintf(stderr, "usage: sim_cancel_irq bin tohost begin_sig pc_fdiv pc_fsqrt pc_fmadd out_sig\n");
    return 2;
  }
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 2;
  size_t n = fread(ram, 1, RAM_SIZE, f); (void)n; fclose(f);

  const uint32_t tohost = strtoul(argv[2], nullptr, 0);
  const uint32_t begin_sig = strtoul(argv[3], nullptr, 0);
  const uint32_t pc_fdiv = strtoul(argv[4], nullptr, 0);
  const uint32_t pc_fsqrt = strtoul(argv[5], nullptr, 0);
  const uint32_t pc_fmadd = strtoul(argv[6], nullptr, 0);

  VDitDahE2 dut;
  dut.reset_reset = 1;
  dut.msip_lines = 0; dut.mtip_lines = 0; dut.meip_lines = 0; dut.timeValue = 0;
  dut.instruction_request_ready = 1; dut.instruction_response_valid = 0;
  dut.data_request_ready = 1; dut.data_response_valid = 0;
  for (int i = 0; i < 4; i++) { dut.clock_clock = 0; dut.eval(); dut.clock_clock = 1; dut.eval(); }
  dut.reset_reset = 0;

  bool ip = false, dp = false, done = false;
  uint32_t ir = 0, dr = 0;
  int meip_countdown = -1, mtip_countdown = -1;
  bool meip = false, mtip = false;
  int irq_events = 0;
  uint64_t cycles = 0;

  for (uint64_t c = 0; c < 100000; c++) {
    dut.clock_clock = 0;
    dut.meip_lines = meip ? 1 : 0;
    dut.mtip_lines = mtip ? 1 : 0;
    dut.instruction_request_ready = 1; dut.data_request_ready = 1;
    dut.instruction_response_valid = ip ? 1 : 0; dut.instruction_response_bits_data = ir; dut.instruction_response_bits_fault = 0;
    dut.data_response_valid = dp ? 1 : 0; dut.data_response_bits_data = dr; dut.data_response_bits_fault = 0;
    dut.eval();
    if (dut.interrupt_valid) irq_events++;

    bool nip = false, ndp = false; uint32_t nir = 0, ndr = 0;
    if (dut.instruction_request_valid && dut.instruction_request_ready) {
      uint32_t a = dut.instruction_request_bits_address & ~3u;
      nip = true;
      if (a >= RAM_BASE && a + 4 <= RAM_BASE + RAM_SIZE) memcpy(&nir, ram + (a - RAM_BASE), 4);
    }
    if (dut.data_request_valid && dut.data_request_ready) {
      uint32_t a = dut.data_request_bits_address & ~3u;
      ndp = true;
      if (dut.data_request_bits_write) {
        if (a == 0x90000000u) { meip_countdown = int(dut.data_request_bits_data); }
        else if (a == 0x90000004u) { mtip_countdown = int(dut.data_request_bits_data); }
        else if (a == 0x90000008u) { meip = false; mtip = false; meip_countdown = -1; mtip_countdown = -1; }
        else if (a >= RAM_BASE && a + 4 <= RAM_BASE + RAM_SIZE) {
          uint32_t off = a - RAM_BASE;
          for (int b = 0; b < 4; b++) if (dut.data_request_bits_mask & (1u << b))
            ram[off + b] = (dut.data_request_bits_data >> (8 * b)) & 0xFF;
        }
      } else if (a >= RAM_BASE && a + 4 <= RAM_BASE + RAM_SIZE) {
        memcpy(&ndr, ram + (a - RAM_BASE), 4);
      }
    }
    dut.clock_clock = 1; dut.eval();
    ip = nip; ir = nir; dp = ndp; dr = ndr;
    if (meip_countdown > 0) { meip_countdown--; if (meip_countdown == 0) meip = true; }
    if (mtip_countdown > 0) { mtip_countdown--; if (mtip_countdown == 0) mtip = true; }
    cycles = c + 1;
    uint32_t th = 0; memcpy(&th, ram + (tohost - RAM_BASE), 4);
    if (th == 1u) { done = true; break; }
  }
  if (!done) { fprintf(stderr, "FAIL cancel_irq timeout\n"); return 3; }
  if (irq_events != 11) { fprintf(stderr, "FAIL cancel_irq expected 11 irq_events got %d\n", irq_events); return 4; }

  // Verify all 11 cases: each records [isr_f5, isr_fflags, isr_mepc, isr_mcause, post_f5, post_fflags]
  struct Exp { uint32_t pc, mcause, res, flags; };
  const Exp expected[11] = {
    {pc_fdiv,  0x8000000bu, 0x3EAAAAABu, 1u}, {pc_fdiv,  0x8000000bu, 0x3EAAAAABu, 1u},
    {pc_fdiv,  0x8000000bu, 0x3EAAAAABu, 1u}, {pc_fdiv,  0x8000000bu, 0x3EAAAAABu, 1u},
    {pc_fsqrt, 0x80000007u, 0x3FB504F3u, 1u}, {pc_fsqrt, 0x80000007u, 0x3FB504F3u, 1u},
    {pc_fsqrt, 0x80000007u, 0x3FB504F3u, 1u}, {pc_fsqrt, 0x80000007u, 0x3FB504F3u, 1u},
    {pc_fmadd, 0x8000000bu, 0x40466666u, 1u}, {pc_fmadd, 0x8000000bu, 0x40466666u, 1u},
    {pc_fmadd, 0x8000000bu, 0x40466666u, 1u},
  };
  uint32_t off = begin_sig - RAM_BASE;
  for (int i = 0; i < 11; i++) {
    uint32_t w[6];
    memcpy(w, ram + off + i * 24, 24);
    if (w[0] != 0xDEADBEEFu || w[1] != 0u || w[2] != expected[i].pc || w[3] != expected[i].mcause ||
        w[4] != expected[i].res || w[5] != expected[i].flags) {
      fprintf(stderr, "FAIL cancel_irq case[%d]: isr=(f5=%08x flg=%x epc=%08x cause=%08x) post=(f5=%08x flg=%x) exp_epc=%08x exp_res=%08x\n",
              i, w[0], w[1], w[2], w[3], w[4], w[5], expected[i].pc, expected[i].res);
      return 5;
    }
  }
  printf("PASS cancel_irq cases=11 irqs=%d cycles=%llu\n", irq_events, (unsigned long long)cycles);
  return 0;
}
"""


# ---------------------------------------------------------------------------
# Part C.2: Mid-Flight Debug Halt Cancellation (enableDebug=true, enableFpu=true)
# ---------------------------------------------------------------------------

CANCEL_DEBUG_ASM = r"""
.section .text.init
.option norvc
.globl _start, pc_dbg_fdiv
_start:
  la sp, _stack_top
  la s0, begin_signature
  li t0, 0x2000            # FS = Initial
  csrs mstatus, t0
  li t0, 0x3F800000        # 1.0
  li t1, 0x40400000        # 3.0
  li t2, 0xDEADBEEF        # sentinel
  fmv.w.x f1, t0
  fmv.w.x f2, t1
  fmv.w.x f5, t2
  csrw fflags, zero

  li t3, 0x90000010        # MMIO marker to trigger haltreq mid-fdiv.s
  li t4, 1
  sw t4, 0(t3)
pc_dbg_fdiv:
  fdiv.s f5, f1, f2        # 25-cycle inexact division -> 0x3EAAAAAB, NX=1
  fmv.x.w t5, f5
  csrr t6, fflags
  sw t5, 0(s0)
  sw t6, 4(s0)
  la t0, tohost
  li t1, 1
  sw t1, 0(t0)
1: j 1b
"""

CANCEL_DEBUG_CPP = r"""
#include "VDitDahE2.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static constexpr uint32_t RAM_BASE = 0x80000000u;
static constexpr uint32_t RAM_SIZE = 0x00040000u;
static uint8_t ram[RAM_SIZE];

struct SimState {
  VDitDahE2 *dut;
  bool ip = false, dp = false;
  uint32_t ir = 0, dr = 0;
  bool marker_hit = false;
  uint64_t cycles = 0;

  void step(bool dmi_v = false, uint8_t dmi_a = 0, uint8_t dmi_op = 0, uint32_t dmi_d = 0,
            bool *dmi_acc = nullptr, bool *dmi_rsp = nullptr, uint32_t *dmi_rdata = nullptr) {
    dut->clock_clock = 0;
    dut->instruction_request_ready = 1; dut->data_request_ready = 1;
    dut->instruction_response_valid = ip ? 1 : 0; dut->instruction_response_bits_data = ir; dut->instruction_response_bits_fault = 0;
    dut->data_response_valid = dp ? 1 : 0; dut->data_response_bits_data = dr; dut->data_response_bits_fault = 0;
    dut->dmi_request_valid = dmi_v ? 1 : 0;
    dut->dmi_request_bits_address = dmi_a;
    dut->dmi_request_bits_op = dmi_op;
    dut->dmi_request_bits_data = dmi_d;
    dut->dmi_response_ready = 1;
    dut->eval();

    if (dmi_acc) *dmi_acc = dmi_v && dut->dmi_request_ready;
    if (dmi_rsp && dut->dmi_response_valid) { *dmi_rsp = true; if (dmi_rdata) *dmi_rdata = dut->dmi_response_bits_data; }

    bool nip = false, ndp = false; uint32_t nir = 0, ndr = 0;
    if (dut->instruction_request_valid && dut->instruction_request_ready) {
      uint32_t a = dut->instruction_request_bits_address & ~3u;
      nip = true;
      if (a >= RAM_BASE && a + 4 <= RAM_BASE + RAM_SIZE) memcpy(&nir, ram + (a - RAM_BASE), 4);
    }
    if (dut->data_request_valid && dut->data_request_ready) {
      uint32_t a = dut->data_request_bits_address & ~3u;
      ndp = true;
      if (dut->data_request_bits_write) {
        if (a == 0x90000010u) marker_hit = true;
        else if (a >= RAM_BASE && a + 4 <= RAM_BASE + RAM_SIZE) {
          uint32_t off = a - RAM_BASE;
          for (int b = 0; b < 4; b++) if (dut->data_request_bits_mask & (1u << b))
            ram[off + b] = (dut->data_request_bits_data >> (8 * b)) & 0xFF;
        }
      } else if (a >= RAM_BASE && a + 4 <= RAM_BASE + RAM_SIZE) {
        memcpy(&ndr, ram + (a - RAM_BASE), 4);
      }
    }
    dut->clock_clock = 1; dut->eval();
    ip = nip; ir = nir; dp = ndp; dr = ndr;
    cycles++;
  }

  uint32_t dmi_tx(uint8_t addr, uint8_t op, uint32_t data) {
    bool acc = false, rsp = false; uint32_t rdata = 0;
    for (int t = 0; t < 200 && !acc; t++) step(true, addr, op, data, &acc, &rsp, &rdata);
    for (int t = 0; t < 200 && !rsp; t++) step(false, 0, 0, 0, nullptr, &rsp, &rdata);
    return rdata;
  }
  void dmi_write(uint8_t addr, uint32_t data) { (void)dmi_tx(addr, 2, data); }
  uint32_t dmi_read(uint8_t addr) { return dmi_tx(addr, 1, 0); }

  bool wait_abstract() {
    for (int t = 0; t < 200; t++) {
      uint32_t acs = dmi_read(0x16);
      if ((acs & 0x1000u) == 0) return ((acs >> 8) & 7u) == 0;
    }
    return false;
  }
};

int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: sim_cancel_debug bin tohost begin_sig pc_dbg_fdiv\n");
    return 2;
  }
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 2;
  size_t n = fread(ram, 1, RAM_SIZE, f); (void)n; fclose(f);

  const uint32_t tohost = strtoul(argv[2], nullptr, 0);
  const uint32_t begin_sig = strtoul(argv[3], nullptr, 0);
  const uint32_t pc_fdiv = strtoul(argv[4], nullptr, 0);

  VDitDahE2 dut;
  dut.reset_reset = 1;
  dut.msip_lines = 0; dut.mtip_lines = 0; dut.meip_lines = 0; dut.timeValue = 0;
  dut.instruction_request_ready = 1; dut.instruction_response_valid = 0;
  dut.data_request_ready = 1; dut.data_response_valid = 0;
  dut.dmi_request_valid = 0; dut.dmi_response_ready = 1;
  for (int i = 0; i < 4; i++) { dut.clock_clock = 0; dut.eval(); dut.clock_clock = 1; dut.eval(); }
  dut.reset_reset = 0;

  SimState sim{&dut};
  // Activate debug module (dmactive = 1)
  sim.dmi_write(0x10, 0x00000001u);

  // Run until MMIO marker before fdiv.s
  for (int t = 0; t < 2000 && !sim.marker_hit; t++) sim.step();
  if (!sim.marker_hit) { fprintf(stderr, "FAIL debug marker not hit\n"); return 3; }

  // Wait 10 cycles so core is strictly mid-flight inside 25-cycle fdiv.s
  for (int t = 0; t < 10; t++) sim.step();

  // Assert haltreq
  sim.dmi_write(0x10, 0x80000001u);
  bool halted = false;
  for (int t = 0; t < 200; t++) {
    if (sim.dmi_read(0x11) & 0x200u) { halted = true; break; }
  }
  if (!halted) { fprintf(stderr, "FAIL core did not halt\n"); return 4; }
  sim.dmi_write(0x10, 0x00000001u); // clear haltreq

  // Read dpc (CSR 0x7b1) -> must equal pc_fdiv
  sim.dmi_write(0x17, 0x002207B1u);
  if (!sim.wait_abstract()) { fprintf(stderr, "FAIL read dpc cmderr\n"); return 5; }
  uint32_t dpc = sim.dmi_read(0x04);
  if (dpc != pc_fdiv) { fprintf(stderr, "FAIL dpc=%08x exp=%08x\n", dpc, pc_fdiv); return 6; }

  // Read fflags (CSR 0x001) -> must be 0
  sim.dmi_write(0x17, 0x00220001u);
  if (!sim.wait_abstract()) { fprintf(stderr, "FAIL read fflags cmderr\n"); return 7; }
  uint32_t fflags_halted = sim.dmi_read(0x04);
  if (fflags_halted != 0u) { fprintf(stderr, "FAIL fflags_halted=%08x exp=0\n", fflags_halted); return 8; }

  // Inspect f5 via Program Buffer: progbuf0 = fmv.x.w s0, f5 (0xE0028453), progbuf1 = ebreak (0x00100073)
  sim.dmi_write(0x20, 0xE0028453u);
  sim.dmi_write(0x21, 0x00100073u);
  sim.dmi_write(0x17, 0x00240000u); // postexec=1, transfer=0
  if (!sim.wait_abstract()) { fprintf(stderr, "FAIL progbuf fmv.x.w cmderr\n"); return 9; }
  sim.dmi_write(0x17, 0x00221008u); // read GPR x8 (s0)
  if (!sim.wait_abstract()) { fprintf(stderr, "FAIL read s0 cmderr\n"); return 10; }
  uint32_t f5_halted = sim.dmi_read(0x04);
  if (f5_halted != 0xDEADBEEFu) { fprintf(stderr, "FAIL f5_halted=%08x exp=deadbeef\n", f5_halted); return 11; }

  // Resume hart (resumereq = 1)
  sim.dmi_write(0x10, 0x40000001u);
  bool resumed = false;
  for (int t = 0; t < 200; t++) {
    if (sim.dmi_read(0x11) & 0x20000u) { resumed = true; break; }
  }
  if (!resumed) { fprintf(stderr, "FAIL core did not resume\n"); return 12; }
  sim.dmi_write(0x10, 0x00000001u);

  // Run to completion and verify re-executed fdiv.s result
  bool done = false;
  for (int t = 0; t < 20000; t++) {
    sim.step();
    uint32_t th = 0; memcpy(&th, ram + (tohost - RAM_BASE), 4);
    if (th == 1u) { done = true; break; }
  }
  if (!done) { fprintf(stderr, "FAIL resume timeout\n"); return 13; }
  uint32_t post_f5 = 0, post_fflags = 0;
  memcpy(&post_f5, ram + (begin_sig - RAM_BASE), 4);
  memcpy(&post_fflags, ram + (begin_sig - RAM_BASE) + 4, 4);
  if (post_f5 != 0x3EAAAAABu || post_fflags != 1u) {
    fprintf(stderr, "FAIL post resume f5=%08x fflags=%u\n", post_f5, post_fflags);
    return 14;
  }
  printf("PASS cancel_debug dpc=%08x halted_f5=%08x halted_fflags=%u post_f5=%08x cycles=%llu\n",
         dpc, f5_halted, fflags_halted, post_f5, (unsigned long long)sim.cycles);
  return 0;
}
"""


# ---------------------------------------------------------------------------
# Part C.3: enableFpu=false Negative Control
# ---------------------------------------------------------------------------

NOFPU_ASM = r"""
.section .text.init
.option norvc
.globl _start
_start:
  la sp, _stack_top
  la s0, begin_signature
  la t0, trap_handler
  csrw mtvec, t0

  # misa bit 5 (F) must be 0, mstatus.FS must be hardwired 0
  csrr t0, misa
  andi t0, t0, 0x20
  sw t0, 0(s0)
  li t1, 0x6000
  csrs mstatus, t1
  csrr t2, mstatus
  and t2, t2, t1
  sw t2, 4(s0)
  addi s0, s0, 8

  li s1, 0                 # trap counter
  # 22 illegal instructions when enableFpu=false:
  flw f1, 0(sp)
  fsw f1, 0(sp)
  fadd.s f1, f2, f3
  fsub.s f1, f2, f3
  fmul.s f1, f2, f3
  fdiv.s f1, f2, f3
  fsqrt.s f1, f2
  fmadd.s f1, f2, f3, f4
  fsgnj.s f1, f2, f3
  fmin.s f1, f2, f3
  feq.s t0, f2, f3
  fclass.s t0, f2
  fmv.x.w t0, f2
  fmv.w.x f1, t0
  fcvt.w.s t0, f2, rne
  fcvt.s.w f1, t0, rne
  csrr t0, fflags
  csrw fflags, zero
  csrr t0, frm
  csrw frm, zero
  csrr t0, fcsr
  csrw fcsr, zero
  mv a0, sp
.option rvc
  # 4 compressed RV32FC instructions must also trap mcause=2
  c.flw f8, 0(a0)
  c.fsw f8, 0(a0)
  c.flwsp f0, 0(sp)
  c.fswsp f5, 0(sp)
.option norvc

  sw s1, 0(s0)
  la t0, tohost
  li t1, 1
  sw t1, 0(t0)
1: j 1b

.align 2
trap_handler:
  csrr t4, mcause
  li t5, 2
  bne t4, t5, bad_trap
  addi s1, s1, 1
  csrr t6, mepc
  lhu a6, 0(t6)
  andi a6, a6, 3
  li a7, 3
  beq a6, a7, 2f
  addi t6, t6, 2
  j 3f
2:
  addi t6, t6, 4
3:
  csrw mepc, t6
  mret
bad_trap:
  li s1, 0xBAD00000
  or s1, s1, t4
  sw s1, 0(s0)
  la t0, tohost
  li t1, 1
  sw t1, 0(t0)
4: j 4b
"""


# ---------------------------------------------------------------------------
# Build & execution helpers
# ---------------------------------------------------------------------------

def build_rtl(work: Path, name: str, config_json: str) -> Path:
    cfg = work / f"{name}.json"
    cfg.write_text(config_json + "\n", encoding="utf-8")
    out = work / f"rtl_{name}"
    run(["python3", str(ROOT / "scripts/build_rtl.py"), "--config", str(cfg), "--output", str(out)], ROOT)
    return out


def assemble_elf(case_dir: Path, name: str, asm_src: str, march: str = "rv32imfc_zicsr_zifencei", mabi: str = "ilp32f") -> tuple[Path, Path, dict[str, int]]:
    case_dir.mkdir(parents=True, exist_ok=True)
    ld_file = case_dir / "link.ld"
    ld_file.write_text(CORE_LINKER_SCRIPT, encoding="utf-8")
    asm_file = case_dir / f"{name}.S"
    elf_file = case_dir / f"{name}.elf"
    bin_file = case_dir / f"{name}.bin"
    asm_file.write_text(asm_src, encoding="utf-8")
    run(["riscv32-none-elf-gcc", f"-march={march}", f"-mabi={mabi}", "-nostdlib",
         "-T", str(ld_file), str(asm_file), "-o", str(elf_file)], case_dir)
    run(["riscv32-none-elf-objcopy", "-O", "binary", str(elf_file), str(bin_file)], case_dir)
    nm_out = run(["riscv32-none-elf-nm", str(elf_file)], case_dir).stdout
    syms: dict[str, int] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            try:
                syms[parts[2]] = int(parts[0], 16)
            except ValueError:
                pass
    return elf_file, bin_file, syms


def compile_verilator(case_dir: Path, rtl_files: list[Path], cpp_src: str, top: str, exe_name: str) -> Path:
    case_dir.mkdir(parents=True, exist_ok=True)
    cpp_file = case_dir / f"{exe_name}.cpp"
    cpp_file.write_text(cpp_src, encoding="utf-8")
    obj_dir = case_dir / f"obj_{exe_name}"
    run(["verilator", "--cc", "--exe", "--build", "-j", JOBS, "--Wno-fatal",
         "-Mdir", str(obj_dir), *(str(p) for p in rtl_files), str(cpp_file),
         "--top-module", top, "-o", exe_name], case_dir)
    return obj_dir / exe_name


def run_part_a_and_mutation(work: Path, rtl_fpu: Path) -> None:
    t0 = time.monotonic()
    vec_bytes, vec_count = build_unit_vectors()
    assert vec_count >= 50000, f"Expected >= 50000 vectors, got {vec_count}"
    t_gen = time.monotonic() - t0

    unit_dir = work / "unit_fpu"
    unit_dir.mkdir(parents=True, exist_ok=True)
    vec_file = unit_dir / "vectors.bin"
    vec_file.write_bytes(vec_bytes)
    unit_sv = [rtl_fpu / "DitDahE2Fpu.sv", rtl_fpu / "DitDahE2FpuUnit.sv"]

    t1 = time.monotonic()
    exe = compile_verilator(unit_dir, unit_sv, FPU_UNIT_CPP, "DitDahE2FpuUnit", "sim_fpu_unit")
    t_cmp = time.monotonic() - t1

    t2 = time.monotonic()
    res = run([str(exe), str(vec_file)], unit_dir).stdout.strip()
    t_sim = time.monotonic() - t2
    print(f"{res} (oracle={t_gen:.2f}s compile={t_cmp:.2f}s sim={t_sim:.2f}s)")

    # Part C.4: Mutation negative controls (both result-bit and flag-bit mutations)
    t3 = time.monotonic()
    orig_sv = (rtl_fpu / "DitDahE2FpuUnit.sv").read_text(encoding="utf-8")
    mutations = [
        ("result_bit", r"\.response_bits_data\s*\(fpuValue\)",
         ".response_bits_data  (_mut_val)",
         "wire [31:0] _mut_val;\n  assign fpuValue = _mut_val ^ 32'h1;"),
        ("flag_bit", r"\.response_bits_flags\s*\(fpuFlags\)",
         ".response_bits_flags (_mut_flg)",
         "wire [4:0] _mut_flg;\n  assign fpuFlags = _mut_flg ^ 5'h1;"),
    ]
    for label, pattern, repl, inject in mutations:
        mut_dir = work / f"mut_{label}"
        mut_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(rtl_fpu / "DitDahE2Fpu.sv", mut_dir / "DitDahE2Fpu.sv")
        mut_sv, nsub = re.subn(pattern, repl, orig_sv, count=1)
        if nsub != 1:
            raise RuntimeError(f"Mutation hook {label} failed to match DitDahE2FpuUnit.sv")
        mut_sv = mut_sv.replace("endmodule", f"  {inject}\nendmodule", 1)
        mut_unit = mut_dir / "DitDahE2FpuUnit.sv"
        mut_unit.write_text(mut_sv, encoding="utf-8")
        mut_exe = compile_verilator(mut_dir, [mut_dir / "DitDahE2Fpu.sv", mut_unit],
                                    FPU_UNIT_CPP, "DitDahE2FpuUnit", f"sim_mut_{label}")
        proc = run([str(mut_exe), str(vec_file)], mut_dir, check=False)
        if proc.returncode == 0 or "MISMATCH" not in proc.stderr:
            raise RuntimeError(
                f"Mutation negative control ({label}) was NOT caught! rc={proc.returncode}\n"
                f"STDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
            )
    print(f"PASS mutation_negative_controls caught=[result_bit,flag_bit] ({time.monotonic()-t3:.2f}s)")


def compare_spike_vs_rtl(work: Path, name: str, core_exe: Path, spike_bin: str,
                         asm_src: str, priv: str, expected_compressed_min: int) -> None:
    t0 = time.monotonic()
    case_dir = work / name
    elf, bin_file, syms = assemble_elf(case_dir, name, asm_src)

    # Confirm RV32FC 16-bit compressed FP instructions are genuinely emitted in the ELF
    dis = run(["riscv32-none-elf-objdump", "-d", "-M", "no-aliases", str(elf)], case_dir).stdout
    c_fp_hits = re.findall(r"\bc\.f(?:lw|sw|lwsp|swsp)\b", dis)
    if len(c_fp_hits) < expected_compressed_min:
        raise RuntimeError(f"{name}: expected >= {expected_compressed_min} RV32FC insns in ELF, found {len(c_fp_hits)}")

    spike_sig = case_dir / "spike.sig"
    rtl_sig = case_dir / "rtl.sig"
    run([spike_bin, "--isa=rv32imfc_zicsr_zicntr_zifencei", f"--priv={priv}",
         "-m0x80000000:0x40000", f"+signature={spike_sig}", "+signature-granularity=4", str(elf)], case_dir)
    sim_out = run([str(core_exe), str(bin_file), hex(syms["tohost"]),
                   hex(syms["begin_signature"]), hex(syms["end_signature"]), str(rtl_sig)], case_dir).stdout.strip()

    s_words = spike_sig.read_text(encoding="utf-8").splitlines()
    r_words = rtl_sig.read_text(encoding="utf-8").splitlines()
    if len(s_words) != len(r_words):
        raise RuntimeError(f"{name}: signature length mismatch spike={len(s_words)} rtl={len(r_words)}")
    for idx, (sw, rw) in enumerate(zip(s_words, r_words)):
        if sw.lower() != rw.lower():
            raise RuntimeError(f"{name}: word[{idx}] (addr=0x{syms['begin_signature']+4*idx:08x}) spike={sw} rtl={rw}")
    nonzero = sum(1 for w in r_words if w != "00000000")
    print(f"PASS diff_{name} priv={priv} words={len(r_words)} nonzero={nonzero} rv32fc_insns={len(c_fp_hits)} [{sim_out}] ({time.monotonic()-t0:.2f}s)")


def run_part_b(work: Path, rtl_fpu: Path, rtl_fpu_prot: Path, spike_bin: str) -> Path:
    sv_m = sorted(rtl_fpu.glob("*.sv"))
    sv_mu = sorted(rtl_fpu_prot.glob("*.sv"))
    core_m = compile_verilator(work / "sim_core_m", sv_m, CORE_SIM_CPP, "DitDahE2", "sim_core_m")
    core_mu = compile_verilator(work / "sim_core_mu", sv_mu, CORE_SIM_CPP, "DitDahE2", "sim_core_mu")
    compare_spike_vs_rtl(work, "rv32imfc_m", core_m, spike_bin, DIFF_RV32IMFC_ASM, "m", 10)
    compare_spike_vs_rtl(work, "rv32imfc_mu", core_mu, spike_bin, DIFF_UMODE_ASM, "mu", 2)
    return core_m


def run_part_c(work: Path, rtl_fpu: Path, rtl_fpu_dbg: Path, rtl_nofpu: Path) -> None:
    # C.1 Mid-flight interrupt cancellation
    t0 = time.monotonic()
    irq_dir = work / "cancel_irq"
    _, irq_bin, syms = assemble_elf(irq_dir, "cancel_irq", CANCEL_IRQ_ASM)
    irq_exe = compile_verilator(irq_dir, sorted(rtl_fpu.glob("*.sv")), CANCEL_IRQ_CPP, "DitDahE2", "sim_cancel_irq")
    out = run([str(irq_exe), str(irq_bin), hex(syms["tohost"]), hex(syms["begin_signature"]),
               hex(syms["pc_fdiv"]), hex(syms["pc_fsqrt"]), hex(syms["pc_fmadd"]), str(irq_dir / "sig")], irq_dir).stdout.strip()
    print(f"{out} ({time.monotonic()-t0:.2f}s)")

    # C.2 Mid-flight debug halt cancellation
    t1 = time.monotonic()
    dbg_dir = work / "cancel_debug"
    _, dbg_bin, dsyms = assemble_elf(dbg_dir, "cancel_debug", CANCEL_DEBUG_ASM)
    dbg_exe = compile_verilator(dbg_dir, sorted(rtl_fpu_dbg.glob("*.sv")), CANCEL_DEBUG_CPP, "DitDahE2", "sim_cancel_debug")
    out = run([str(dbg_exe), str(dbg_bin), hex(dsyms["tohost"]), hex(dsyms["begin_signature"]),
               hex(dsyms["pc_dbg_fdiv"])], dbg_dir).stdout.strip()
    print(f"{out} ({time.monotonic()-t1:.2f}s)")

    # C.3 enableFpu=false negative control
    t2 = time.monotonic()
    nf_dir = work / "nofpu_neg"
    _, nf_bin, nsyms = assemble_elf(nf_dir, "nofpu_neg", NOFPU_ASM)
    nf_exe = compile_verilator(nf_dir, sorted(rtl_nofpu.glob("*.sv")), CORE_SIM_CPP, "DitDahE2", "sim_nofpu")
    nf_sig = nf_dir / "nofpu.sig"
    run([str(nf_exe), str(nf_bin), hex(nsyms["tohost"]),
         hex(nsyms["begin_signature"]), hex(nsyms["end_signature"]), str(nf_sig)], nf_dir)
    words = [int(w, 16) for w in nf_sig.read_text(encoding="utf-8").splitlines()[:3]]
    if words != [0, 0, 26]:
        raise RuntimeError(f"enableFpu=false negative control failed: misa_f={words[0]} fs={words[1]} traps={words[2]} (exp [0, 0, 26])")
    print(f"PASS nofpu_negative_control misa_f=0 fs=0 illegal_traps=26 ({time.monotonic()-t2:.2f}s)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify DitDah-E2 RV32F/RV32FC FPU unit, core vs Spike, cancellation, and negative controls")
    parser.add_argument("--work", type=Path, default=None)
    parser.add_argument("--spike", type=Path, default=None)
    args = parser.parse_args()

    t_all = time.monotonic()
    spike_bin = find_spike(args.spike)
    with tempfile.TemporaryDirectory(prefix="ditdah_e2_fpu_") as tmp:
        work = args.work if args.work is not None else Path(tmp)
        work.mkdir(parents=True, exist_ok=True)

        t_rtl = time.monotonic()
        configs = {
            "fpu": '{"resetVector":2147483648,"enableM":true,"enableC":true,"enableFpu":true}',
            "fpu_prot": '{"resetVector":2147483648,"enableM":true,"enableC":true,"enableFpu":true,"protectedMode":true}',
            "fpu_dbg": '{"resetVector":2147483648,"enableM":true,"enableC":true,"enableFpu":true,"enableDebug":true}',
            "nofpu": '{"resetVector":2147483648,"enableM":true,"enableC":true,"enableFpu":false}',
        }
        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = {k: pool.submit(build_rtl, work, k, cfg) for k, cfg in configs.items()}
            rtls = {k: f.result() for k, f in futs.items()}
        print(f"Elaborated 4 RTL configurations in {time.monotonic()-t_rtl:.2f}s")

        run_part_a_and_mutation(work, rtls["fpu"])
        run_part_b(work, rtls["fpu"], rtls["fpu_prot"], spike_bin)
        run_part_c(work, rtls["fpu"], rtls["fpu_dbg"], rtls["nofpu"])

    print(f"ALL FPU GATES PASSED in {time.monotonic()-t_all:.2f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
