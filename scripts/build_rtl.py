# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
"""Validate the implemented configuration and generate bound RTL artifacts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
INSTRUCTIONS = ["lui", "auipc", "jal", "jalr", "beq", "bne", "blt", "bge", "bltu", "bgeu",
                "lb", "lh", "lw", "lbu", "lhu", "sb", "sh", "sw", "addi", "slti", "sltiu",
                "xori", "ori", "andi", "slli", "srli", "srai", "add", "sub", "sll", "slt",
                "sltu", "xor", "srl", "sra", "or", "and", "fence", "ecall", "ebreak",
                "csrrw", "csrrs", "csrrc", "csrrwi", "csrrsi", "csrrci", "mret", "wfi", "fence.i"]
A_INSTRUCTIONS = ["lr.w", "sc.w", "amoswap.w", "amoadd.w", "amoxor.w", "amoand.w", "amoor.w",
                  "amomin", "amomax.w", "amominu", "amomaxu.w"]
M_INSTRUCTIONS = ["mul", "mulh", "mulhsu", "mulhu", "div", "divu", "rem", "remu"]
F_INSTRUCTIONS = ["flw", "fsw", "fmadd.s", "fmsub.s", "fnmsub.s", "fnmadd.s",
                  "fadd.s", "fsub.s", "fmul.s", "fdiv.s", "fsqrt.s",
                  "fsgnj.s", "fsgnjn.s", "fsgnjx.s", "fmin.s", "fmax.s",
                  "fcvt.w.s", "fcvt.wu.s", "fmv.x.w", "feq.s", "flt.s", "fle.s",
                  "fclass.s", "fcvt.s.w", "fcvt.s.wu", "fmv.w.x"]
FC_INSTRUCTIONS = ["c.flw", "c.fsw", "c.flwsp", "c.fswsp"]
C_INSTRUCTIONS = ["c.addi4spn", "c.lw", "c.sw", "c.addi", "c.jal", "c.li", "c.lui", "c.addi16sp",
                  "c.srli", "c.srai", "c.andi", "c.sub", "c.xor", "c.or", "c.and", "c.j", "c.beqz",
                  "c.bnez", "c.slli", "c.lwsp", "c.jr", "c.mv", "c.ebreak", "c.jalr", "c.add", "c.swsp", "c.nop"]
BIT_INSTRUCTIONS = {
    "Zba": ["sh1add", "sh2add", "sh3add"],
    "Zbb": ["andn", "orn", "xnor", "clz", "ctz", "cpop", "max", "maxu", "min", "minu",
            "sext.b", "sext.h", "zext.h", "rol", "ror", "rori", "orc.b", "rev8"],
    "Zbs": ["bclr", "bclri", "bext", "bexti", "binv", "binvi", "bset", "bseti"],
}
TOPS = ["DitDahE2", "DitDahE2JtagDtm", "DitDahE2DmiBridge", "DitDahE2DebugModule", "DitDahE2Trigger",
        "DitDahE2DebugSystemBus", "DitDahE2MemoryArbiter", "DitDahE2AxiLite", "DitDahE2Pmp",
        "DitDahE2TcmInterface", "DitDahE2InstructionCache", "DitDahE2Fpu", "DitDahE2FpuUnit",
        "DitDahE2Counters", "DitDahE2MemoryProtection", "DitDahE2Fetch", "DitDahE2BranchPrediction"]
GENERATORS = {"DitDahE2DebugModule": "DebugModule", "DitDahE2DebugSystemBus": "DebugSystemBus",
              "DitDahE2MemoryArbiter": "MemoryArbiter", "DitDahE2AxiLite": "AxiLite", "DitDahE2Pmp": "Pmp",
              "DitDahE2TcmInterface": "TcmInterface", "DitDahE2InstructionCache": "InstructionCache",
              "DitDahE2Fpu": "Fpu", "DitDahE2FpuUnit": "FpuUnit", "DitDahE2Counters": "Counters",
              "DitDahE2MemoryProtection": "MemoryProtection", "DitDahE2Fetch": "Fetch",
              "DitDahE2BranchPrediction": "BranchPrediction"}


def configuration(value):
    fields = {"resetVector", "enableM", "enableC", "protectedMode", "enableDebug", "enableA",
              "enableZba", "enableZbb", "enableZbs", "enableJtag", "jtagIdcode", "triggerCount",
              "enableSba", "multiplyBitsPerCycle", "axiConcurrent", "branchPrediction",
              "enableFormalLayers", "enableTcm", "itcmBase", "itcmSize", "dtcmBase", "dtcmSize",
              "enableFpu", "iCacheBytes", "enableTrace", "enableDft", "enableWarmReset",
              "enableBootStraps", "enableNmi", "enableAlwaysOnClock", "enableCoreStatus"}
    if not isinstance(value, dict) or value.keys() - fields:
        raise ValueError("Unknown core configuration field")
    enable_c = value.get("enableC", True)
    if type(enable_c) is not bool:
        raise ValueError("enableC must be a Boolean")
    reset = value.get("resetVector", 0)
    if type(reset) is not int or not 0 <= reset <= 0xFFFFFFFF or reset % (2 if enable_c else 4):
        raise ValueError("resetVector must be unsigned RV32 and satisfy instruction alignment")
    enable_m = value.get("enableM", True)
    if type(enable_m) is not bool:
        raise ValueError("enableM must be a Boolean")
    multiply_bits = value.get("multiplyBitsPerCycle", 4)
    if type(multiply_bits) is not int or multiply_bits not in (1, 2, 4):
        raise ValueError("multiplyBitsPerCycle must be one, two or four")
    protected = value.get("protectedMode", False)
    if type(protected) is not bool:
        raise ValueError("protectedMode must be a Boolean")
    debug = value.get("enableDebug", False)
    if type(debug) is not bool:
        raise ValueError("enableDebug must be a Boolean")
    sba = value.get("enableSba", False)
    if type(sba) is not bool:
        raise ValueError("enableSba must be a Boolean")
    if sba and not debug:
        raise ValueError("enableSba requires enableDebug")
    axi_concurrent = value.get("axiConcurrent", True)
    if type(axi_concurrent) is not bool:
        raise ValueError("axiConcurrent must be a Boolean")
    branch_prediction = value.get("branchPrediction", True)
    if type(branch_prediction) is not bool:
        raise ValueError("branchPrediction must be a Boolean")
    trigger_count = value.get("triggerCount", 0)
    if type(trigger_count) is not int or trigger_count not in (0, 2):
        raise ValueError("triggerCount must be zero or two")
    if trigger_count and not debug:
        raise ValueError("triggerCount=2 requires enableDebug")
    atomic = value.get("enableA", False)
    if type(atomic) is not bool:
        raise ValueError("enableA must be a Boolean")
    bits = {"enable" + name: value.get("enable" + name, False) for name in BIT_INSTRUCTIONS}
    if any(type(enabled) is not bool for enabled in bits.values()):
        raise ValueError("Bit extension options must be Boolean")
    enable_boot_straps = value.get("enableBootStraps", False)
    if type(enable_boot_straps) is not bool:
        raise ValueError("enableBootStraps must be a Boolean")
    jtag = value.get("enableJtag", False)
    if type(jtag) is not bool:
        raise ValueError("enableJtag must be a Boolean")
    idcode = value.get("jtagIdcode")
    if idcode is not None and (type(idcode) is not int or not 0 < idcode <= 0xFFFFFFFF or not idcode & 1):
        raise ValueError("jtagIdcode must be an odd unsigned 32-bit integer")
    if jtag and not debug:
        raise ValueError("enableJtag requires enableDebug")
    if jtag and not enable_boot_straps and idcode is None:
        raise ValueError("enableJtag requires an explicit jtagIdcode")
    formal_layers = value.get("enableFormalLayers", False)
    if type(formal_layers) is not bool:
        raise ValueError("enableFormalLayers must be a Boolean")
    enable_tcm = value.get("enableTcm", False)
    if type(enable_tcm) is not bool:
        raise ValueError("enableTcm must be a Boolean")
    itcm_base = value.get("itcmBase", 0x00010000)
    itcm_size = value.get("itcmSize", 0x00004000)
    dtcm_base = value.get("dtcmBase", 0x20010000)
    dtcm_size = value.get("dtcmSize", 0x00008000)
    if enable_tcm:
        for name, val in (("itcmBase", itcm_base), ("itcmSize", itcm_size),
                          ("dtcmBase", dtcm_base), ("dtcmSize", dtcm_size)):
            if type(val) is not int or val < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if itcm_size == 0 and dtcm_size == 0:
            raise ValueError("enableTcm requires non-zero itcmSize or dtcmSize")
        for label, base, size in (("ITCM", itcm_base, itcm_size), ("DTCM", dtcm_base, dtcm_size)):
            if size > 0 and (base > 0xFFFFFFFF or (base & 3) or (size & 3) or base + size > 0x100000000):
                raise ValueError(f"{label} region must be word-aligned and fit RV32")
        if itcm_size > 0 and dtcm_size > 0 and not (itcm_base + itcm_size <= dtcm_base or dtcm_base + dtcm_size <= itcm_base):
            raise ValueError("ITCM and DTCM regions must not overlap")
    enable_fpu = value.get("enableFpu", False)
    if type(enable_fpu) is not bool:
        raise ValueError("enableFpu must be a Boolean")
    icache_bytes = value.get("iCacheBytes", 0)
    if type(icache_bytes) is not int or icache_bytes not in (0, 4096, 8192):
        raise ValueError("iCacheBytes must be 0, 4096, or 8192")
    if enable_tcm and icache_bytes > 0:
        for label, base, size in (("ITCM", itcm_base, itcm_size), ("DTCM", dtcm_base, dtcm_size)):
            if size > 0 and ((base & 15) or (size & 15)):
                raise ValueError(f"{label} region must be 16-byte aligned when iCacheBytes > 0")
    enable_trace = value.get("enableTrace", True)
    if type(enable_trace) is not bool:
        raise ValueError("enableTrace must be a Boolean")
    enable_dft = value.get("enableDft", False)
    if type(enable_dft) is not bool:
        raise ValueError("enableDft must be a Boolean")
    enable_warm_reset = value.get("enableWarmReset", False)
    if type(enable_warm_reset) is not bool:
        raise ValueError("enableWarmReset must be a Boolean")
    enable_nmi = value.get("enableNmi", False)
    if type(enable_nmi) is not bool:
        raise ValueError("enableNmi must be a Boolean")
    enable_aon_clock = value.get("enableAlwaysOnClock", False)
    if type(enable_aon_clock) is not bool:
        raise ValueError("enableAlwaysOnClock must be a Boolean")
    enable_core_status = value.get("enableCoreStatus", False)
    if type(enable_core_status) is not bool:
        raise ValueError("enableCoreStatus must be a Boolean")
    result = {"resetVector": reset, "enableM": enable_m, "enableC": enable_c, "protectedMode": protected,
              "enableDebug": debug, "enableA": atomic, "multiplyBitsPerCycle": multiply_bits,
              "axiConcurrent": axi_concurrent, "branchPrediction": branch_prediction, **bits}
    if jtag or idcode is not None:
        result |= {"enableJtag": jtag, "jtagIdcode": idcode}
    if trigger_count:
        result["triggerCount"] = trigger_count
    if sba:
        result["enableSba"] = True
    if formal_layers:
        result["enableFormalLayers"] = True
    if enable_tcm:
        result |= {"enableTcm": True, "itcmBase": itcm_base, "itcmSize": itcm_size,
                   "dtcmBase": dtcm_base, "dtcmSize": dtcm_size}
    if enable_fpu:
        result["enableFpu"] = True
    if icache_bytes:
        result["iCacheBytes"] = icache_bytes
    if not enable_trace:
        result["enableTrace"] = False
    if enable_dft:
        result["enableDft"] = True
    if enable_warm_reset:
        result["enableWarmReset"] = True
    if enable_boot_straps:
        result["enableBootStraps"] = True
    if enable_nmi:
        result["enableNmi"] = True
    if enable_aon_clock:
        result["enableAlwaysOnClock"] = True
    if enable_core_status:
        result["enableCoreStatus"] = True
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources():
    paths = sorted((ROOT / "ditdah_e2/src").rglob("*.scala"))
    paths += sorted((ROOT / "ditdah_e2/src").rglob("*.sv"))
    paths += sorted((ROOT / "nix").glob("*.nix"))
    paths += [ROOT / p for p in ("flake.nix", "flake.lock", "scripts/build_rtl.py")]
    return {p.relative_to(ROOT).as_posix(): digest(p) for p in paths}


def is_formal_file(name):
    return "_Formal" in name or "-Formal" in name


def is_dv_file(name):
    return not is_formal_file(name) and (name.endswith("_DV.sv") or name.endswith("-DV.sv") or name.startswith("ref_"))


def write_formal_outputs(formal_files, formal_dir):
    if not formal_files:
        return
    formal_dir.mkdir(exist_ok=True)
    for path in formal_files:
        shutil.copyfile(path, formal_dir / path.name)
    all_formal = sorted(p.name for p in formal_files)
    (formal_dir / "filelist.f").write_text("\n".join(all_formal) + "\n")
    for fname, needle in (
        ("safety.f", ("Formal_Safety", "Formal-Safety")),
        ("assume.f", ("Formal_Assume", "Formal-Assume")),
        ("cover.f", ("Formal_Cover", "Formal-Cover")),
        ("liveness.f", ("Formal_Liveness", "Formal-Liveness")),
    ):
        entries = [n for n in all_formal if any(t in n for t in needle)]
        if entries:
            (formal_dir / fname).write_text("\n".join(entries) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--output", type=Path, default=Path("result/rtl"))
    parser.add_argument("--top", choices=TOPS, default="DitDahE2")
    formal_group = parser.add_mutually_exclusive_group()
    formal_group.add_argument("--formal-layers", action="store_true", default=None)
    formal_group.add_argument("--no-formal-layers", action="store_false", dest="formal_layers")
    args = parser.parse_args()
    raw_cfg = json.loads(args.config.read_text()) if args.config else {}
    if args.formal_layers is not None:
        raw_cfg["enableFormalLayers"] = args.formal_layers
    params = configuration(raw_cfg)
    formal_layers = bool(params.get("enableFormalLayers", False))
    bit_extensions = [name for name in BIT_INSTRUCTIONS if params["enable" + name]]
    inputs = sources()
    with tempfile.TemporaryDirectory(prefix="ditdah-e2-") as directory:
        work = Path(directory)
        (work / "parameters.json").write_text(json.dumps(params) + "\n")
        environment = dict(os.environ, DITDAH_E2_SOURCE=str((ROOT / "ditdah_e2/src").resolve()),
                           DITDAH_E2_GENERATOR=GENERATORS.get(args.top, args.top))
        subprocess.run(["elaborate-ditdah-e2", "design", "parameters.json"],
                       cwd=work, env=environment, check=True)
        subprocess.run(["firld", *map(str, sorted(work.glob("*.mlirbc"))),
                        "--base-circuit", args.top, "--no-mangle", "--emit-bytecode",
                        "-o", str(work / "linked.mlirbc")], check=True)
        lowering_opts = "noAlwaysComb,disallowLocalVariables,locationInfoStyle=none"
        firtool_cmd = ["firtool", str(work / "linked.mlirbc"), "--split-verilog", "-disable-all-randomization"]
        if formal_layers:
            firtool_cmd.append("--verification-flavor=sva")
            lowering_opts = "verifLabels," + lowering_opts
        firtool_cmd += [f"--lowering-options={lowering_opts}", "-o", str(work / "rtl")]
        subprocess.run(firtool_cmd, check=True)
        if sources() != inputs:
            raise RuntimeError("Sources changed during generation")
        formal_files = []
        dv_files = []
        rtl = []
        for path in sorted((work / "rtl").glob("*.sv")):
            if is_formal_file(path.name):
                if formal_layers:
                    formal_files.append(path)
                else:
                    path.unlink()
            elif is_dv_file(path.name):
                dv_files.append(path)
            else:
                rtl.append(path)
        if not rtl or not (work / "rtl" / f"{args.top}.sv").exists():
            raise RuntimeError("Missing generated RTL")
        if (args.top == "DitDahE2" and params.get("iCacheBytes", 0) > 0) or args.top == "DitDahE2InstructionCache":
            rtl.append(ROOT / "ditdah_e2/src/Sram.sv")
        core = args.top == "DitDahE2"
        instructions = INSTRUCTIONS + (A_INSTRUCTIONS if params["enableA"] else []) + (M_INSTRUCTIONS if params["enableM"] else []) + (F_INSTRUCTIONS if params.get("enableFpu") else []) + (FC_INSTRUCTIONS if params.get("enableFpu") and params["enableC"] else []) + (C_INSTRUCTIONS if params["enableC"] else []) + [name for extension in bit_extensions for name in BIT_INSTRUCTIONS[extension]]
        extensions = ["I", "Zicsr", "Zicntr", "Zifencei"] + (["A"] if params["enableA"] else []) + (["M"] if params["enableM"] else []) + (["F"] if params.get("enableFpu") else []) + (["C"] if params["enableC"] else []) + bit_extensions
        manifest = {
            "parameters": params, "top": args.top, "isaComplete": False,
            "instructions": instructions if core else [], "privilegedArchitecture": False,
            "machineTrapHandling": core, "extensions": extensions if core else [],
            "machineInterrupts": ["software", "timer", "external"] if core else [],
            "privilegeModes": (["M", "U"] if params["protectedMode"] else ["M"]) if core else [],
            "pmpEntries": (16 if params["protectedMode"] else 0) if core else 0,
            "debug": (("JTAG DMI" if params.get("enableJtag", False) else "synchronous DMI") if params["enableDebug"] else None) if core else "transport",
            "pipeline": ["F", "X", "M"], "sourceHashes": inputs,
            "rtlHashes": {p.name: digest(p) for p in rtl},
            "firtool": subprocess.check_output(["firtool", "--version"], text=True).strip(),
            "command": "python3 scripts/build_rtl.py" + (f" --top {args.top}" if not core else ""), "exitStatus": 0,
        }
        args.output.mkdir(parents=True, exist_ok=True)
        for stale in args.output.glob("*.sv"):
            stale.unlink()
        for sub in ("formal", "dv"):
            if (args.output / sub).is_dir():
                shutil.rmtree(args.output / sub)
        for path in rtl:
            shutil.copyfile(path, args.output / path.name)
        if dv_files:
            dv_dir = args.output / "dv"
            dv_dir.mkdir(exist_ok=True)
            for path in dv_files:
                shutil.copyfile(path, dv_dir / path.name)
            dv_list = sorted(p.name for p in dv_files if not p.name.startswith("ref_"))
            if dv_list:
                (dv_dir / "filelist.f").write_text("\n".join(dv_list) + "\n")
        write_formal_outputs(formal_files, args.output / "formal")
        (args.output / "filelist.f").write_text("\n".join(p.name for p in rtl) + "\n")
        (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Generated {args.top} RTL")


if __name__ == "__main__":
    main()
