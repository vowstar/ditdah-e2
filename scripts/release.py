# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT

"""Build portable RTL archives and publish verified GitHub Release assets."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
import time

import build_rtl


ROOT = Path(__file__).resolve().parents[1]
TOP = "DitDahE2"
PROFILES_PATH = ROOT / "release" / "profiles.json"

BASE_STATUS_PORTS = frozenset({
    "status_sleeping",
    "status_loadUse",
    "status_forward",
    "status_redirect",
    "status_memoryWait",
})
EXTENDED_STATUS_PORTS = frozenset({
    "status_halted",
    "status_lockup",
    "status_debugWake",
})
FORBIDDEN_PORT_PREFIXES = (
    "trace_",
    "rvfi_",
    "retire_",
    "debugExecution_",
    "interrupt_",
    "mulDiv_",
)
FORBIDDEN_FILENAME_TOKENS = (
    "_DV.sv",
    "-DV.sv",
    "_Formal",
    "-Formal",
    "layers-",
    "ref_",
    ".dd",
    "Platform",
)
FORBIDDEN_COMMON_TEXT = (
    (re.compile(r"/home/"), "private /home/ path"),
    (re.compile(r"/Users/"), "private /Users/ path"),
    (re.compile(r"/tmp/"), "temporary /tmp/ path"),
    (re.compile(r"/var/tmp/"), "temporary /var/tmp/ path"),
    (re.compile(r"/nix/store/"), "local /nix/store/ path"),
    (re.compile(r"/github/workspace/"), "CI /github/workspace/ path"),
    (re.compile(r"@\["), "CIRCT source locator"),
    (re.compile(r"\bDitDahE2Platform(?:Block|Top)\b"), "platform top reference"),
)
FORBIDDEN_RTL_TEXT = (
    (re.compile(r"(?:_DV|-DV)[.]sv\b"), "DV filename"),
    (re.compile(r"(?:_Formal|-Formal)\b"), "Formal layer reference"),
    (re.compile(r"\blayers-"), "CIRCT layer include"),
    (re.compile(r"\bref_"), "reference model symbol"),
    (re.compile(r"\bassert\s+property\b", re.IGNORECASE), "SVA assert property"),
    (re.compile(r"\bassume\s+property\b", re.IGNORECASE), "SVA assume property"),
    (re.compile(r"\bcover\s+property\b", re.IGNORECASE), "SVA cover property"),
    (re.compile(r"\b(?:assert|assume|cover)\s*\(", re.IGNORECASE), "SV assertion statement"),
    (re.compile(r"(?m)^\s*bind\s+[A-Za-z_]"), "SVA bind statement"),
    (re.compile(r"\btrace_"), "trace signal"),
    (re.compile(r"\brvfi_", re.IGNORECASE), "RVFI signal"),
    (re.compile(r"\bhwTrace", re.IGNORECASE), "hardware trace signal"),
    (re.compile(r"\bretire_"), "retire trace signal"),
    (re.compile(r"\bdebugExecution_"), "debug execution trace signal"),
    (re.compile(r"\binterrupt_"), "interrupt trace signal"),
    (re.compile(r"\bmulDiv_"), "multiply/divide trace signal"),
)
HEX_SHA256 = re.compile(r"[0-9a-f]{64}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_profiles(path=None):
    source = PROFILES_PATH if path is None else Path(path)
    raw = json.loads(source.read_text())
    if not isinstance(raw, dict) or not raw:
        raise ValueError("Release profiles must be a non-empty JSON object")
    profiles = {}
    seen_configs = set()
    for name, config in raw.items():
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
            raise ValueError(f"Invalid release profile name: {name!r}")
        if not isinstance(config, dict):
            raise ValueError(f"Profile {name} must be a JSON object")
        if config.get("enableTrace") is not False:
            raise ValueError(f"Profile {name} must explicitly set enableTrace=false")
        if config.get("enableFormalLayers") is not False:
            raise ValueError(f"Profile {name} must explicitly set enableFormalLayers=false")
        normalized = build_rtl.configuration(config)
        if normalized.get("enableTrace") is not False or normalized.get("enableFormalLayers", False):
            raise ValueError(f"Profile {name} must disable trace and formal layers")
        key = json.dumps(normalized, sort_keys=True)
        if key in seen_configs:
            raise ValueError(f"Duplicate release profile configuration: {name}")
        seen_configs.add(key)
        profiles[name] = config
    return profiles


def archive_stem(version, profile):
    return f"ditdah-e2-{version}-{profile}"


def archive_name(version, profile):
    return f"{archive_stem(version, profile)}.tar.gz"


def asset_names(version, profiles=None):
    names = load_profiles().keys() if profiles is None else profiles
    return tuple(archive_name(version, profile) for profile in names) + ("SHA256SUMS",)


def checksums(directory, names):
    return "".join(f"{digest((directory / name).read_bytes())}  {name}\n" for name in names)


def asset_digests(directory, version, profiles=None):
    names = asset_names(version, profiles)
    entries = list(directory.iterdir())
    if {path.name for path in entries} != set(names) or any(
        path.is_symlink() or not path.is_file() for path in entries
    ):
        raise ValueError("Unexpected release files")
    if (directory / "SHA256SUMS").read_text() != checksums(directory, names[:-1]):
        raise ValueError("Release checksums do not match the archives")
    return {name: "sha256:" + digest((directory / name).read_bytes()) for name in names}


def parse_module_ports(text, module_name):
    headers = re.findall(rf"\bmodule\s+{re.escape(module_name)}\s*\((.*?)\);", text, re.S)
    if len(headers) != 1:
        raise ValueError(f"Expected one {module_name} module header")
    body = re.sub(r"/\*.*?\*/", "", headers[0], flags=re.S)
    body = re.sub(r"//[^\n]*", "", body)
    ports, direction = [], None
    for token in body.split(","):
        token = " ".join(token.split())
        if not token:
            continue
        explicit = re.fullmatch(
            r"(input|output|inout)(?:\s+(?:wire|logic|reg))?\s*(?:\[[^\]]+\])?\s*([A-Za-z_]\w*)",
            token,
        )
        if explicit:
            direction, name = explicit.groups()
        elif direction and re.fullmatch(r"[A-Za-z_]\w*", token):
            name = token
        else:
            raise ValueError(f"Unsupported port declaration in {module_name}: {token}")
        ports.append((direction, name))
    names = [name for _, name in ports]
    if len(set(names)) != len(names):
        raise ValueError(f"Duplicate port in {module_name}")
    return ports


def audit_top_ports(top_text, parameters):
    ports = parse_module_ports(top_text, TOP)
    names = {name for _, name in ports}
    allowed_status = BASE_STATUS_PORTS | (
        EXTENDED_STATUS_PORTS if parameters.get("enableCoreStatus") else frozenset()
    )
    for _, name in ports:
        lower = name.lower()
        for prefix in FORBIDDEN_PORT_PREFIXES:
            if name.startswith(prefix) or lower.startswith(prefix.lower()):
                raise ValueError(f"Forbidden top-level port: {name}")
        if name.startswith("status_") and name not in allowed_status:
            raise ValueError(f"Unexpected status port: {name}")
    if not (BASE_STATUS_PORTS <= names):
        raise ValueError("Missing required base status ports")
    expectations = (
        ("enableCoreStatus", EXTENDED_STATUS_PORTS, bool(parameters.get("enableCoreStatus"))),
        ("enableDft", {"dft_testMode", "dft_scanEnable"}, bool(parameters.get("enableDft"))),
        ("enableWarmReset", {"warmReset_reset"}, bool(parameters.get("enableWarmReset"))),
        ("enableAlwaysOnClock", {"aonClock_clock"}, bool(parameters.get("enableAlwaysOnClock"))),
        ("enableNmi", {"nmi", "nmiVector"}, bool(parameters.get("enableNmi"))),
        ("enableBootStraps", {"resetVector", "hartId", "mimpid"}, bool(parameters.get("enableBootStraps"))),
        ("enableJtag", {"jtag_tck", "jtag_tms", "jtag_tdi", "jtag_tdo", "jtag_tdoEnable"},
         bool(parameters.get("enableJtag"))),
        ("enableSba", {"systemBus_request_valid"}, bool(parameters.get("enableSba"))),
        ("enableA", {"reservationClear", "dataDebug"}, bool(parameters.get("enableA"))),
        ("itcm", {"itcm_enable"}, bool(parameters.get("enableTcm") and parameters.get("itcmSize", 0) > 0)),
        ("dtcm", {"dtcm_enable"}, bool(parameters.get("enableTcm") and parameters.get("dtcmSize", 0) > 0)),
    )
    for label, group, enabled in expectations:
        present = bool(group & names)
        all_present = group <= names
        if enabled and not all_present:
            raise ValueError(f"Missing expected {label} ports on {TOP}")
        if not enabled and present:
            raise ValueError(f"Unexpected {label} ports on {TOP}")


def audit_staged_files(files, parameters):
    modules = {}
    sv_names = []
    for name, data in sorted(files.items()):
        for token in FORBIDDEN_FILENAME_TOKENS:
            if token in name:
                raise ValueError(f"Forbidden filename in release archive: {name}")
        text = data.decode("utf-8")
        for pattern, label in FORBIDDEN_COMMON_TEXT:
            if pattern.search(text):
                raise ValueError(f"Leaked {label} in {name}")
        if name.endswith(".sv") or name == "filelist.f":
            for pattern, label in FORBIDDEN_RTL_TEXT:
                if pattern.search(text):
                    raise ValueError(f"Leaked {label} in {name}")
        if name.endswith(".sv"):
            sv_names.append(name)
            found = re.findall(r"(?m)^\s*module\s+([A-Za-z_][A-Za-z0-9_$]*)\b", text)
            if not found:
                raise ValueError(f"No module declaration found in {name}")
            for module in found:
                if module in modules:
                    raise ValueError(f"Duplicate module {module} in {name} and {modules[module]}")
                modules[module] = name
    if TOP not in modules or f"{TOP}.sv" not in files:
        raise ValueError(f"Missing top module {TOP}")
    has_icache = parameters.get("iCacheBytes", 0) > 0
    if has_icache and ("Sram.sv" not in files or "DitDahE2InstructionCache.sv" not in files):
        raise ValueError("I-cache profile is missing Sram.sv or DitDahE2InstructionCache.sv")
    if not has_icache and "Sram.sv" in files:
        raise ValueError("Unexpected Sram.sv in profile without I-cache")
    has_clock_mux = bool(parameters.get("enableJtag") and parameters.get("enableDft"))
    if has_clock_mux and "DitDahE2ClockMux.sv" not in files:
        raise ValueError("JTAG+DFT profile is missing DitDahE2ClockMux.sv")
    if not has_clock_mux and "DitDahE2ClockMux.sv" in files:
        raise ValueError("Unexpected DitDahE2ClockMux.sv in profile without JTAG+DFT")
    audit_top_ports(files[f"{TOP}.sv"].decode("utf-8"), parameters)


def verify_archive(path, profile, config, version, commit, *, run_linters=True):
    expected_params = build_rtl.configuration(config)
    if expected_params.get("enableTrace") is not False or expected_params.get("enableFormalLayers", False):
        raise ValueError(f"Release profile {profile} must disable trace and formal layers")
    prefix = archive_stem(version, profile)
    extracted = {}
    with tarfile.open(path, "r:gz") as pack:
        members = pack.getmembers()
        if not members:
            raise ValueError(f"Archive {path.name} is empty")
        seen = set()
        for member in members:
            if not member.isreg():
                raise ValueError(f"Non-regular archive member: {member.name}")
            if member.name in seen:
                raise ValueError(f"Duplicate archive member: {member.name}")
            if member.name.startswith("/") or "\\" in member.name:
                raise ValueError(f"Unsafe archive member path: {member.name}")
            parts = PurePosixPath(member.name).parts
            if len(parts) != 2 or parts[0] != prefix or ".." in parts:
                raise ValueError(f"Archive member escapes {prefix}/: {member.name}")
            if member.name != f"{prefix}/{parts[1]}":
                raise ValueError(f"Non-canonical archive member path: {member.name}")
            seen.add(member.name)
            handle = pack.extractfile(member)
            if handle is None:
                raise ValueError(f"Unable to read archive member: {member.name}")
            extracted[parts[1]] = handle.read()

    required_meta = {"LICENSE", "filelist.f", "manifest.json"}
    if not (required_meta <= extracted.keys()):
        raise ValueError(f"Archive {path.name} is missing required metadata files")
    manifest = json.loads(extracted["manifest.json"].decode("utf-8"))
    if manifest.get("profile") != profile or manifest.get("version") != version or manifest.get("sourceCommit") != commit:
        raise ValueError(f"Archive manifest identity mismatch for {profile}")
    if manifest.get("top") != TOP or manifest.get("isaComplete") is not False:
        raise ValueError(f"Archive manifest top or isaComplete invalid for {profile}")
    if manifest.get("parameters") != expected_params:
        raise ValueError(f"Archive manifest parameters differ from profile {profile}")
    source_hashes = manifest.get("sourceHashes")
    if not isinstance(source_hashes, dict) or not source_hashes or any(
        not isinstance(k, str) or not isinstance(v, str) or not HEX_SHA256.fullmatch(v)
        for k, v in source_hashes.items()
    ):
        raise ValueError(f"Invalid sourceHashes in archive manifest for {profile}")
    rtl_hashes = manifest.get("rtlHashes")
    if not isinstance(rtl_hashes, dict) or not rtl_hashes:
        raise ValueError(f"Invalid rtlHashes in archive manifest for {profile}")

    names = extracted["filelist.f"].decode("utf-8").splitlines()
    if len(set(names)) != len(names) or names != sorted(rtl_hashes) or f"{TOP}.sv" not in names:
        raise ValueError(f"Invalid filelist.f in archive for {profile}")
    if extracted.keys() != set(names) | required_meta:
        raise ValueError(f"Archive {path.name} contains unexpected or missing files")
    for name in names:
        if not re.fullmatch(r"[a-zA-Z0-9_]+[.]sv", name):
            raise ValueError(f"Invalid Verilog filename in archive: {name}")
        if digest(extracted[name]) != rtl_hashes[name]:
            raise ValueError(f"Extracted RTL hash mismatch: {name}")

    audit_staged_files(extracted, expected_params)

    if run_linters:
        with tempfile.TemporaryDirectory(prefix="ditdah-e2-verify-") as scratch:
            root_dir = Path(scratch) / prefix
            root_dir.mkdir()
            for name, data in extracted.items():
                (root_dir / name).write_bytes(data)
            subprocess.run(
                ["verilator", "--lint-only", "--top-module", TOP, "-f", "filelist.f"],
                cwd=root_dir, check=True,
            )
            subprocess.run(
                ["iverilog", "-g2012", "-tnull", "-s", TOP, "-f", "filelist.f"],
                cwd=root_dir, check=True,
            )


def archive(output, build, profile, config, version, commit, *, run_linters=True):
    report = json.loads((build / "manifest.json").read_bytes())
    if report.get("top") != TOP or type(report.get("exitStatus")) is not int or report["exitStatus"] != 0:
        raise ValueError(f"Invalid build manifest for {profile}")
    if report.get("isaComplete") is not False:
        raise ValueError(f"Build manifest must record isaComplete=false for {profile}")

    expected = build_rtl.configuration(config)
    if expected.get("enableTrace") is not False or expected.get("enableFormalLayers", False):
        raise ValueError(f"Profile {profile} must disable trace and formal layers")
    if report.get("parameters") != expected:
        raise ValueError(f"Release configuration differs from profile {profile}")

    if report.get("sourceHashes") != build_rtl.sources():
        raise ValueError(f"Source hashes differ from the current repository tree for {profile}")

    for forbidden_dir in ("dv", "formal"):
        if (build / forbidden_dir).exists():
            raise ValueError(f"Build output must not contain {forbidden_dir}/ for {profile}")

    names = (build / "filelist.f").read_text().splitlines()
    if len(set(names)) != len(names) or names != sorted(report["rtlHashes"]) or f"{TOP}.sv" not in names:
        raise ValueError(f"Invalid Verilog file list for {profile}")

    files = {}
    for name in names:
        if not re.fullmatch(r"[a-zA-Z0-9_]+[.]sv", name):
            raise ValueError(f"Invalid Verilog filename: {name}")
        path = build / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Invalid Verilog file entry: {name}")
        files[name] = path.read_bytes()
        if digest(files[name]) != report["rtlHashes"][name]:
            raise ValueError(f"Verilog hash differs from manifest: {name}")

    manifest = {
        "profile": profile,
        "version": version,
        "sourceCommit": commit,
        "top": TOP,
        "isaComplete": False,
        "parameters": report["parameters"],
        "extensions": report["extensions"],
        "privilegeModes": report["privilegeModes"],
        "pmpEntries": report["pmpEntries"],
        "debug": report["debug"],
        "sourceHashes": report["sourceHashes"],
        "rtlHashes": report["rtlHashes"],
        "firtool": report["firtool"],
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    files["LICENSE"] = (ROOT / "LICENSE").read_bytes()
    files["filelist.f"] = (build / "filelist.f").read_bytes()

    audit_staged_files(files, expected)

    prefix = archive_stem(version, profile)
    with output.open("xb") as stream, gzip.GzipFile(
        fileobj=stream, filename="", mode="wb", mtime=0,
    ) as compressed, tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as pack:
        for name, data in sorted(files.items()):
            entry = tarfile.TarInfo(f"{prefix}/{name}")
            entry.size = len(data)
            entry.mode = 0o644
            entry.mtime = 0
            entry.uid = 0
            entry.gid = 0
            entry.uname = ""
            entry.gname = ""
            pack.addfile(entry, io.BytesIO(data))

    verify_archive(output, profile, config, version, commit, run_linters=run_linters)


def build_release(output, version, profiles_path=None):
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("Release output directory must be empty")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT):
        raise ValueError("Release build requires a clean checkout")
    profiles = load_profiles(profiles_path)
    archives = []
    with tempfile.TemporaryDirectory(prefix="ditdah-e2-release-") as scratch:
        scratch = Path(scratch)
        for profile, config in profiles.items():
            cfg_path = scratch / f"{profile}.json"
            build_dir = scratch / profile
            cfg_path.write_text(json.dumps(config, indent=2, sort_keys=True) + "\n")
            subprocess.run(
                [sys.executable, ROOT / "scripts" / "build_rtl.py",
                 "--top", TOP, "--config", cfg_path, "--no-formal-layers", "--output", build_dir],
                cwd=ROOT, check=True,
            )
            name = archive_name(version, profile)
            archive(output / name, build_dir, profile, config, version, commit)
            archives.append(name)
    (output / "SHA256SUMS").write_text(checksums(output, archives))
    asset_digests(output, version, profiles.keys())


def _profile_summary(config):
    params = build_rtl.configuration(config)
    isa = "RV32I"
    if params["enableM"]:
        isa += "M"
    if params["enableA"]:
        isa += "A"
    if params.get("enableFpu"):
        isa += "F"
    if params["enableC"]:
        isa += "C"
    isa += "_Zicsr_Zicntr_Zifencei"
    for ext in ("Zba", "Zbb", "Zbs"):
        if params["enable" + ext]:
            isa += f"_{ext}"
    features = ["M/U, PMP16" if params["protectedMode"] else "M mode"]
    if params.get("iCacheBytes", 0):
        features.append(f"{params['iCacheBytes'] // 1024} KiB I-cache")
    if params.get("enableTcm"):
        tcm = f"{params['itcmSize'] // 1024} KiB ITCM / {params['dtcmSize'] // 1024} KiB DTCM"
        if params["resetVector"] and not params.get("enableBootStraps"):
            tcm += f" (reset `0x{params['resetVector']:08x}`)"
        features.append(tcm)
    if params["enableDebug"]:
        dbg = "Debug"
        if params.get("enableJtag"):
            dbg += "/JTAG"
        if params.get("enableSba"):
            dbg += "/SBA"
        if params.get("triggerCount"):
            dbg += f", {params['triggerCount']} triggers"
        features.append(dbg)
    if params.get("enableDft"):
        features.append("DFT/ClockMux")
    extras = [
        label for field, label in (
            ("enableWarmReset", "warm reset"),
            ("enableBootStraps", "boot straps"),
            ("enableNmi", "NMI"),
            ("enableAlwaysOnClock", "AON clock"),
            ("enableCoreStatus", "core status"),
        ) if params.get(field)
    ]
    if extras:
        features.append(", ".join(extras))
    return f"`{isa}`; " + "; ".join(features)


def release_notes(version, profiles=None):
    loaded = load_profiles() if profiles is None else profiles
    rows = "\n".join(
        f"| `{archive_name(version, name)}` | `{TOP}` | {_profile_summary(cfg)} |"
        for name, cfg in loaded.items()
    )
    return (
        "Production SystemVerilog (`.sv`) releases for DitDah-E2 with trace and formal layers disabled.\n\n"
        "| Download | Top module | Profile summary |\n"
        "| --- | --- | --- |\n"
        f"{rows}\n\n"
        "## Migration from v0.1.0\n\n"
        f"- `ditdah-e2-v0.1.0-rtl.tar.gz` (which exposed trace outputs) migrates to "
        f"`{archive_name(version, 'minimal')}` after removing `retire_*`, `debugExecution_*`, "
        "`interrupt_*`, and `mulDiv_*` connections.\n"
        "- `ditdah-e2-v0.1.0-local-sram-rtl.tar.gz` (`DitDahE2PlatformBlock`) is omitted because the "
        "evaluation platform currently requires `enableTrace=true`; stay on `v0.1.0` or build the "
        "platform from source when needed.\n\n"
        "## Integration notes\n\n"
        "- Archives deliver SystemVerilog (`.sv`) with `filelist.f`, `manifest.json` (`isaComplete: false`), "
        "and `LICENSE` under `ditdah-e2-<version>-<profile>/`; Verilog-2001 compatibility and physical "
        "signoff are not claimed.\n"
        "- `rtos` and `full` bundle behavioral `Sram.sv` (`DitDahE2Sram`) for the 8 KiB I-cache "
        "(`2048x32` data, `512x24` tag, 1-cycle synchronous read preserving the prior word on simultaneous "
        "read/write); replace with FPGA BRAM or foundry SRAM macros before implementation.\n"
        "- `rtos` and `full` enable `A` atomics and require external atomic-capable memory for shared "
        "locks; in `full`, private TCM faults on atomic requests.\n"
        "- `jtagIdcode=1` is a placeholder; configure a vendor IDCODE or drive `jtagIdcode` via boot "
        "straps in `full`.\n\n"
        "Download `SHA256SUMS` beside the four archives and run `sha256sum -c SHA256SUMS`.\n"
    )


def gh_json(*args):
    return json.loads(subprocess.check_output(["gh", "api", *args]))


def require_tag(repo, version, tag_object):
    ref = gh_json(f"repos/{repo}/git/ref/tags/{version}")["object"]
    if ref["type"] != "tag" or ref["sha"] != tag_object:
        raise ValueError("Remote tag differs from the verified tag")


def find_release(repo, version):
    pages = gh_json(f"repos/{repo}/releases", "--paginate", "--slurp")
    return next((release for page in pages for release in page if release["tag_name"] == version), None)


def release_assets(repo, release_id):
    pages = gh_json(f"repos/{repo}/releases/{release_id}/assets", "--paginate", "--slurp")
    assets = {}
    for page in pages:
        for asset in page:
            name = asset["name"]
            if name in assets or asset["state"] != "uploaded":
                raise ValueError(f"Incomplete or duplicate release asset: {name}")
            assets[name] = asset["digest"]
    return assets


def publish(directory, version, repo, tag_object, profiles_path=None):
    profiles = load_profiles(profiles_path)
    expected = asset_digests(directory, version, profiles.keys())
    title = f"DitDah-E2 {version}"
    notes = release_notes(version, profiles)
    require_tag(repo, version, tag_object)
    release = find_release(repo, version)
    if release is None:
        subprocess.run(
            ["gh", "release", "create", version, "--repo", repo, "--verify-tag", "--draft",
             "--title", title, "--notes", notes], check=True,
        )
        for delay in (0, 1, 2, 4, 8):
            if delay:
                time.sleep(delay)
            release = find_release(repo, version)
            if release is not None:
                break
    if release is None:
        raise RuntimeError(f"Release draft {version} is absent from the release list")
    if release["name"] != title or (release.get("body") or "").rstrip() != notes.rstrip():
        raise ValueError("GitHub Release title or notes differ from the prepared text")
    assets = release_assets(repo, release["id"])
    if any(expected.get(name) != value for name, value in assets.items()):
        raise ValueError("GitHub Release contains unexpected files or digests")
    missing = expected.keys() - assets.keys()
    if missing and release["draft"]:
        subprocess.run(
            ["gh", "release", "upload", version, "--repo", repo,
             *(directory / name for name in sorted(missing))], check=True,
        )
        assets = release_assets(repo, release["id"])
    if assets != expected:
        raise ValueError("GitHub Release asset verification failed")
    if release["draft"]:
        require_tag(repo, version, tag_object)
        published = gh_json(
            f"repos/{repo}/releases/{release['id']}", "--method", "PATCH",
            "-f", f"tag_name={version}", "-F", "draft=false",
        )
        if published["draft"] or published["tag_name"] != version:
            raise ValueError("GitHub did not confirm publication of the verified release")
    print(f"Verified release assets for {repo} {version}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("build", "publish"):
        arguments = commands.add_parser(command)
        arguments.add_argument("--version", required=True)
        arguments.add_argument("--directory", type=Path, required=True)
        if command == "publish":
            arguments.add_argument("--repo", required=True)
            arguments.add_argument("--tag-object", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)[.](?:0|[1-9][0-9]*)[.](?:0|[1-9][0-9]*)", args.version):
        parser.error("version must have the form vMAJOR.MINOR.PATCH")
    if args.command == "build":
        build_release(args.directory, args.version)
    else:
        if not re.fullmatch(r"[0-9a-f]{40}", args.tag_object):
            parser.error("tag object must be a full object ID")
        publish(args.directory, args.version, args.repo, args.tag_object)


if __name__ == "__main__":
    main()
