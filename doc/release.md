# Release RTL

The [release workflow](../.github/workflows/release.yml) packages four production SystemVerilog (`.sv`) profiles defined in [release/profiles.json](../release/profiles.json) and `SHA256SUMS` (five assets total).
Every profile targets `DitDahE2` with `enableTrace=false` and `enableFormalLayers=false`, and extracts into `ditdah-e2-<version>-<profile>/` containing `.sv` sources, `filelist.f`, `manifest.json` (`isaComplete: false`), and `LICENSE`.

| Profile | Archive | Summary |
| --- | --- | --- |
| `minimal` | `ditdah-e2-<version>-minimal.tar.gz` | RV32IMC + Zicsr/Zicntr/Zifencei; M mode; no FPU, TCM, I-cache or Debug |
| `motor-control` | `ditdah-e2-<version>-motor-control.tar.gz` | RV32IMFC + Zba/Zbb/Zbs; M mode; 16 KiB ITCM (reset `0x00010000`), 32 KiB DTCM, Debug/JTAG |
| `rtos` | `ditdah-e2-<version>-rtos.tar.gz` | RV32IMAC + Zba/Zbb/Zbs; M/U, PMP16; 8 KiB I-cache, Debug/JTAG/SBA |
| `full` | `ditdah-e2-<version>-full.tar.gz` | `rtos` + FPU, ITCM/DTCM, 2 triggers, DFT (`DitDahE2ClockMux.sv`), warm reset, boot straps, NMI, AON clock, core status |

## Migration and integration

- `v0.1.0` to `v0.2.0`: `ditdah-e2-v0.1.0-rtl.tar.gz` (with trace outputs) migrates to `ditdah-e2-<version>-minimal.tar.gz` after removing `retire_*`, `debugExecution_*`, `interrupt_*`, and `mulDiv_*` connections. `ditdah-e2-v0.1.0-local-sram-rtl.tar.gz` (`DitDahE2PlatformBlock`) is omitted because the evaluation platforms currently require `enableTrace=true`.
- Archives deliver SystemVerilog (`.sv`) verified after extraction with Verilator and Icarus Verilog (`-g2012`); Verilog-2001 compatibility and physical signoff are not claimed.
- `rtos` and `full` bundle behavioral `Sram.sv` (`DitDahE2Sram`: `2048x32` data, `512x24` tag, 1-cycle synchronous read preserving the prior word on simultaneous read/write). Replace `DitDahE2Sram` with FPGA BRAM or foundry SRAM macros before implementation.
- `rtos` and `full` enable `A` atomics and require external atomic-capable memory for shared locks; in `full`, private TCM faults on atomic requests. `jtagIdcode=1` is a placeholder; configure a vendor IDCODE or drive `jtagIdcode` via boot straps in `full`.

## Preflight

Run `nix develop . -c make verify-compliance` and review the verification records for the release commit.
Dispatch the release workflow on `main` with `gh workflow run release.yml --ref main`.
The manual run checks REUSE 3.3 licensing, runs script unit tests, builds all four archives, runs zero-leak audits, and lints every extracted archive with Verilator and Icarus Verilog.
A successful run also stores the pinned toolchain in the Actions cache on `main`.
Use `gh run view RUN_ID --json headSha --jq .headSha` to identify the tested commit, and `gh run download RUN_ID -n rtl-release` to inspect the archives.

## Publish a version

Set `commit` to the tested commit and `version` to a tag in `vMAJOR.MINOR.PATCH` form.
Sign the tag with the maintainer's registered release key:

```sh
git tag -s "$version" "$commit" -m "DitDah-E2 $version"
git verify-tag "$version"
git push --no-follow-tags origin "refs/tags/$version"
```

The publish job creates a draft, uploads all four archives and `SHA256SUMS`, and verifies all five remote SHA-256 digests before publishing the draft.
Use `gh run watch` to follow the release run.

For a transient publication failure, rerun the failed job with `gh run rerun RUN_ID --failed`.
The job keeps matching files and uploads missing files; remove incomplete or mismatched files from the draft before retrying.
If the Actions artifact expires after seven days, rerun all jobs with `gh run rerun RUN_ID`.

Download all four archives and `SHA256SUMS` into one directory and run `sha256sum -c SHA256SUMS`.
