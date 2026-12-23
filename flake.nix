# SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
# SPDX-License-Identifier: MIT
{
  description = "DitDah-E2 three-stage embedded processor";
  inputs = {
    zaozi.url = "github:xinpian-tech/zaozi/6124c26ba317498b5e24c75a956611597a6d568a";
    nixpkgs.follows = "zaozi/nixpkgs";
    flake-utils.follows = "zaozi/flake-utils";
  };
  outputs = { self, zaozi, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import ./nix/toolchain.nix { inherit zaozi system; };
        zaoziSyntheke = pkgs.zaozi.zaozi-assembly.overrideAttrs (_: {
          name = "zaozi-syntheke";
          src = zaozi;
          buildPhase = ''
            mill --no-daemon --offline 'syntheke.zaoziBackend.assembly'
          '';
          installPhase = ''
            mkdir -p $out/share/java
            add-determinism -j $NIX_BUILD_CORES out/syntheke/zaoziBackend/assembly.dest/out.jar
            mv out/syntheke/zaoziBackend/assembly.dest/out.jar $out/share/java/elaborator.jar
          '';
        });
        jar = "${zaoziSyntheke}/share/java/elaborator.jar";
        javaLibraryPath = "${pkgs.circt-install}/lib:${pkgs.mlir-install}/lib";
        stdlibSources = [
          "${zaozi}/stdlib/src/TypeUtils.scala"
          "${zaozi}/stdlib/src/Decoupled.scala"
          "${zaozi}/stdlib/src/default/Decoupled.scala"
        ];
        stdlibArgs = pkgs.lib.escapeShellArgs stdlibSources;
        scalaCompileArgs = pkgs.lib.escapeShellArgs [
          "--server=false" "--java-home" "${pkgs.jdk25}"
          "--extra-jars" jar "--scala-version" "3.8.4" "-O=-experimental"
        ];
        runScala = pkgs.writeShellScript "run-ditdah-e2-scala" ''
          set -euo pipefail
          mainClass="$1"
          srcDir="$2"
          shift 2
          if [ "''${1:-}" = "--" ]; then shift; fi
          cacheBase=""
          if [ -z "''${DITDAH_E2_NO_SCALA_CACHE:-}" ]; then
            if [ -n "''${DITDAH_E2_SCALA_CACHE:-}" ]; then
              cacheBase="$DITDAH_E2_SCALA_CACHE"
            elif [ -d "''${HOME:-}" ] && [ -w "''${HOME:-}" ]; then
              cacheBase="''${XDG_CACHE_HOME:-$HOME/.cache}/ditdah-e2-scala"
            fi
          fi
          if [ -n "$cacheBase" ]; then
            mkdir -p "$cacheBase"
            srcHash=$(
              {
                printf '%s\n' "${pkgs.scala-cli}" ${scalaCompileArgs} ${stdlibArgs}
                (cd "$srcDir" && ${pkgs.findutils}/bin/find . -type f -name '*.scala' -print0 \
                  | ${pkgs.coreutils}/bin/sort -z \
                  | ${pkgs.findutils}/bin/xargs -0 ${pkgs.coreutils}/bin/sha256sum)
              } | ${pkgs.coreutils}/bin/sha256sum | ${pkgs.coreutils}/bin/cut -c1-24
            )
            entryDir="$cacheBase/$srcHash"
            lockFile="$cacheBase/$srcHash.lock"
            if [ ! -f "$entryDir/ready" ]; then
              (
                ${pkgs.util-linux}/bin/flock 9
                if [ ! -f "$entryDir/ready" ]; then
                  rm -rf "$entryDir"
                  mkdir -p "$entryDir/ws"
                  trap 'if [ ! -f "$entryDir/ready" ]; then rm -rf "$entryDir"; fi' EXIT
                  ${pkgs.scala-cli}/bin/scala-cli compile --power --offline --print-classpath ${scalaCompileArgs} \
                    --workspace "$entryDir/ws" "$srcDir" ${stdlibArgs} \
                    | ${pkgs.coreutils}/bin/tail -n 1 > "$entryDir/cp.txt"
                  test -s "$entryDir/cp.txt"
                  touch "$entryDir/ready"
                fi
              ) 9>"$lockFile"
            fi
            cpStr=$(<"$entryDir/cp.txt")
            exec ${pkgs.jdk25}/bin/java \
              --enable-native-access=ALL-UNNAMED \
              --enable-preview \
              -Djava.library.path=${javaLibraryPath} \
              -cp "$cpStr" \
              "$mainClass" "$@"
          fi
          scratch="''${TMPDIR:-/tmp}"
          work=$(mktemp -d "$scratch/ditdah-e2-scala-XXXXXX")
          trap 'rm -rf "$work"' EXIT
          ${pkgs.scala-cli}/bin/scala-cli run --power --offline ${scalaCompileArgs} \
            --java-opt --enable-native-access=ALL-UNNAMED \
            --java-opt --enable-preview \
            --java-opt "-Djava.library.path=${javaLibraryPath}" \
            --workspace "$work" --main-class "$mainClass" \
            "$srcDir" ${stdlibArgs} -- "$@"
        '';
        elaborate = pkgs.writeShellScriptBin "elaborate-ditdah-e2" ''
          exec ${runScala} "ditdah_e2.''${DITDAH_E2_GENERATOR:-DitDahE2}" "$DITDAH_E2_SOURCE" -- "$@"
        '';
        synthekePlatform = pkgs.writeShellScriptBin "syntheke-ditdah-e2" ''
          srcDir="''${DITDAH_E2_SOURCE:-}"
          if [ -z "$srcDir" ]; then
            echo "syntheke-ditdah-e2: DITDAH_E2_SOURCE must be set to ditdah_e2/src" >&2
            exit 2
          fi
          exec ${runScala} "ditdah_e2.DitDahE2SynthekePlatformMain" "$srcDir" -- "$@"
        '';
        maven = pkgs.mkMavenRepository { lockFile = "${zaozi}/mtf.lock.json"; };
        crossCompiler = pkgs.pkgsCross.riscv32-embedded.stdenv.cc;
        python = pkgs.python3.withPackages (ps: [ ps.z3-solver ]);
        debugPython = pkgs.python313.withPackages (ps: [ ps.cocotb ]);
        debugHost = pkgs.writeShellScriptBin "e2-debug-python" ''
          exec ${debugPython}/bin/python3 "$@"
        '';
        yosysSlang = pkgs.stdenv.mkDerivation {
          pname = "yosys-slang";
          version = "3251530";
          src = pkgs.fetchgit {
            url = "https://github.com/povik/yosys-slang";
            rev = "3251530961e0e8a8054098c9bb8376474958944a";
            fetchSubmodules = true;
            hash = "sha256-e3DPddB5dQeA7EvUxO5wl7GwhI6bSoAulADl2MDIk70=";
          };
          nativeBuildInputs = [ pkgs.cmake pkgs.pkg-config pkgs.python3 ];
          buildInputs = [ pkgs.yosys ];
          dontUseCmakeConfigure = true;
          buildPhase = ''
            runHook preBuild
            cmake -S . -B build \
              -DYOSYS_CONFIG=${pkgs.yosys}/bin/yosys-config \
              -DCMAKE_BUILD_TYPE=Release \
              -DSLANG_INCLUDE_TESTS=OFF \
              -DSLANG_USE_CPPTRACE=OFF \
              -DBUILD_TESTING=OFF
            cmake --build build -j$NIX_BUILD_CORES
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            install -Dm755 build/slang.so "$out/share/yosys/plugins/slang.so"
            runHook postInstall
          '';
          passthru.plugin = "slang";
        };
        yosysWithSlang = pkgs.yosys.withPlugins [ yosysSlang ];
        sbyWithSlang = pkgs.sby.override { yosys = yosysWithSlang; };
        softwareTools = [ crossCompiler crossCompiler.bintools python ];
        rtlTools = [ elaborate synthekePlatform pkgs.scala-cli pkgs.circt-install pkgs.mlir-install ];
        tools = rtlTools ++ [
          pkgs.verilator pkgs.iverilog yosysWithSlang sbyWithSlang pkgs.z3 pkgs.bitwuzla pkgs.reuse
          pkgs.openocd pkgs.pkgsCross.riscv32-embedded.buildPackages.gdb debugHost
          python pkgs.tcl pkgs.gnumake maven ] ++ softwareTools;
      in {
        packages.default = pkgs.runCommand "ditdah-e2-rtl" {
          nativeBuildInputs = tools;
        } ''
          cp -R ${./ditdah_e2} ditdah_e2
          cp -R ${./scripts} scripts
          cp ${./flake.nix} flake.nix
          cp ${./flake.lock} flake.lock
          cp -R ${./nix} nix
          chmod -R u+w .
          export COURSIER_CACHE="$NIX_BUILD_TOP/coursier-cache"
          python3 scripts/build_rtl.py --output "$out"
        '';
        packages.software = pkgs.runCommand "ditdah-e2-software" {
          nativeBuildInputs = softwareTools;
        } ''
          cp -R ${./software} software
          mkdir -p scripts test/common
          cp ${./scripts/build_software.py} scripts/build_software.py
          cp ${./test/__init__.py} test/__init__.py
          cp ${./test/common/__init__.py} test/common/__init__.py
          cp ${./test/common/elf.py} test/common/elf.py
          cp ${./flake.lock} flake.lock
          python3 scripts/build_software.py --output "$out"
        '';
        devShells.default = pkgs.mkShell {
          nativeBuildInputs = tools;
          env.ZAOZI_JAR = jar;
          env.YOSYS_SLANG_PLUGIN = "${yosysSlang}/share/yosys/plugins/slang.so";
          env.PYTHONDONTWRITEBYTECODE = "1";
        };
        devShells.release = pkgs.mkShell {
          nativeBuildInputs = rtlTools ++ [ maven pkgs.python3 pkgs.verilator pkgs.iverilog pkgs.reuse ];
          env.ZAOZI_JAR = jar;
          env.PYTHONDONTWRITEBYTECODE = "1";
        };
      });
}
