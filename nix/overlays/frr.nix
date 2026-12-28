# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors
{
  sources,
  sanitizers,
  platform,
  profile,
  libc,
  ...
}:
final: prev:
let
  # No FRR object references libatomic on x86_64 glibc; unverified on aarch64 and musl, which
  # keep linking it.
  drop-libatomic = final.stdenv.hostPlatform.isx86_64 && libc == "gnu";
  dep =
    pkg:
    (pkg.override { stdenv = final.stdenv'; }).overrideAttrs (orig: {
      nativeBuildInputs = (orig.nativeBuildInputs or [ ]) ++ [ prev.removeReferencesTo ];
      postInstall = (orig.postInstall or "") + ''
        find "$out" \
            -type f \
            -exec remove-references-to -t ${final.stdenv'.cc} '{}' +;
        if [ -n "$lib" ] && [ -d "$lib" ]; then
            find "$lib" \
                -type f \
                -exec remove-references-to -t ${final.stdenv'.cc} '{}' +;
        fi
      '';
    });
  frr-build =
    {
      frrSrc,
      vtysh-extensions ? false,
    }:
    dep (
      (final.callPackage ../pkgs/frr (
        final.fancy
        // {
          stdenv = final.stdenv';
          inherit frrSrc vtysh-extensions;
          # `fancy.libatomic` is copied out of a full libgccjit (gcc) build; do not ask for it
          # where FRR does not link libatomic.
          libatomic = if drop-libatomic then null else final.fancy.libatomic;
        }
      )).overrideAttrs
        (orig: {
          LDFLAGS =
            (orig.LDFLAGS or "")
            + " -L${final.fancy.readline}/lib -lreadline "
            + " -L${final.fancy.json_c}/lib -ljson-c "
            # libatomic must end up as a single dynamic dep in the process:
            # libatomic's lock_for_pointer state is per-image, so a static
            # copy inside libfrr.so cannot synchronize with any other
            # consumer that picks up libatomic.so dynamically.  Path differs
            # by libc because the libatomic.so that pairs with the chosen
            # cross-compiler stdenv lives in a different store path:
            #
            #   glibc: `${fancy.libatomic}/lib/libatomic.so.1`
            #     A re-export of the one file out of `fancy.libgccjit` that
            #     FRR actually needs (see the `libatomic` note below).  The
            #     libgccjit overlay is currently built with the host stdenv
            #     (see TODO note on the libgccjit override below), so the
            #     libatomic it carries is glibc-targeted -- safe to link
            #     against a glibc FRR.
            #
            #   musl: `${stdenv.cc.cc.lib}/${triple}/lib/libatomic.so.1`
            #     This is the gcc-libs output of the cross-musl gcc that
            #     backs the cross-musl clang stdenv (note: stdenv, not
            #     stdenv' -- the prime is the clang stdenv whose cc.cc is
            #     clang and contains no libatomic at all).
            #
            # On x86_64 glibc no FRR object references libatomic at all (every atomic is inlined),
            # so it is not linked there.  `--as-needed` cannot do this for us: libtool hoists the
            # `-l` flags of a shared-library link ahead of every `-Wl,` flag.
            + (
              if drop-libatomic then
                ""
              else if libc == "musl" then
                " -L${final.stdenv.cc.cc.lib}/${final.stdenv.hostPlatform.config}/lib -latomic "
              else if libc == "gnu" then
                " -L${final.fancy.libatomic}/lib -latomic "
              else
                throw "unhandled libc=${libc} for FRR -latomic LDFLAGS"
            )
            + " -L${final.fancy.libxcrypt}/lib -lcrypt "
            + " -Wl,--push-state,--as-needed,--no-whole-archive,-Bstatic "
            + " -L${final.fancy.pcre2}/lib -lpcre2-8 "
            + " -L${final.fancy.xxhash}/lib -lxxhash "
            + " -Wl,--pop-state";
          configureFlags = orig.configureFlags ++ [
            "--enable-shared"
            "--disable-static"
            # FRR's build system has an ODR violation when static bins are enabled;
            # this overrides the base package's --enable-static-bin.
            "--disable-static-bin"
          ];
          # Where configure finds a libatomic (the build toolchain has one), it appends -latomic to
          # LIBS, which ends every link and would leave a DT_NEEDED nothing in the closure provides.
          postConfigure =
            (orig.postConfigure or "")
            + final.lib.optionalString drop-libatomic ''
              sed -E -i '/^LIBS = /s/ -latomic\b//g' Makefile
              grep -E '^LIBS = ' Makefile
            '';
          postInstall =
            (orig.postInstall or "")
            + final.lib.optionalString drop-libatomic ''
              if grep -rl 'libatomic\.so' "$out"; then
                echo "FRR still needs libatomic, which is not in its closure" >&2
                exit 1
              fi
              # Without -latomic an atomic the compiler cannot inline links anyway and is left as an
              # undefined `__atomic_*` symbol; nothing would notice until the object was loaded.
              atomics=0
              elves=0
              while IFS= read -r -d "" f; do
                [ "$(head -c 4 "$f" | od -An -tx1 | tr -d ' ')" = 7f454c46 ] || continue
                elves=$((elves + 1))
                undefined=$($NM -D --undefined-only "$f")
                if grep -F __atomic_ <<<"$undefined"; then
                  echo "$f needs libatomic, which is not in its closure" >&2
                  atomics=1
                fi
              done < <(find "$out" -type f -print0)
              echo "checked $elves ELF objects for __atomic_ symbols"
              if [ "$elves" -eq 0 ] || [ "$atomics" -ne 0 ]; then
                exit 1
              fi
            '';
          # `buildPackages.nukeReferences` rather than `prev.nukeReferences`:
          # the `nuke-refs` script substitutes a perl path at build time, and
          # under a cross pkgset `prev.nukeReferences` picks up target-arch
          # perl.  The script is executed during this derivation's build
          # phase on the build host, so the target-arch perl interpreter is
          # unrunnable ("Exec format error").  `buildPackages` resolves to
          # the build-host variant.  `removeReferencesTo` is shell-only and
          # picks up build-host bash via `stdenvNoCC.shell` regardless of
          # which pkgset it came from, so no equivalent fix is needed there.
          nativeBuildInputs = (orig.nativeBuildInputs or [ ]) ++ [ final.buildPackages.nukeReferences ];
          # disallowedReferences = (orig.disallowedReferences or []) ++ [ final.stdenv'.cc ];
          #
          # Kept: what FRR loads at runtime.  `fancy.libxcrypt` is not among them -- it is
          # static-only and linked in, so the only things still naming it are the configure line
          # FRR records as text (`version.h`, `libfrr.so`).  Keeping that reference shipped its
          # `libcrypt.a`, whose debug info in turn named glibc's `dev` output.
          preFixup = ''
            find "$out" \
                -type f \
                -exec nuke-refs \
                -e "$out" \
                -e ${final.stdenv'.cc.libc} \
                -e ${final.python3Minimal} \
                -e ${final.fancy.readline} \
                -e ${final.fancy.json_c} \
                ${if libc == "gnu" && !drop-libatomic then "-e ${final.fancy.libatomic}" else ""} \
                ${if libc == "musl" then "-e ${final.stdenv.cc.cc.lib}" else ""} \
                '{}' +;
          '';
        })
    );
in
{
  fancy = prev.fancy // {
    inherit sources;
    xxhash = (dep prev.xxhash).overrideAttrs (orig: {
      cmakeFlags = (orig.cmakeFlags or [ ]) ++ [
        "-DBUILD_SHARED_LIBS=OFF"
        "-DXXH_STATIC_LINKING_ONLY=ON"
      ];
    });
    libyang = (
      (prev.libyang.override {
        stdenv = final.stdenv';
        pcre2 = final.fancy.pcre2;
        xxhash = final.fancy.xxhash;
      }).overrideAttrs
        (orig: {
          # Pinned to libyang 3.x (see the libyang pin in scripts/gen-pins.sh).  nixpkgs moved to libyang 6, which
          # FRR 10.7 does not build against (`LYD_ANYDATA_VALUETYPE` is gone); FRR master gained libyang 6 support
          # after 10.7 branched.
          # TODO: drop this pin (and the npins entry) once we move to an FRR release which supports libyang >= 6.
          version = final.lib.removePrefix "v" sources.libyang.version;
          src = sources.libyang.outPath;
          cmakeFlags = (orig.cmakeFlags or [ ]) ++ [ "-DBUILD_SHARED_LIBS=OFF" ];
          propagatedBuildInputs = [
            final.fancy.pcre2
            final.fancy.xxhash
          ];
        })
    );
    libcap = (
      (prev.libcap.override {
        stdenv = final.stdenv';
        usePam = false;
        withGo = false;
      }).overrideAttrs
        (orig: {
          doCheck = false; # tests require privileges
          separateDebugInfo = false;
          # libcap sets __structuredAttrs, so bare attributes no longer reach the
          # builder's environment; CFLAGS must go through env.
          env = (orig.env or { }) // {
            CFLAGS = "-ffat-lto-objects -fsplit-lto-unit";
          };
          makeFlags = [
            "lib=lib"
            "PAM_CAP=no"
            "CC:=${final.stdenv'.cc.targetPrefix}clang"
            # _makenames is a build-host helper run during the build; pin it to
            # a build-host clang so cross-arch builds (e.g. bluefield3) don't
            # produce an aarch64 binary the build host cannot execute.
            "BUILD_CC:=${final.pkgsBuildBuild.llvmPackages'.clang}/bin/clang"
            "SHARED=no"
            "LIBCSTATIC=no"
            "GOLANG=no"
          ];
          configureFlags = (orig.configureFlags or [ ]) ++ [ "--enable-static" ];
          postInstall = orig.postInstall + ''
            # extant postInstall removes .a files for no reason
            cp ./libcap/*.a $lib/lib;
          '';
        })
    );
    # json-c and readline are shared-only.  FRR loads `libjson-c.so` and `libreadline.so` at
    # runtime, so both ship in the image -- and so would any static archive installed beside them,
    # carrying debug info that names the `dev` outputs (glibc's, ncurses') it was compiled against.
    # Nothing links either statically.  ncurses ships too, and keeps its archives elsewhere.
    json_c =
      (dep prev.json_c).overrideAttrs (orig: {
        # json-c's CMake builds and installs a static library unless told not to.
        cmakeFlags = (orig.cmakeFlags or [ ]) ++ [ "-DBUILD_STATIC_LIBS=OFF" ];
        postInstall = (orig.postInstall or "") + ''
          find "$out" \
              -type f \
              -exec remove-references-to -t ${final.stdenv'.cc} '{}' +;
        '';
        nativeBuildInputs = (orig.nativeBuildInputs or [ ]) ++ [ prev.removeReferencesTo ];
        disallowedReferences = (orig.disallowedReferences or [ ]) ++ [ final.stdenv'.cc ];
      });
    rtrlib = dep (
      prev.rtrlib.overrideAttrs (orig: {
        cmakeFlags = (orig.cmakeFlags or [ ]) ++ [ "-DENABLE_STATIC=1" ];
      })
    );
    abseil-cpp = dep prev.abseil-cpp;
    zlib = (
      prev.zlib.override {
        stdenv = final.stdenv';
        static = true;
        shared = false;
      }
    );
    pcre2 = dep (
      prev.pcre2.overrideAttrs (orig: {
        configureFlags = (orig.configureFlags or [ ]) ++ [
          "--enable-static"
          "--disable-shared"
        ];
      })
    );
    # Static-only, and linked into `libreadline.so`.  `$out` still ships: readline names its
    # `share/terminfo` as the default terminfo directory.  So the archives -- LTO bitcode whose
    # debug metadata names glibc's `dev` output -- move to `static`, where only readline's build
    # sees them, as `fancy.libmd` does for DPDK.  The compatibility links nixpkgs makes beside them
    # (`libncurses.a -> libncursesw.a`) are relative, so they move intact.
    ncurses = dep (
      (prev.ncurses.override {
        stdenv = final.stdenv';
        enableStatic = true;
        withCxx = false;
      }).overrideAttrs
        (orig: {
          outputs = orig.outputs ++ [ "static" ];
          postInstall = (orig.postInstall or "") + ''
            mkdir -p "$static/lib"
            mv "$out"/lib/*.a "$static/lib/"
          '';
        })
    );
    readline = dep (
      (prev.readline.override {
        stdenv = final.stdenv';
        ncurses = final.fancy.ncurses;
      }).overrideAttrs
        (orig: {
          nativeBuildInputs = (orig.nativeBuildInputs or [ ]) ++ [ prev.removeReferencesTo ];
          # ncurses' archives, which this links into `libreadline.so`; see `ncurses`.
          buildInputs = (orig.buildInputs or [ ]) ++ [ final.fancy.ncurses.static ];
          disallowedReferences = (orig.disallowedReferences or [ ]) ++ [ final.stdenv'.cc ];
          configureFlags = (orig.configureFlags or [ ]) ++ [
            "--disable-static"
            "--enable-shared"
          ];
          postInstall = (orig.postInstall or "") + ''
            find "$out" \
                -type f \
                -exec remove-references-to -t ${final.stdenv'.cc} '{}' +;
          '';
        })
    );
    libxcrypt = (dep prev.libxcrypt).overrideAttrs (orig: {
      configureFlags = (orig.configureFlags or [ ]) ++ [
        "--enable-static"
        "--disable-shared"
      ];
    });
    # Where FRR needs libatomic, each process must load a single shared copy
    # (see LDFLAGS in frr-build). Extracting just libatomic from libgccjit
    # reduced FRR's runtime closure from 272.6 MB to 118.4 MB.
    #
    # Cross builds already have the target library in the toolchain.
    libatomic =
      let
        cross = final.stdenv.hostPlatform.config != final.stdenv.buildPlatform.config;
        from =
          if cross then
            "${final.stdenv.cc.cc.lib}/${final.stdenv.hostPlatform.config}/lib"
          else
            "${final.fancy.libgccjit}/lib";
      in
      final.runCommand "libatomic-${prev.libgccjit.version}" { } ''
        mkdir -p "$out/lib"
        cp -a ${from}/libatomic.so* "$out/lib/"
      '';
    libgccjit =
      (prev.libgccjit.override {
        # TODO: debug issue preventing clang build
        # stdenv = final.stdenv';
        libxcrypt = final.fancy.libxcrypt;
      }).overrideAttrs
        (orig: {
          configureFlags = (orig.configureFlags or [ ]) ++ [
            "--disable-static"
            "--enable-shared"
          ];
        });
    c-ares = dep (
      prev.c-ares.overrideAttrs (orig: {
        cmakeFlags = (orig.cmakeFlags or [ ]) ++ [
          "-DCARES_SHARED=OFF"
          "-DCARES_STATIC=ON"
        ];
      })
    );
    frr-agent = dep (
      (final.callPackage ../pkgs/frr-agent final.fancy).overrideAttrs (orig: {
        # See `nukeReferences` note in `frr-build` above: must be the
        # build-host variant so the `nuke-refs` script's substituted perl is
        # runnable on the build host under cross compilation.
        nativeBuildInputs = (orig.nativeBuildInputs or [ ]) ++ [ final.buildPackages.nukeReferences ];
        # On musl, force `+crt-static` so the C runtime and libgcc_eh
        # are linked statically.  Without this, nixpkgs' musl
        # `rustPlatform` (which `frr-agent` is built with) emits a
        # binary with `DT_NEEDED libgcc_s.so.1` and `_Unwind_*@GCC_*`
        # references -- there's no `libgcc_s.so.1` in the musl image
        # and the loader bails before `main`.  TODO: switch
        # `frr-agent` to the same crane/`system-llvm-libunwind` path
        # the rest of the workspace uses so we get a proper LLVM
        # libunwind link instead of pulling in libgcc_eh.
        env = (orig.env or { }) // (
          if libc == "musl" then {
            RUSTFLAGS = ((orig.env or { }).RUSTFLAGS or "") + " -C target-feature=+crt-static";
          } else { }
        );
        # Keep refs to libc and (on glibc only) the libgcc path the
        # ld-linux search list points at -- that's where glibc-dynamic
        # Rust binaries find `libgcc_s.so.1` for unwinding.  On musl
        # we've forced `+crt-static` above, so there's no `libgcc_s`
        # consumer at runtime and we deliberately don't bake the
        # glibc-targeted libgcc into the image.
        fixupPhase = ''
          find "$out" \
              -exec nuke-refs \
              -e "$out" \
              -e ${final.stdenv.cc.libc} \
              ${if libc == "gnu" then "-e ${final.pkgsHostHost.glibc.libgcc}" else ""} \
              '{}' +;
        '';
      })
    );
    frr-config = dep (final.callPackage ../pkgs/frr-config final.fancy);
    dplane-rpc = dep (final.callPackage ../pkgs/dplane-rpc final.fancy);
    dplane-plugin = dep (final.callPackage ../pkgs/dplane-plugin final.fancy);
    # Upstream FRR: its vtysh has never heard of `-X`, so no wrapper.
    frr.host = frr-build { frrSrc = sources.frr; };
    # Our fork, and the only image that carries `libvtysh_hedgehog.so`.
    frr.dataplane = frr-build {
      frrSrc = sources.frr-dp;
      vtysh-extensions = true;
    };
  };
}
