{
  frrSrc,
  lib,
  stdenv,

  # build time
  autoreconfHook,
  bison,
  buildPackages,
  flex,
  makeWrapper,
  perl,
  pkg-config,
  python3Minimal,
  nukeReferences,
  removeReferencesTo,

  c-ares,
  elfutils,
  json_c,
  libcap,
  libxcrypt,
  libyang,
  pcre2,
  readline,
  rtrlib,
  # null where FRR does not link libatomic at all (see `drop-libatomic` in nix/overlays/frr.nix)
  libatomic ? null,

  # other general options besides snmp support
  numMultipath ? 8,

  # routing daemon options
  bgpdSupport ? true,
  bfddSupport ? true,
  staticdSupport ? true,
  ospfdSupport ? false,
  isisdSupport ? false,

  babeldSupport ? false,
  eigrpdSupport ? false,
  fabricdSupport ? false,
  ldpdSupport ? false,
  nhrpdSupport ? false,
  ospf6dSupport ? false,
  pathdSupport ? false,
  pbrdSupport ? false,
  pim6dSupport ? false,
  pimdSupport ? false,
  ripdSupport ? false,
  ripngdSupport ? false,
  sharpdSupport ? false,
  vrrpdSupport ? false,

  # BGP options
  bgpAnnounce ? true,
  bgpBmp ? true,
  bgpVnc ? false,
  bgpRpki ? false,

  # OSPF options
  ospfApi ? false,

  # Whether this FRR source carries our vtysh extension loader, i.e. whether
  # its vtysh understands `-X <path-to-extension.so>`.  Our fork (`frr-dp`)
  # does; upstream (`frr`, used for the host image) does not, and passing it
  # `-X` would only earn us an "invalid option".  When set, `postFixup` wraps
  # `vtysh` so that it loads `vtysh-extension-libs` without being asked.
  vtysh-extensions ? false,

  # Extensions the `vtysh` wrapper loads, as paths in the *image*, not the nix
  # store.  Store paths are not an option here: the only extension we ship,
  # `libvtysh_hedgehog.so`, is built by `dplane-plugin`, which links against
  # this derivation.  Naming its output would be a dependency cycle.  Absolute
  # image paths are how the rest of this build already talks about FRR's own
  # runtime layout (see `--with-moduledir` and `--libdir` below), so the
  # wrapper is in good company.
  vtysh-extension-libs ? [ "/lib/libvtysh_hedgehog.so" ],

  ...
}:

stdenv.mkDerivation (finalAttrs: {
  pname = "frr";
  # `frrSrc` is an npins pin, and npins names the tracked thing differently
  # per pin type: a branch pin (our fork, `frr-dp`) carries `branch`, a
  # release pin (upstream `frr`, pinned at a tag) carries `version`.  Either
  # one names the FRR train this source came from, which is all this string
  # is for, so take whichever the pin has rather than assuming a pin type.
  version = lib.removePrefix "frr-" (frrSrc.version or frrSrc.branch);
  dontPatchShebangs = false;
  dontFixup = false;
  dontPatchElf = false;

  outputs = [
    "out"
    "build"
  ];

  src = frrSrc.outPath;

  # Without the std explicitly set, we may run into abseil-cpp
  # compilation errors.
  CXXFLAGS = "-std=gnu++23";

  nativeBuildInputs = [
    autoreconfHook
    bison
    elfutils
    flex
    perl
    pkg-config
    python3Minimal
    nukeReferences
    removeReferencesTo
  ]
  # Conditional so that the host FRR, which gets no wrapper, keeps the exact
  # derivation it has today rather than rebuilding to reach the same bytes.
  ++ lib.optionals vtysh-extensions [ makeWrapper ];

  buildInputs = [
    c-ares
    json_c
    libcap
    libxcrypt
    libyang
    pcre2
    python3Minimal
    readline
  ]
  # Where FRR links libatomic, libatomic.so.1 is a DT_NEEDED of libfrr.so and of
  # every daemon.  On glibc it comes from `fancy.libatomic`, a re-export of the
  # single file FRR needs out of libgccjit (see the note on that attribute in
  # nix/overlays/frr.nix).  On musl FRR pulls libatomic from the cross-musl
  # gcc-libs output via `stdenv.cc.cc.lib` in the overlay instead, so naming it
  # here would only bloat the build closure without contributing any symbol.
  # On x86_64 glibc it is not linked at all, and naming it would still build gcc.
  ++ lib.optionals (stdenv.hostPlatform.isGnu && libatomic != null) [ libatomic ]
  ++ lib.optionals bgpRpki [ rtrlib ];

  # cross-compiling: clippy is compiled with the build host toolchain, split it out to ease
  # navigation in dependency hell
  clippy-helper = buildPackages.callPackage ./clippy-helper.nix {
    inherit frrSrc;
  };

  configureFlags = [
    "--enable-python-runtime"
    "--enable-fpm=netlink" # try to disable later
    "--with-moduledir=/lib/frr/modules"
    # rpath causes confusion in module linking where bmp gets linked to /build (which is broken).
    # dontPatchElf and dontFixup are both set to false, so nix will adjust to rpath correctly for us after
    # the initial linking step.
    "--enable-rpath=no"

    "--enable-configfile-mask=0640"
    "--enable-logfile-mask=0640"
    "--enable-user=frr"
    "--enable-group=frr"
    "--enable-vty-group=frrvty"

    "--enable-config-rollbacks=no"
    "--disable-doc"
    "--disable-doc-html"
    "--disable-grpc"
    "--disable-protobuf"
    "--enable-scripting=no"
    "--enable-sysrepo=no"
    "--enable-zeromq=no"

    "--with-libpam=no"

    "--disable-silent-rules"
    "--enable-multipath=${toString numMultipath}"
    "--localstatedir=/run/frr"
    "--includedir=/include"
    "--sbindir=/libexec/frr"
    "--bindir=/bin"
    "--libdir=/lib"
    "--prefix=/frr"
    "--sysconfdir=/etc"
    "--with-clippy=${finalAttrs.clippy-helper}/bin/clippy"
    # general options
    "--enable-irdp=no"
    "--enable-mgmtd=yes"
    "--enable-rtadv=yes"
    "--enable-watchfrr=yes"

    "--enable-shared"
    # No static archives: nothing links FRR statically (`dplane-plugin` finds
    # `libfrr.so`), and an archive installed into `$out` ships in the image
    # carrying its objects' debug info.  See the guard in `installPhase`.
    "--disable-static"
    "--enable-static-bin"

    # routing protocols
    (lib.strings.enableFeature babeldSupport "babeld")
    (lib.strings.enableFeature bfddSupport "bfdd")
    (lib.strings.enableFeature bgpdSupport "bgpd")
    (lib.strings.enableFeature eigrpdSupport "eigrpd")
    (lib.strings.enableFeature fabricdSupport "fabricd")
    (lib.strings.enableFeature isisdSupport "isisd")
    (lib.strings.enableFeature ldpdSupport "ldpd")
    (lib.strings.enableFeature nhrpdSupport "nhrpd")
    (lib.strings.enableFeature ospf6dSupport "ospf6d")
    (lib.strings.enableFeature ospfdSupport "ospfd")
    (lib.strings.enableFeature pathdSupport "pathd")
    (lib.strings.enableFeature pbrdSupport "pbrd")
    (lib.strings.enableFeature pim6dSupport "pim6d")
    (lib.strings.enableFeature pimdSupport "pimd")
    (lib.strings.enableFeature ripdSupport "ripd")
    (lib.strings.enableFeature ripngdSupport "ripngd")
    (lib.strings.enableFeature sharpdSupport "sharpd")
    (lib.strings.enableFeature staticdSupport "staticd")
    (lib.strings.enableFeature vrrpdSupport "vrrpd")
    # BGP options
    (lib.strings.enableFeature bgpAnnounce "bgp-announce")
    (lib.strings.enableFeature bgpBmp "bgp-bmp")
    (lib.strings.enableFeature bgpRpki "rpki")
    (lib.strings.enableFeature bgpVnc "bgp-vnc")
    # OSPF options
    (lib.strings.enableFeature ospfApi "ospfapi")
    # Cumulus options
    "--enable-cumulus=no"
    "--disable-cumulus"
  ];

  patches = [
    ./patches/yang-hack.patch
    ./patches/xrelifo.py.fix.patch
  ];

  buildPhase = ''
    make "-j$(nproc)";
  '';

  installPhase = ''
    runHook preInstall
    make DESTDIR=$out install;
    mkdir -p $build/src/
    cp -r . $build/src/frr

    # Libtool archives are build-time metadata with no runtime consumer, and a
    # standing closure hazard: a `.la` file records the *whole* link line as
    # text, so nix's reference scanner reads store paths out of it that no ELF
    # in this output needs -- including the `-L` paths of libraries we link
    # statically on purpose and therefore expect to vanish at install time.
    # `fancy.libnl` already drops its own for the same reason.
    #
    # Measured honestly: removing them changes this package's closure by
    # nothing at all today (22 paths, 272.6 MB either way).  Every path they
    # named was already named by a real ELF.  They go because they are dead
    # weight standing next to a live wire, not because they were the leak --
    # the 154 MB that used to be here came from `libatomic` resolving through
    # `libgccjit`, and that is fixed in nix/overlays/frr.nix, not here.
    #
    # Anything linking against FRR does so through pkg-config and the headers,
    # so nothing downstream misses these; `dplane-plugin`, the only thing in
    # this tree that links FRR, builds without them.
    rm -f $out/lib/*.la

    # Static archives are the same hazard with a worse fuse.  Their objects
    # keep debug info, whose include directories name every `-dev` output the
    # build read headers from -- and not always as a whole `/nix/store/<hash>-`
    # path, which is all `nuke-refs` matches, while nix's reference scanner
    # needs only the bare hash.  That is how, in v0.39.0, `libfrr.a` pulled
    # libyang-dev, and through `libyang.a` the whole clang/LLVM/gcc toolchain,
    # into the gateway image (about 2 GiB of its 2.3): the references there
    # read `store/<hash>-...`, with no `/nix/`.
    #
    # `--disable-static` keeps them from being built; this keeps a configure
    # default or an overlay from quietly bringing them back.
    if archives=$(find "$out" -name '*.a' -print) && [ -n "$archives" ]; then
      echo "FRR installed static archives into \$out; nothing links them and they ship:" >&2
      echo "$archives" >&2
      exit 1
    fi
    runHook postInstall
  '';

  doCheck = false;
  enableParallelBuilding = true;
}
# Teach `vtysh` to load our extensions without being asked.
#
# The flag exists because our FRR fork patches vtysh to take `-X <path>`, and
# the gateway's commands live in such an extension.  Leaving the flag to the
# caller -- the shell alias the issue asked for -- only reaches callers that
# read a shell rc, and `kubectl exec` and `docker exec` do not: the alias would
# be missing in exactly the session someone opened to find out what a running
# gateway is doing.  Wrapping the binary puts the flag where every caller gets
# it, which is the guide's "make the easy path the correct path"
# (development/code/avoid-global-reasoning.md).
#
# `optionalAttrs` rather than an `optionalString` postFixup so the attribute is
# absent, not empty, when the wrapper is off: an empty `postFixup` is still an
# environment variable in the derivation, and setting one would rebuild the
# upstream host FRR to arrive at exactly the bytes it builds today.
#
# `postFixup` rather than anywhere earlier, because `preFixup` (see
# nix/overlays/frr.nix) runs `nuke-refs` over `$out`, which blanks the hash of
# any store path it finds in a file -- including the interpreter and the real
# binary that `wrapProgram` writes into the wrapper.
//
  lib.optionalAttrs vtysh-extensions {
    postFixup = ''
      wrapProgram "$out/bin/vtysh" --add-flags ${
        lib.escapeShellArg (lib.concatMapStringsSep " " (ext: "-X ${ext}") vtysh-extension-libs)
      }
    '';
  })
