# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors
{
  src,
  stdenv,
  lib,
  pkg-config,
  meson,
  ninja,
  libbsd,
  numactl,
  rdma-core,
  libnl,
  python3,
  writeText,

  platform,
  ...
}:
stdenv.mkDerivation {
  pname = "dpdk";
  version = src.branch;
  src = src.outPath;
  nativeBuildInputs = [
    meson
    ninja
    pkg-config
    python3
    python3.pkgs.pyelftools
  ];

  buildInputs = [
    libbsd
    libnl
    rdma-core
  ]
  ++ lib.optionals (platform.numa.max-nodes > 1) [ numactl ];

  patches = [
    # Make each x86 register access a single `mov` through a general-purpose register.
    # A plain volatile access lets clang pick any encoding: it folded a load into a VEX
    # `vpbroadcastd` (e1000_read_mac_addr_generic) and stores an OR it computed in SSE registers
    # with `movd` (igb_hw_rss_hash_set). KVM must emulate every access to an emulated device's BAR,
    # its instruction emulator rejects those encodings, and the guest takes #UD (SIGILL) on QEMU's
    # e1000, e1000e and igb. Passed-through NICs are unaffected; their BARs are mapped directly.
    # This replaces building the e1000 driver with -mno-avx, which kept the VEX load out but not the
    # SSE store.
    ./patches/x86-mmio-mov.patch
    # Convert absolute TSC deadlines to the relative 32-bit timeout required by MWAITX.
    ./patches/amd-mwaitx-relative-timeout.patch
    # Check MSI-X capacity before allocating eventfds: some PMDs ignore later enable failures,
    # preventing callers from detecting unusable interrupts and falling back to polling.
    ./patches/vfio-msix-vector-capacity.patch
    # mlx5 implements no tx_queue_count, and its tx_descriptor_status counts the mbufs it holds,
    # not the WQEs the NIC has yet to read: a fully inlined packet's mbuf is freed when it is
    # posted, so a queue of inlined packets reads as done. Count uncompleted WQEBBs instead, for
    # evidence that a TX queue drained (retiring NIC encap contexts, slice 2). Not upstreamed yet.
    ./patches/mlx5-tx-queue-count.patch
    # mlx5: a drain mark and check for a Tx queue (rte_pmd_mlx5_txq_drain_mark/_drained): whether
    # everything posted before the mark was completed. A queue count of zero is the wrong test
    # (steady load never empties the queue; moderated completions leave an idle tail), so this
    # tracks a 64-bit completed position and asks for a completion with a NOP when none reaches
    # the mark. Not upstreamed yet.
    ./patches/mlx5-txq-drain.patch
  ];

  postPatch = ''
    patchShebangs config/arm buildtools
    # We have no use for RTE_TRACE at all and it makes things more difficult from a security POV so disable it
    sed -i 's/#define RTE_TRACE 1/#undef RTE_TRACE/g' config/rte_config.h
    # We have no use for receive or transmit callbacks at this time so disable them
    sed -i 's/#define RTE_ETHDEV_RXTX_CALLBACKS 1/#undef RTE_ETHDEV_RXTX_CALLBACKS/g' config/rte_config.h
    # DPDK disables AVX-512 for the whole build (-mno-avx512f, and the AVX-512 rte_acl classify
    # becomes a stub) unless a check passes. The check works around a GNU as bug
    # (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=90028): it assembles one gather and greps GNU
    # objdump's rendering of it. It always fails for us: our cc adds -flto, so the object is
    # bitcode, and our objdump is llvm-objdump, which renders the instruction differently. Clang
    # assembles with its integrated assembler, which never had the bug, so run the check only for
    # GCC.
    substituteInPlace config/x86/meson.build \
      --replace-fail "if is_linux or cc.get_id() == 'gcc'" "if cc.get_id() == 'gcc'"
  '';

  mesonFlags =
    let
      disabledLibs = [
        "argparse"
        "bbdev"
        "bitratestats"
        "bpf"
        "cfgfile"
        "compressdev"
        "dispatcher"
        "distributor"
        "efd"
        "fib"
        "gpudev"
        "graph"
        "gro"
        "gso"
        "ip_frag"
        "ipsec"
        "jobstats"
        "latencystats"
        "lpm"
        "member"
        "metrics"
        "mldev"
        "node"
        "pcapng"
        "pdcp"
        "pdump"
        "pipeline"
        "port"
        "power"
        "ptr_compress"
        "rawdev"
        "regexdev"
        "reorder"
        "rib"
        "sched"
        "table"
      ];
      enabledLibs = [
        "acl"
        "cryptodev" # required for vhost
        "dmadev" # required by vhost
        "ethdev"
        "eventdev"
        "pci"
        "security"
        "timer"
        "vhost"
      ];
      disabledDrivers = [
        "baseband/*"
        "bus/ifpga"
        "bus/vdev"
        "bus/vmbus"
        "common/cnxk"
        "common/cpt"
        "common/dpaax"
        "common/octeontx"
        "common/octeontx2"
        "common/qat"
        "common/sfc_efx"
        "compress/*"
        "compress/mlx5"
        "compress/zlib"
        "crypto/*"
        "crypto/aesni_gcm"
        "crypto/aesni_mb"
        "crypto/bcmfs"
        "crypto/ccp"
        "crypto/kasumi"
        "crypto/mlx5"
        "crypto/nitrox"
        "crypto/null"
        "crypto/openssl"
        "crypto/scheduler"
        "crypto/snow3g"
        "crypto/virtio"
        "crypto/zuc"
        "event/dlb"
        "event/dsw"
        "event/opdl"
        "event/skeleton"
        "event/sw"
        "net/acc100"
        "net/af_packet"
        "net/af_xdp"
        "net/ark"
        "net/atlantic"
        "net/avp"
        "net/axgbe"
        "net/bcmfs"
        "net/bnx2x"
        "net/bnxt"
        "net/bond"
        "net/caam_jr"
        "net/ccp"
        "net/cnxk"
        "net/cnxk_bphy"
        "net/cpt"
        "net/cxgbe"
        "net/dlb2"
        "net/dpaa"
        "net/dpaa2"
        "net/dpaa2_cmdif"
        "net/dpaa2_qdma"
        "net/dpaa2_sec"
        "net/dpaa_sec"
        "net/dpaax"
        "net/dsw"
        "net/ena"
        "net/enetc"
        "net/enic"
        "net/failsafe"
        "net/fm10k"
        "net/fpga_5gnr_fec"
        "net/fpga_lte_fec"
        "net/fslmc"
        "net/hinic"
        "net/hns3"
        "net/ifc"
        "net/ifpga"
        "net/igc"
        "net/ioat"
        "net/ionic"
        "net/ipn3ke"
        "net/kasumi"
        "net/kni"
        "net/liquidio"
        "net/memif"
        "net/mlx4"
        "net/netvsc"
        "net/nfp"
        "net/ngbe"
        "net/nitrox"
        "net/ntb"
        "net/null"
        "net/octeontx"
        "net/octeontx2"
        "net/octeontx2_dma"
        "net/octeontx2_ep"
        "net/octeontx_ep"
        "net/opdl"
        "net/pcap"
        "net/pfe"
        "net/qede"
        "net/sfc"
        "net/sfc_efx"
        "net/skeleton"
        "net/snow3g"
        "net/softnic"
        "net/tap"
        "net/thunderx"
        "net/turbo_sw"
        "net/txgbe"
        "net/vdev"
        "net/vdev_netvsc"
        "net/vmbus"
        "net/vmxnet3"
        "net/zuc"
        "raw/*"
        "raw/ioat"
        "raw/ntb"
        "raw/skeleton"
        "regex/*"
        "regex/mlx5"
        "vdpa/*"
        "vdpa/ifc"
      ];
      enabledDrivers = [
        "bus/auxiliary"
        "bus/pci"
        "common/mlx5"
        "mempool/bucket"
        "mempool/ring"
        "mempool/stack"
        "net/auxiliary"
        "net/dmadev"
        "net/intel/e1000"
        "net/intel/i40e"
        "net/intel/iavf"
        "net/intel/ixgbe"
        "net/mlx5"
        "net/ring"
        "net/vhost"
        "net/virtio"
        "vdpa/mlx5"
      ];
      arch = stdenv.hostPlatform.parsed.cpu.name;
      cpu = stdenv.hostPlatform.parsed.cpu.arch;
      kernel = stdenv.hostPlatform.parsed.kernel.name;
      endian =
        {
          littleEndian = "little";
          bigEndian = "big";
        }
        .${stdenv.hostPlatform.parsed.cpu.significantByte.name};
      libc-vendor =
        {
          glibc = "gnu";
          musl = "musl";
        }
        .${stdenv.hostPlatform.libc};
      isCrossCompile = stdenv.buildPlatform.parsed != stdenv.hostPlatform.parsed;
      cross-prefix = "${arch}-unknown-${kernel}-${libc-vendor}";
      cross-file = writeText "cross-file.ini" ''
        [binaries]
        c = '${cross-prefix}-cc'
        cpp = '${cross-prefix}-c++'
        ar = '${cross-prefix}-ar'
        strip = '${cross-prefix}-strip'
        pkgconfig = '${cross-prefix}-pkg-config'
        pkg-config = '${cross-prefix}-pkg-config'
        [host_machine]
        system = '${kernel}'
        cpu_family = '${arch}'
        cpu = '${cpu}'
        endian = '${endian}'
        [properties]
        platform = '${platform.name}'
        libc = '${libc-vendor}'
      '';
    in
    [
      "--buildtype=release"
      "-Db_lto=true"
      "-Db_lundef=false" # normally I would enable undef symbol checks, but it breaks sanitizer builds
      "-Db_pgo=off"
      "-Db_pie=true"
      "-Dauto_features=disabled"
      "-Db_colorout=never"
      "-Dbackend=ninja"
      "-Ddefault_library=static"
      "-Denable_docs=false"
      "-Denable_driver_sdk=false"
      "-Dmax_numa_nodes=${toString platform.numa.max-nodes}"
      "-Dtests=false" # Running DPDK tests in CI is usually silly
      "-Duse_hpet=false"
      ''-Ddisable_drivers=${lib.concatStringsSep "," disabledDrivers}''
      ''-Denable_drivers=${lib.concatStringsSep "," enabledDrivers}''
      ''-Denable_libs=${lib.concatStringsSep "," enabledLibs}''
      ''-Ddisable_apps=*''
      ''-Ddisable_libs=${lib.concatStringsSep "," disabledLibs}''
    ]
    ++ (if isCrossCompile then [ "--cross-file=${cross-file}" ] else [ ]);

  outputs = [
    "dev"
    "out"
    "share"
    "static"
  ];

  CFLAGS = if stdenv.targetPlatform.parsed.cpu.name == "aarch64" then "-ffat-lto-objects" else "";

  postInstall = ''
    # Remove docs.  We don't want these anyway
    rm -rf $out/share/doc
    # Remove python files from bin output (we never use them and they confuse dependency reports)
    rm $out/bin/*.py
    mkdir -p $static/lib $share;
    mv $out/lib/*.a $static/lib
    mv $out/share $share
  '';

  meta = with lib; {
    description = "Set of libraries and drivers for fast packet processing";
    homepage = "http://dpdk.org/";
    license = with licenses; [
      lgpl21
      gpl2
      bsd2
    ];
    platforms = platforms.linux;
  };
}
