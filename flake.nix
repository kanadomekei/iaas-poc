{
  description = "thin IaaS PoC: Cloud Hypervisor + eBPF datapath + Ceph (Rust)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        # BPF ターゲットのビルドには nixpkgs の cc-wrapper が邪魔をする
        # (hardening フラグや --gcc-toolchain が BPF ターゲットで通らない)。
        # 素の clang を使う。
        bpfClang = pkgs.llvmPackages_18.clang-unwrapped;
      in
      {
        devShells.default = pkgs.mkShell {
          name = "iaas-poc";
          hardeningDisable = [ "all" ];

          packages = with pkgs; [
            # --- BPF ビルド ---
            clang_18                    # C -> BPF バイトコード
            llvmPackages_18.bintools    # llvm-strip / llvm-objdump
            bpftools                    # BTF ダンプ, prog/map 検査
            libbpf                      # bpf_helpers.h 等のヘッダ
            llvmPackages_18.libclang    # bindgen (libublk-rs-sys 等)
            elfutils
            zlib
            pkg-config

            # --- Rust (ローダ + 制御プレーン) ---
            rustc
            cargo
            rustfmt
            clippy

            # --- 実VM検証 ---
            cloud-hypervisor
            qemu-utils                  # cloud imageのqcow2 -> raw変換
            dosfstools                  # cloud-init FAT image
            mtools
            openssh
            sshpass

            # --- 実機検証 ---
            iproute2                    # ip / tc
            iputils                     # ping (netns テスト)
            util-linux                  # mountpoint / unshare
            ethtool
            tcpdump
            socat
            jq
            curl
          ];

          shellHook = ''
            export BPF_INCLUDE="${pkgs.libbpf}/include"
            export BPF_CLANG="${bpfClang}/bin/clang"
            export LIBCLANG_PATH="${pkgs.llvmPackages_18.libclang.lib}/lib"
            export LD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib ]}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            echo "== iaas-poc dev shell =="
            echo "  bpf clang : $($BPF_CLANG --version | head -1) (unwrapped)"
            echo "  cargo     : $(cargo --version)"
            echo "  bpftool   : $(bpftool version 2>/dev/null | head -1)"
            echo "  libbpf    : $BPF_INCLUDE"
          '';
        };
      });
}
