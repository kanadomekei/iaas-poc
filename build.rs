use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let src = PathBuf::from("bpf/vmswitch.bpf.c");
    let obj = out_dir.join("vmswitch.bpf.o");

    println!("cargo:rerun-if-changed=bpf/vmswitch.bpf.c");
    println!("cargo:rerun-if-changed=bpf/vmlinux.h");

    // nix devShell が export する libbpf のヘッダパスと unwrapped clang
    let bpf_include = std::env::var("BPF_INCLUDE").unwrap_or_else(|_| "/usr/include".into());
    let bpf_clang = std::env::var("BPF_CLANG").unwrap_or_else(|_| "clang".into());
    println!("cargo:rerun-if-env-changed=BPF_CLANG");
    println!("cargo:rerun-if-env-changed=BPF_INCLUDE");

    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "x86_64" => "x86",
        "aarch64" => "arm64",
        other => panic!("unsupported arch: {other}"),
    };

    let status = Command::new(&bpf_clang)
        .args([
            "-O2",
            "-g",
            "-target",
            "bpf",
            &format!("-D__TARGET_ARCH_{arch}"),
            "-I",
            "bpf",
            "-I",
            &bpf_include,
            "-Wall",
            "-Werror",
            "-c",
            src.to_str().unwrap(),
            "-o",
            obj.to_str().unwrap(),
        ])
        .status()
        .expect("failed to run clang (nix develop していますか?)");

    assert!(status.success(), "clang failed to build the BPF object");

    // DWARF を落として BTF だけ残す (libbpf/aya の標準的な扱い)
    let strip = std::env::var("BPF_STRIP").unwrap_or_else(|_| "llvm-strip".into());
    let st = Command::new(&strip)
        .args(["-g", obj.to_str().unwrap()])
        .status();
    match st {
        Ok(s) if s.success() => {}
        _ => println!("cargo:warning=llvm-strip -g に失敗 (DWARF が残ります)"),
    }
}
