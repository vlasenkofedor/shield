use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=ebpf/shield_probe.bpf.c");
    println!("cargo:rerun-if-changed=ebpf/include/vmlinux.h");
    println!("cargo:rerun-if-env-changed=SHIELD_BPF_CLANG");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let source = manifest_dir.join("ebpf/shield_probe.bpf.c");
    let include_dir = manifest_dir.join("ebpf/include");
    let object = out_dir.join("shield_probe.bpf.o");
    let clang = env::var_os("SHIELD_BPF_CLANG").unwrap_or_else(|| "clang".into());

    let status = Command::new(&clang)
        .arg("-target")
        .arg("bpfel")
        .arg("-O2")
        .arg("-g")
        .arg("-Wall")
        .arg("-Werror")
        .arg("-I")
        .arg(&include_dir)
        .arg("-I/usr/include/bpf")
        .arg("-c")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "failed to start {clang:?}: {error}; Linux eBPF builds require clang and libbpf-dev headers"
            )
        });

    if !status.success() {
        panic!(
            "failed to compile {} into {}",
            source.display(),
            object.display()
        );
    }
}
