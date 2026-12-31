//! End-to-end integration tests for `shield-cli` production workflows.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_shield-cli")
}

fn release_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../release")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("shield_e2e_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn test_e2e_keygen_compile_merge_verify_and_scan_rules() {
    let dir = temp_dir("rules");
    let seed = dir.join("prod.seed");
    let pubk = dir.join("prod.pub");

    let out = Command::new(cli_bin())
        .args(["keygen", seed.to_str().unwrap(), pubk.to_str().unwrap()])
        .output()
        .expect("run keygen");
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&seed).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "private seed must have 0600 permissions");
        // Verify keygen does NOT mutate permissions of an existing shared parent directory
        let shared = dir.join("shared_0755");
        fs::create_dir_all(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        let sh_seed = shared.join("s.seed");
        let sh_pub = shared.join("s.pub");
        let sh_out = Command::new(cli_bin())
            .args([
                "keygen",
                sh_seed.to_str().unwrap(),
                sh_pub.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(sh_out.status.success());
        assert_eq!(
            fs::metadata(&sh_seed).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    // Production binary must refuse pack/verify without explicit --key (no embedded default dev key)
    let raw_dummy = dir.join("dummy.bin");
    fs::write(&raw_dummy, b"payload").unwrap();
    let no_key_pack = Command::new(cli_bin())
        .args([
            "pack",
            raw_dummy.to_str().unwrap(),
            dir.join("x.shld").to_str().unwrap(),
            "m",
        ])
        .output()
        .unwrap();
    assert!(
        !no_key_pack.status.success(),
        "pack without --key must fail"
    );

    // --help and --version smoke checks
    let help_out = Command::new(cli_bin()).arg("--help").output().unwrap();
    assert!(help_out.status.success());
    assert!(String::from_utf8_lossy(&help_out.stdout).contains("SHIELD-Prime CLI"));
    let ver_out = Command::new(cli_bin()).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains("shield-cli"));

    // keygen must refuse writing private seed over a symlink
    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"do_not_overwrite").unwrap();
        let sym_seed = dir.join("sym.seed");
        std::os::unix::fs::symlink(&victim, &sym_seed).unwrap();
        let sym_out = Command::new(cli_bin())
            .args([
                "keygen",
                sym_seed.to_str().unwrap(),
                dir.join("sym.pub").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!sym_out.status.success(), "keygen must refuse symlink seed");
        assert_eq!(fs::read(&victim).unwrap(), b"do_not_overwrite");
    }

    let yar = dir.join("test.yar");
    fs::write(
        &yar,
        "rule E2E_Stub {\n  meta:\n    mitre = \"T1027\"\n    severity = \"high\"\n  strings:\n    $a = { DE AD BE EF }\n  condition:\n    any of them\n}\n",
    )
    .unwrap();
    let yar_shld = dir.join("yar.shld");
    let out = Command::new(cli_bin())
        .args([
            "compile-rules",
            "--key",
            seed.to_str().unwrap(),
            "yara",
            yar.to_str().unwrap(),
            yar_shld.to_str().unwrap(),
            "e2e_yar",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "compile yara failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let sur = dir.join("test.rules");
    fs::write(
        &sur,
        "alert tcp any any -> any any (msg:\"E2E C2\"; content:\"beacon=\"; classtype:trojan-activity; sid:9001;)\n",
    )
    .unwrap();
    let sur_shld = dir.join("sur.shld");
    let out = Command::new(cli_bin())
        .args([
            "compile-rules",
            "--key",
            seed.to_str().unwrap(),
            "suricata",
            sur.to_str().unwrap(),
            sur_shld.to_str().unwrap(),
            "e2e_sur",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let merged = dir.join("merged.shld");
    let out = Command::new(cli_bin())
        .args([
            "merge-rules",
            "--key",
            seed.to_str().unwrap(),
            merged.to_str().unwrap(),
            "e2e_merged",
            yar_shld.to_str().unwrap(),
            sur_shld.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(cli_bin())
        .args([
            "verify",
            "--key",
            pubk.to_str().unwrap(),
            merged.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("[VERIFY OK]"));

    let sample = dir.join("sample.bin");
    fs::write(&sample, b"prefix\xde\xad\xbe\xefbeacon=1").unwrap();
    let out = Command::new(cli_bin())
        .args([
            "scan-rules",
            "--key",
            pubk.to_str().unwrap(),
            merged.to_str().unwrap(),
            "bytes",
            sample.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("1 hits"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_e2e_doctor_scan_replay_and_bench_vs() {
    let dir = temp_dir("pipelines");
    let seed = dir.join("ephemeral.seed");
    let pubk = dir.join("ephemeral.pub");
    let out = Command::new(cli_bin())
        .args(["keygen", seed.to_str().unwrap(), pubk.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());

    // 1. replay-audit (always runs even in clean clone without external release/ weights)
    let audit = dir.join("audit.log");
    fs::write(
        &audit,
        "type=SYSCALL msg=audit(1700000000.1:1): syscall=59 pid=99 ppid=10 uid=33 euid=0 comm=\"bash\" exe=\"/bin/bash\"\n",
    )
    .unwrap();
    let out = Command::new(cli_bin())
        .args([
            "replay-audit",
            "--key",
            pubk.to_str().unwrap(),
            audit.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "replay-audit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("seen=1 dropped=0 gap=false"));

    // 2. If local release/ raw model weights exist, pack with ephemeral key and run doctor/scan/bench-vs
    let rel = release_dir();
    let bs_bin = rel.join("bytescope_elf_native_int8.bin");
    let goose_bin = rel.join("ustate_goose_native_int8.bin");
    let nov_bin = rel.join("benign_novelty_v2_native.bin");
    if !(bs_bin.exists() && goose_bin.exists() && nov_bin.exists()) {
        eprintln!("[SKIP] external release/ model weights not present in clean clone");
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let bdir = dir.join("bundles");
    fs::create_dir_all(&bdir).unwrap();
    let bs_shld = bdir.join("bytescope_elf_ed25519.shld");
    let goose_shld = bdir.join("ustate_goose_v3_ed25519.shld");
    let nov_shld = bdir.join("benign_novelty_ed25519.shld");
    for (src, dst, name) in [
        (&bs_bin, &bs_shld, "bytescope_elf_native_int8_v1"),
        (&goose_bin, &goose_shld, "ustate_goose_v3_int8"),
        (&nov_bin, &nov_shld, "benign_novelty_v2"),
    ] {
        let p = Command::new(cli_bin())
            .args([
                "pack",
                "--key",
                seed.to_str().unwrap(),
                src.to_str().unwrap(),
                dst.to_str().unwrap(),
                name,
            ])
            .output()
            .unwrap();
        assert!(
            p.status.success(),
            "pack {name} failed: {}",
            String::from_utf8_lossy(&p.stderr)
        );
    }

    let out = Command::new(cli_bin())
        .args([
            "doctor",
            "--key",
            pubk.to_str().unwrap(),
            bdir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("0 failed"));

    let sarif = dir.join("scan.sarif.json");
    let ecs = dir.join("scan.ecs.json");
    let out = Command::new(cli_bin())
        .args([
            "scan",
            "--key",
            pubk.to_str().unwrap(),
            "--ecs",
            ecs.to_str().unwrap(),
            bs_shld.to_str().unwrap(),
            cli_bin(),
            sarif.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(fs::read_to_string(&sarif).unwrap().contains("2.1.0"));
    assert!(fs::read_to_string(&ecs).unwrap().contains("8.11"));

    let bench_json = dir.join("bench_vs.json");
    let out = Command::new(cli_bin())
        .args([
            "bench-vs",
            "--key",
            pubk.to_str().unwrap(),
            goose_shld.to_str().unwrap(),
            nov_shld.to_str().unwrap(),
            bs_shld.to_str().unwrap(),
            bench_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bench-vs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bj = fs::read_to_string(&bench_json).unwrap();
    assert!(bj.contains("\"shield_prime_hybrid_net_caught\": 5"));
    assert!(bj.contains("\"shield_prime_host_caught\": 6"));
    assert!(bj.contains("\"shield_prime_binary_caught\": 2"));

    let _ = fs::remove_dir_all(&dir);
}
