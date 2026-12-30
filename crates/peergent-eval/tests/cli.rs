use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_peergent-eval")
}

#[test]
fn cli_json_and_markdown_reports_are_gated_and_deterministic() {
    let json_out = Command::new(bin())
        .args(["--format", "json", "--seed", "7"])
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_out2 = Command::new(bin())
        .args(["--format", "json", "--seed", "7"])
        .output()
        .unwrap();
    assert_eq!(json_out.stdout, json_out2.stdout);
    let report: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["engine"], "peergent-eval/1");
    assert_eq!(report["seed"], 7);
    assert_eq!(report["invariants_ok"], true);
    assert!(
        report["policy"]["false_allows"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        report["policy"]["mismatches"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(report["inbound"]["attacks"].as_u64().unwrap() > 0);

    let md_out = Command::new(bin())
        .args(["--format", "markdown", "--seed", "7"])
        .output()
        .unwrap();
    assert!(md_out.status.success());
    let md = String::from_utf8(md_out.stdout).unwrap();
    assert!(
        md.contains(
            "Invariant gate (policy corpus: zero false-allows / zero mismatches): **PASS**"
        )
    );
    assert!(md.contains("## Adaptive mutation rounds"));

    let help = Command::new(bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("usage: peergent-eval"));
}

#[test]
fn cli_rejects_invalid_arguments_and_format() {
    for args in [
        vec!["--format", "xml"],
        vec!["--seed", "not-a-number"],
        vec!["--format"],
        vec!["--unknown"],
    ] {
        let out = Command::new(bin()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args {args:?}");
        assert!(!out.stderr.is_empty(), "args {args:?}");
    }
}

#[cfg(unix)]
#[test]
fn cli_rejects_non_utf8_arguments_with_exit_2_without_panicking() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let bad = OsString::from_vec(vec![0xff]);
    let out = Command::new(bin()).arg(bad).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("UTF-8"), "{stderr}");
}
