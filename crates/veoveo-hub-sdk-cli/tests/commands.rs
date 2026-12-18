#![cfg(feature = "native-lore")]

use std::{
    fs,
    process::{Command, Output},
};

use serde_json::{Value, json};
use tempfile::TempDir;

fn cli(home: &TempDir, arguments: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_veoveo"));
    command
        .current_dir(home.path())
        .env("XDG_CONFIG_HOME", home.path());
    for name in [
        "VEOVEO_CLI_HUB",
        "VEOVEO_CLI_PROFILE",
        "VEOVEO_CLI_CONTEXT",
        "VEOVEO_CLI_BEARER_ENV",
        "VEOVEO_CLI_KEY_DIRECTORY",
        "VEOVEO_CLI_GRANT_DIRECTORY",
        "VEOVEO_CLI_NON_INTERACTIVE",
        "VEOVEO_CLI_CONNECT",
        "VEOVEO_LORE_REMOTE",
        "VEOVEO_INSTALLER",
        "VEOVEO_INSTALLER_PRIVATE",
    ] {
        command.env_remove(name);
    }
    command.args(arguments).output().unwrap()
}

fn answer(output: Output, status: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(status),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn bare_help_and_shell_completion_include_the_new_commands() {
    let home = TempDir::new().unwrap();
    let help = cli(&home, &[]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("veoveo capabilities console"));
    assert!(help.contains("veoveo lore status"));
    let ps = answer(cli(&home, &["--json", "completions", "powershell"]), 0);
    let script = ps["script"].as_str().unwrap();
    assert!(script.contains("Register-ArgumentCompleter"));
    assert!(script.contains("context") && script.contains("factory"));
}

#[test]
fn invalid_usage_is_one_json_document_and_does_not_echo_raw_arguments() {
    let home = TempDir::new().unwrap();
    let result = answer(
        cli(&home, &["--json", "factory", "unrecognized-fixture-secret"]),
        2,
    );
    assert_eq!(result["error"]["code"], "usage_error");
    assert!(!result.to_string().contains("unrecognized-fixture-secret"));
}

#[test]
fn contexts_supply_defaults_but_explicit_origins_win_and_runtime_cannot_be_retargeted() {
    let home = TempDir::new().unwrap();
    let saved = answer(
        cli(
            &home,
            &[
                "--json",
                "context",
                "set",
                "work",
                "--activate",
                "--hub",
                "https://site.example.com",
                "--profile",
                "work",
                "--lore-remote",
                "grpcs://lore.example.com:41337",
            ],
        ),
        0,
    );
    assert_eq!(saved["connection"]["hub"], "https://site.example.com/");
    let listed = answer(cli(&home, &["--json", "context", "list"]), 0);
    assert_eq!(listed["active"], "work");

    let missing = answer(cli(&home, &["--json", "factory", "list"]), 1);
    assert_eq!(missing["error"]["code"], "sign_in_required");
    assert!(
        missing["error"]["message"]
            .as_str()
            .unwrap()
            .contains("veoveo --hub https://site.example.com --profile work --interactive login")
    );
    let missing = answer(
        cli(
            &home,
            &["--json", "--hub", "https://override.example.com", "login"],
        ),
        1,
    );
    assert!(
        missing["error"]["message"]
            .as_str()
            .unwrap()
            .contains("https://override.example.com")
    );
    let clone = answer(
        cli(
            &home,
            &[
                "--json",
                "--hub",
                "https://override.example.com",
                "lore",
                "clone",
                "fixture",
            ],
        ),
        1,
    );
    assert!(
        clone["error"]["message"]
            .as_str()
            .unwrap()
            .contains("https://override.example.com")
    );
    let managed = answer(
        cli(
            &home,
            &[
                "--json",
                "--context",
                "work",
                "--bearer-env",
                "FIXTURE_HUB_TOKEN",
                "tools",
            ],
        ),
        1,
    );
    assert!(
        managed["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cannot select a connection")
    );

    answer(cli(&home, &["--json", "context", "use", "work"]), 0);
    answer(cli(&home, &["--json", "context", "remove", "work"]), 0);
    let listed = answer(cli(&home, &["--json", "context", "list"]), 0);
    assert!(listed["active"].is_null());
    assert_eq!(listed["contexts"], json!({}));
}

#[test]
fn installation_versions_reads_the_public_component_lock_offline() {
    let home = TempDir::new().unwrap();
    fs::write(
        home.path().join("component-lock.json"),
        json!({
            "format": "https://veoveo.ai/formats/component-lock",
            "components": [{
                "name": "veoveo-hub-sdk",
                "repository": "https://github.com/VeoveoAI/veoveo-hub-sdk",
                "revision": "b25d402c12341234123412341234123412341234"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let result = answer(cli(&home, &["--json", "installation", "versions"]), 0);
    assert_eq!(result["source"], "desired");
    assert_eq!(result["lock"]["components"][0]["name"], "veoveo-hub-sdk");
}

#[test]
fn missing_installer_has_an_actionable_error() {
    let home = TempDir::new().unwrap();
    let result = answer(
        cli(
            &home,
            &[
                "--json",
                "installation",
                "plan",
                "--private",
                ".",
                "--installer",
                "fixture-missing-installer",
            ],
        ),
        1,
    );
    assert!(
        result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("set --installer")
    );
}

#[cfg(unix)]
#[test]
fn delegated_plan_preserves_distinct_typed_outcomes_and_rejects_raw_output() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = TempDir::new().unwrap();
    let executable = home.path().join("installer-fixture");
    let run = || {
        cli(
            &home,
            &[
                "--json",
                "installation",
                "verify",
                "--private",
                ".",
                "--installer",
                executable.to_str().unwrap(),
            ],
        )
    };
    for (exit, outcome, differences, unreadable) in [
        (0, "matches", 0, 0),
        (2, "differences", 1, 0),
        (3, "unreadable", 0, 1),
        (4, "differences_and_unreadable", 1, 1),
    ] {
        let counts = serde_json::json!({"matching": 1, "differences": differences, "unreadable": unreadable});
        let report = serde_json::json!({"action": "plan", "status": exit, "outcome": outcome, "counts": counts, "checks": [{"name": "comparison", "code": outcome, "elapsedMs": 2, "step": 1, "counts": counts}]});
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\nprintf 'fixture-sensitive-output' >&2\nprintf '%s' '{}'\nexit {exit}\n",
                report
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let result = answer(run(), exit);
        assert_eq!(result["outcome"], outcome);
        assert_eq!(result["installerExit"], exit);
        assert!(!result.to_string().contains("fixture-sensitive-output"));
    }
    fs::write(
        &executable,
        "#!/bin/sh\nprintf 'fixture-sensitive-output'\nexit 2\n",
    )
    .unwrap();
    let malformed = answer(run(), 1);
    assert_eq!(malformed["error"]["code"], "command_failed");
    assert!(!malformed.to_string().contains("fixture-sensitive-output"));
}

#[cfg(unix)]
#[test]
fn preflight_rejects_an_incomplete_success_and_preserves_safe_failure_measurements() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = TempDir::new().unwrap();
    let executable = home.path().join("installer-fixture");
    let run = || {
        cli(
            &home,
            &[
                "--json",
                "installation",
                "preflight",
                "--peak-bytes",
                "256",
                "--private",
                ".",
                "--installer",
                executable.to_str().unwrap(),
            ],
        )
    };
    let report = serde_json::json!({"action":"preflight", "status":0, "outcome":"ready", "checks":[{"name":"openshell", "code":"skipped", "elapsedMs":0}]});
    fs::write(
        &executable,
        format!("#!/bin/sh\nprintf '%s' '{}'\n", report),
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let result = answer(run(), 1);
    assert_eq!(result["error"]["code"], "command_failed");
    let report = serde_json::json!({"action":"preflight", "status":1, "outcome":"failed", "checks":[{"name":"node_filesystem", "code":"insufficient_capacity", "elapsedMs":3, "node":1, "availableBytes":1024, "requiredBytes":2048, "peakBytes":256}]});
    fs::write(
        &executable,
        format!("#!/bin/sh\nprintf '%s' '{}'\nexit 1\n", report),
    )
    .unwrap();
    let result = answer(run(), 1);
    assert_eq!(result["checks"][0]["availableBytes"], 1024);
    assert_eq!(result["checks"][0]["requiredBytes"], 2048);
    assert_eq!(result["checks"][0]["retryable"], false);
}

#[test]
fn timeout_argument_has_a_bounded_range_and_machine_readable_usage() {
    let home = TempDir::new().unwrap();
    for seconds in ["0", "18446744073709551615"] {
        let result = answer(cli(&home, &["--json", "--timeout", seconds, "tools"]), 2);
        assert_eq!(result["error"]["code"], "usage_error");
        assert_eq!(result["error"]["retryable"], false);
    }
}

#[cfg(unix)]
#[test]
fn a_timed_out_installer_child_is_reaped_and_reports_an_unknown_write_outcome() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = TempDir::new().unwrap();
    let executable = home.path().join("installer-fixture");
    fs::write(
        &executable,
        "#!/bin/sh\nprintf '%s' $$ > child.pid\nexec /bin/sleep 30\n",
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let started = std::time::Instant::now();
    let result = answer(
        cli(
            &home,
            &[
                "--json",
                "--timeout",
                "3",
                "installation",
                "apply",
                "--private",
                ".",
                "--installer",
                executable.to_str().unwrap(),
            ],
        ),
        1,
    );
    assert_eq!(result["error"]["code"], "timeout");
    assert_eq!(result["error"]["outcome"], "unknown");
    assert_eq!(result["error"]["retryable"], false);
    assert!(started.elapsed() < std::time::Duration::from_secs(8));
    let pid = fs::read_to_string(home.path().join("child.pid")).unwrap();
    assert!(pid.parse::<u32>().is_ok());
    let status = Command::new("/bin/kill")
        .args(["-0", &pid])
        .output()
        .unwrap()
        .status;
    assert!(!status.success(), "the installer fixture remained alive");
}
