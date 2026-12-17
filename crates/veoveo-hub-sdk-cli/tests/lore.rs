#![cfg(feature = "native-lore")]

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

use serde_json::Value;
use uuid::Uuid;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("veoveo-lore-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_veoveo"));
        command
            .current_dir(&self.0)
            .env("PATH", "")
            .env("LORE_GLOBAL_PATH", self.0.join("global"))
            .env("LORE_AUTH_PATH", self.0.join("auth"))
            .env("LORE_AUTH_STORE", "fallback")
            .env("LORE_USE_SERVICE", "0")
            .env_remove("LORE_SERVICE_EXECUTABLE")
            .env_remove("LORE_IDENTITY_TOKEN")
            .env_remove("LORE_IDENTITY")
            .env_remove("LORE_ACCESS_TOKEN")
            .env_remove("VEOVEO_CLI_BEARER_ENV")
            .env_remove("VEOVEO_CLI_NON_INTERACTIVE")
            .env_remove("VEOVEO_CLI_KEY_DIRECTORY")
            .env_remove("VEOVEO_LORE_REMOTE");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let output = self.command().arg("--json").args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{args:?}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["status"], 0, "{args:?}: {value}");
        value
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn ordinary_working_tree_uses_the_embedded_library_with_an_empty_path() {
    let scratch = Scratch::new();
    let help = scratch.run(&["--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("tools"));
    assert!(String::from_utf8_lossy(&help.stdout).contains("factory"));

    let created = scratch.json(&["lore", "--identity", "fixture-author", "init", "repo"]);
    assert_eq!(created["events"][0]["kind"], "repository");
    let source = scratch.0.join("repo").join("sample.txt");
    fs::write(&source, b"embedded test fixture\n").unwrap();

    let status = scratch.json(&["lore", "--repository-path", "repo", "status", "--offline"]);
    assert!(
        status["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| { event["kind"] == "file" && event["data"]["path"] == "sample.txt" }),
        "{status}"
    );
    scratch.json(&["lore", "--repository-path", "repo", "stage", "."]);
    let commit = scratch.json(&[
        "lore",
        "--repository-path",
        "repo",
        "commit",
        "--offline",
        "--identity",
        "fixture-author",
        "-m",
        "Fixture revision",
    ]);
    let recorded = &commit["events"][0]["data"]["revision"];
    assert!(recorded.is_string(), "{commit}");

    fs::write(source, b"changed fixture\n").unwrap();
    let diff = scratch.json(&["lore", "--repository-path", "repo", "diff", "sample.txt"]);
    let patch = diff["events"][0]["data"]["patch"].as_str().unwrap();
    assert!(patch.contains("-embedded test fixture"));
    assert!(patch.contains("+changed fixture"));
    let history = scratch.json(&[
        "lore",
        "--repository-path",
        "repo",
        "history",
        "--limit",
        "1",
    ]);
    assert_eq!(&history["events"][0]["data"]["revision"], recorded);

    let missing = scratch.run(&[
        "lore",
        "--repository-path",
        "missing",
        "status",
        "--offline",
    ]);
    assert!(!missing.status.success());
}

#[test]
fn a_bound_checkout_refuses_another_hub_before_native_or_factory_requests() {
    let scratch = Scratch::new();
    scratch.json(&["lore", "init", "repo"]);
    let repo = scratch.0.join("repo");
    fs::write(
        repo.join(".lore/veoveo-hub-origin"),
        "https://first.example.test\n",
    )
    .unwrap();
    scratch.json(&["lore", "--repository-path", "repo", "status", "--offline"]);

    for arguments in [
        &["lore", "push", "--wait"][..],
        &["lore", "login", "grpc://127.0.0.1:1"][..],
        &["factory", "status"][..],
    ] {
        let output = scratch
            .command()
            .current_dir(&repo)
            .args(["--json", "--hub", "https://second.example.test"])
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{arguments:?}");
        assert!(output.stderr.is_empty());
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            result["error"]["message"]
                .as_str()
                .unwrap()
                .contains("this checkout belongs to https://first.example.test"),
            "{result}"
        );
    }
}

#[test]
fn a_malformed_remote_does_not_prevent_explicit_offline_reads() {
    let scratch = Scratch::new();
    scratch.json(&["lore", "init", "repo"]);
    let path = scratch.0.join("repo/.lore/config.toml");
    let config = fs::read_to_string(&path).unwrap();
    assert!(config.contains("remote_url = \"\""));
    fs::write(
        &path,
        config.replace("remote_url = \"\"", "remote_url = \"malformed-fixture\""),
    )
    .unwrap();
    scratch.json(&["lore", "--repository-path", "repo", "status", "--offline"]);
    let output = scratch.run(&["--json", "lore", "--repository-path", "repo", "status"]);
    assert_eq!(output.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        result["error"]["message"],
        "the working tree names an invalid native Lore remote"
    );
}

#[test]
fn agent_lore_login_without_a_session_does_not_contact_the_remote() {
    let scratch = Scratch::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let remote = format!("grpc://{}", listener.local_addr().unwrap());
    for flags in [&[][..], &["--non-interactive"], &["--json"]] {
        let output = scratch
            .command()
            .args(flags)
            .args(["lore", "login", "--no-browser", &remote])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        if flags.contains(&"--json") {
            let error: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(error["error"]["code"], "sign_in_required");
            assert!(
                error["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("veoveo --interactive lore login")
            );
            assert!(stderr.is_empty(), "{stderr}");
        } else {
            assert!(
                stderr.contains("veoveo --interactive lore login"),
                "{stderr}"
            );
            assert!(!stderr.contains("Approve Lore sign-in"));
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn human_lore_login_in_a_computer_can_contact_its_native_remote() {
    let scratch = Scratch::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = format!("grpc://{}", listener.local_addr().unwrap());
    let mut command = scratch.command();
    command
        .args([
            "--interactive",
            "lore",
            "login",
            "--reauthenticate",
            "--no-browser",
            "--timeout-seconds",
            "8",
        ])
        .env("VEOVEO_CLI_PROFILE", "computer")
        .env("VEOVEO_CLI_BEARER_ENV", "HUB_FIXTURE_REFERENCE")
        .env(
            "HUB_FIXTURE_REFERENCE",
            "openshell:resolve:env:HUB_FIXTURE_REFERENCE",
        )
        .env("LORE_IDENTITY", "fixture-owner")
        .env(
            "LORE_ACCESS_TOKEN",
            "openshell:resolve:env:LORE_ACCESS_TOKEN",
        )
        .env("VEOVEO_LORE_REMOTE", remote)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    match tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept()).await {
        Ok(Ok(_)) => child.kill().await.unwrap(),
        result => {
            let output = child.wait_with_output().await.unwrap();
            panic!(
                "expected native connection, received {result:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn native_branch_switch_restores_the_requested_branch_and_its_committed_bytes() {
    let scratch = Scratch::new();
    scratch.json(&["lore", "--identity", "fixture-author", "init", "repo"]);
    let fixture = scratch.0.join("repo/sample.txt");
    fs::write(&fixture, b"main branch\n").unwrap();
    scratch.json(&["lore", "--repository-path", "repo", "stage", "."]);
    scratch.json(&[
        "lore",
        "--repository-path",
        "repo",
        "commit",
        "--offline",
        "--identity",
        "fixture-author",
        "-m",
        "Main fixture",
    ]);
    scratch.json(&[
        "lore",
        "--repository-path",
        "repo",
        "branch",
        "create",
        "--offline",
        "preview",
    ]);
    let branches = scratch.json(&["lore", "--repository-path", "repo", "branch", "list"]);
    assert!(
        branches["events"].as_array().unwrap().iter().any(|event| {
            event["data"]["name"] == "preview" && event["data"]["isCurrent"] == true
        }),
        "{branches}"
    );
    fs::write(&fixture, b"preview branch\n").unwrap();
    scratch.json(&["lore", "--repository-path", "repo", "stage", "."]);
    scratch.json(&[
        "lore",
        "--repository-path",
        "repo",
        "commit",
        "--offline",
        "--identity",
        "fixture-author",
        "-m",
        "Preview fixture",
    ]);
    scratch.json(&[
        "lore",
        "--repository-path",
        "repo",
        "branch",
        "switch",
        "--offline",
        "main",
    ]);
    assert_eq!(fs::read(&fixture).unwrap(), b"main branch\n");
    scratch.json(&[
        "lore",
        "--repository-path",
        "repo",
        "branch",
        "switch",
        "--offline",
        "preview",
    ]);
    assert_eq!(fs::read(fixture).unwrap(), b"preview branch\n");
}

#[test]
fn a_virtual_working_tree_is_refused_without_starting_a_lore_service() {
    let scratch = Scratch::new();
    let metadata = scratch.0.join("virtual/.lore");
    fs::create_dir_all(&metadata).unwrap();
    fs::write(metadata.join("config.toml"), "[vfs]\nvfs_type = \"Fuse\"\n").unwrap();
    let output = scratch.run(&["lore", "--repository-path", "virtual", "status"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires an ordinary working tree"));
}
