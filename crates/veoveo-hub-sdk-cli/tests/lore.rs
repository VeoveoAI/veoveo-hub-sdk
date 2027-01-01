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
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("LORE_GLOBAL_PATH", self.0.join("global"))
            .env("LORE_AUTH_PATH", self.0.join("auth"))
            .env("LORE_AUTH_STORE", "fallback")
            .env("LORE_USE_SERVICE", "0")
            .env("VEOVEO_CLI_GRANT_DIRECTORY", self.0.join("hub-grants"))
            .env_remove("LORE_SERVICE_EXECUTABLE")
            .env_remove("LORE_UDS_SOCKET")
            .env_remove("_VEOVEO_NATIVE_WORKER")
            .env_remove("LORE_IDENTITY_TOKEN")
            .env_remove("LORE_IDENTITY")
            .env_remove("LORE_ACCESS_TOKEN")
            .env_remove("VEOVEO_CLI_BEARER_ENV")
            .env_remove("VEOVEO_CLI_NON_INTERACTIVE")
            .env_remove("VEOVEO_CLI_TIMEOUT")
            .env_remove("_VEOVEO_NATIVE_DIRECT_WORKER")
            .env_remove("_VEOVEO_WORKER_DEADLINE_MS")
            .env_remove("VEOVEO_CLI_KEY_DIRECTORY")
            .env_remove("VEOVEO_CLI_HUB")
            .env_remove("VEOVEO_CLI_PROFILE")
            .env_remove("VEOVEO_CLI_CONTEXT")
            .env_remove("VEOVEO_CLI_CONNECT")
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

    let repository = "ab".repeat(16);
    let revision = "cd".repeat(32);
    for arguments in [
        &["lore", "push", "--wait"][..],
        &[
            "lore",
            "link",
            "add",
            "mount",
            &repository,
            "/",
            "--pin",
            &revision,
        ][..],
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
    assert!(!repo.join("mount").exists());
    let status = scratch.json(&["lore", "--repository-path", "repo", "status", "--offline"]);
    assert_eq!(status["events"].as_array().unwrap().len(), 1);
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
fn stage_uses_the_managed_recipient_unless_explicitly_offline() {
    let scratch = Scratch::new();
    scratch.json(&["lore", "init", "repo"]);
    let worktree = scratch.0.join("repo");
    fs::write(worktree.join("marker.txt"), b"local fixture\n").unwrap();
    let foreign = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let managed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config_path = worktree.join(".lore/config.toml");
    let config = fs::read_to_string(&config_path).unwrap();
    let foreign_url = format!("grpc://{}", foreign.local_addr().unwrap());
    fs::write(
        config_path,
        config.replace(
            "remote_url = \"\"",
            &format!("remote_url = \"{foreign_url}\""),
        ),
    )
    .unwrap();

    let stage = |flags: &[&str]| {
        scratch
            .command()
            .args(["--json", "lore", "--repository-path", "repo", "stage"])
            .args(flags)
            .arg("marker.txt")
            .env("VEOVEO_CLI_PROFILE", "computer")
            .env("VEOVEO_CLI_BEARER_ENV", "FIXTURE_HUB_REFERENCE")
            .env(
                "FIXTURE_HUB_REFERENCE",
                "openshell:resolve:env:FIXTURE_HUB_REFERENCE",
            )
            .env(
                "LORE_ACCESS_TOKEN",
                "openshell:resolve:env:LORE_ACCESS_TOKEN",
            )
            .env("LORE_IDENTITY", "fixture-owner")
            .env(
                "VEOVEO_LORE_REMOTE",
                format!("grpc://{}", managed.local_addr().unwrap()),
            )
            .output()
            .unwrap()
    };

    let refused = stage(&[]);
    assert_eq!(refused.status.code(), Some(1));
    let error: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("native Lore remote differs")
    );

    let offline = stage(&["--offline"]);
    assert!(
        offline.status.success(),
        "{}",
        String::from_utf8_lossy(&offline.stdout)
    );
    let staged: Value = serde_json::from_slice(&offline.stdout).unwrap();
    assert!(
        staged["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| { event["kind"] == "file" && event["data"]["path"] == "marker.txt" }),
        "{staged}"
    );
    for listener in [foreign, managed] {
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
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

#[cfg(unix)]
#[test]
#[ignore = "requires VEOVEO_TEST_LORE_SERVER pointing to the pinned loreserver binary"]
fn a_materialized_clone_can_stage_and_commit_with_the_native_server_stopped() {
    use std::{
        net::{TcpListener, TcpStream},
        process::{Child, Stdio},
        time::{Duration, Instant},
    };

    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let scratch = Scratch::new();
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let config = scratch.0.join("server-config");
    fs::create_dir(&config).unwrap();
    fs::write(
        config.join("local.toml"),
        format!(
            r#"[server.grpc]
enabled = true
host = "127.0.0.1"
port = {}
[server.grpc_internal]
enabled = false
[server.quic]
enabled = false
[server.quic_internal]
enabled = false
[server.http]
enabled = false
[immutable_store]
mode = "local"
[mutable_store]
mode = "local"
[lock_store]
mode = "local"
"#,
            address.port(),
        ),
    )
    .unwrap();
    let executable = PathBuf::from(std::env::var_os("VEOVEO_TEST_LORE_SERVER").unwrap());
    assert!(executable.is_absolute() && executable.is_file());
    drop(reservation);
    let mut server = Server(
        Command::new(executable)
            .current_dir(&scratch.0)
            .env_clear()
            .env("HOME", &scratch.0)
            .env("LORE_GLOBAL_PATH", scratch.0.join("server-global"))
            .env("LORE_AUTH_PATH", scratch.0.join("server-auth"))
            .env("LORE_CONFIG_PATH", &config)
            .arg("--config")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let ready = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(server.0.try_wait().unwrap().is_none(), "Lore server exited");
        if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            break;
        }
        assert!(Instant::now() < ready, "Lore server did not start");
        std::thread::sleep(Duration::from_millis(50));
    }

    let remote = format!("grpc://{address}/offline-stage-fixture");
    let lore = |args: &[&str]| {
        let mut command = vec!["lore", "--identity", "fixture-author"];
        command.extend_from_slice(args);
        scratch.json(&command)
    };
    lore(&["init", "source", "--remote", &remote]);
    for folder in ["left", "right"] {
        let path = scratch.0.join("source").join(folder);
        fs::create_dir(&path).unwrap();
        fs::write(path.join("marker"), folder).unwrap();
    }
    fs::write(
        scratch.0.join("source/original.txt"),
        b"published fixture\n",
    )
    .unwrap();
    lore(&["--repository-path", "source", "stage", "."]);
    let original = lore(&[
        "--repository-path",
        "source",
        "commit",
        "--offline",
        "-m",
        "Seed fixture",
    ]);
    let pushed = lore(&["--repository-path", "source", "push"]);
    assert_eq!(pushed["push"]["branch"], "main");
    assert_eq!(
        pushed["push"]["revision"],
        original["events"][0]["data"]["revision"]
    );
    let repeated = lore(&["--repository-path", "source", "push"]);
    assert_eq!(repeated["push"], pushed["push"]);

    let parent = format!("grpc://{address}/link-parent");
    lore(&["init", "parent", "--remote", &parent]);
    let refused = scratch.run(&[
        "lore",
        "--identity",
        "fixture-author",
        "--repository-path",
        "parent",
        "link",
        "add",
        "mount",
        pushed["push"]["repository"].as_str().unwrap(),
        "/",
        "--pin",
        &"ab".repeat(32),
    ]);
    assert!(!refused.status.success());
    assert!(!scratch.0.join("parent/mount").exists());
    let linked = lore(&[
        "--repository-path",
        "parent",
        "link",
        "add",
        "mount",
        pushed["push"]["repository"].as_str().unwrap(),
        "/",
        "--pin",
        pushed["push"]["revision"].as_str().unwrap(),
    ]);
    let link = linked["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == "link")
        .unwrap();
    assert_eq!(link["data"]["linkRepository"], pushed["push"]["repository"]);
    assert_eq!(link["data"]["revision"], pushed["push"]["revision"]);
    assert_eq!(link["data"]["linkPath"], "mount");
    assert_eq!(
        fs::read(scratch.0.join("parent/mount/original.txt")).unwrap(),
        b"published fixture\n"
    );

    // Keep the source folders disjoint so only the native pin changes.
    let split = format!("grpc://{address}/link-folders");
    lore(&["init", "folders", "--remote", &split]);
    let repository = pushed["push"]["repository"].as_str().unwrap();
    let pin = pushed["push"]["revision"].as_str().unwrap();
    let mount = |folder: &str, revision: &str| {
        scratch.run(&[
            "--json",
            "lore",
            "--identity",
            "fixture-author",
            "--repository-path",
            "folders",
            "link",
            "add",
            folder,
            repository,
            &format!("/{folder}"),
            "--pin",
            revision,
        ])
    };
    assert!(mount("left", pin).status.success());
    lore(&["--repository-path", "source", "branch", "create", "topic"]);
    fs::write(scratch.0.join("source/right/marker"), "other").unwrap();
    lore(&["--repository-path", "source", "stage", "right/marker"]);
    lore(&[
        "--repository-path",
        "source",
        "commit",
        "-m",
        "Other branch",
    ]);
    let topic = lore(&["--repository-path", "source", "push", "topic"]);
    let other = topic["push"]["revision"].as_str().unwrap();
    assert_ne!(pin, other);
    let refused = mount("right", other);
    assert_eq!(refused.status.code(), Some(1));
    let document: Value = serde_json::from_slice(&refused.stdout).unwrap();
    let error = &document["error"];
    assert_eq!(error["code"], "command_failed");
    assert_eq!(error["retryable"], false);
    assert!(
        error["nextAction"]
            .as_str()
            .unwrap()
            .contains("same revision"),
        "{error}"
    );
    assert!(!error.to_string().contains(repository));
    assert!(!scratch.0.join("folders/right").exists());
    assert_eq!(
        fs::read(scratch.0.join("folders/left/marker")).unwrap(),
        b"left"
    );
    assert!(mount("right", pin).status.success());
    assert_eq!(
        fs::read(scratch.0.join("folders/right/marker")).unwrap(),
        b"right"
    );

    let cloned = lore(&["clone", &remote, "checkout"]);
    assert_eq!(
        cloned["events"][0]["data"]["revision"],
        original["events"][0]["data"]["revision"]
    );
    let status = lore(&[
        "--repository-path",
        "checkout",
        "status",
        "--offline",
        "--no-scan",
    ]);
    let head = status["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == "head")
        .unwrap();
    assert_eq!(pushed["push"]["repository"], head["data"]["repository"]);
    assert_eq!(pushed["push"]["revision"], head["data"]["revision"]);
    assert_eq!(
        fs::read(scratch.0.join("checkout/original.txt")).unwrap(),
        b"published fixture\n"
    );
    drop(server);
    assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());

    fs::write(scratch.0.join("checkout/marker.txt"), b"offline fixture\n").unwrap();
    let staged = lore(&[
        "--repository-path",
        "checkout",
        "stage",
        "--offline",
        "marker.txt",
    ]);
    assert!(
        staged["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| { event["kind"] == "file" && event["data"]["path"] == "marker.txt" }),
        "{staged}"
    );
    let commit = lore(&[
        "--repository-path",
        "checkout",
        "commit",
        "--offline",
        "-m",
        "Offline marker",
    ]);
    let new_revision = &commit["events"][0]["data"]["revision"];
    assert!(new_revision.is_string());
    assert_ne!(new_revision, &original["events"][0]["data"]["revision"]);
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
