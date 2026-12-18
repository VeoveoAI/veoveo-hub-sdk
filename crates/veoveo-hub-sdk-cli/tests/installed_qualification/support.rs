//! Bounded installed-process observations with an intentionally private raw output.
use std::{
    env, fs,
    io::Read as _,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _};

const MAX_STDOUT: usize = 16 * 1024 * 1024;
const MAX_STDERR: usize = 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_FILES: usize = 10_000;
const MAX_ENTRIES: usize = 20_000;
const MAX_FILE_BYTES: u64 = 200 * 1024 * 1024;

pub fn required(name: &str) -> Result<String> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .with_context(|| format!("set {name}"))
}

pub fn optional(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

pub fn expected_hex(name: &str, length: usize) -> Result<String> {
    let value = required(name)?;
    ensure!(
        is_hex(&value, length),
        "{name} must be a {length}-digit hexadecimal identifier"
    );
    Ok(value.to_ascii_lowercase())
}

pub fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn safe_label(label: &str, limit: usize) -> bool {
    !label.is_empty()
        && label.len() <= limit
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
}

pub fn opt_in(name: &str) -> Result<()> {
    ensure!(
        optional(name).as_deref() == Some("1"),
        "set {name}=1 only for the disposable qualification fixture"
    );
    Ok(())
}

pub fn directory(name: &str) -> Result<PathBuf> {
    let path = fs::canonicalize(required(name)?)
        .map_err(|_| anyhow::anyhow!("{name} is not an accessible directory"))?;
    ensure!(path.is_dir(), "{name} must name a directory");
    Ok(path)
}

pub fn path_arg(path: &Path) -> Result<&str> {
    path.to_str().context("qualification path must be UTF-8")
}

fn executable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o111 == 0 {
        return false;
    }
    metadata.is_file()
}

pub fn resolve_binary(
    variable: &str,
    fallback_variable: Option<&str>,
    file: &str,
) -> Result<PathBuf> {
    let explicit = env::var_os(variable).or_else(|| fallback_variable.and_then(env::var_os));
    let explicit = explicit.map(PathBuf::from);
    let requested = explicit.as_deref().unwrap_or_else(|| Path::new(file));
    let path =
        if requested.components().count() != 1 || (explicit.is_some() && executable(requested)) {
            requested.to_owned()
        } else {
            let search = env::var_os("PATH")
                .context("PATH is unavailable; supply the installed executable explicitly")?;
            env::split_paths(&search)
                .map(|directory| directory.join(requested))
                .find(|path| executable(path))
                .with_context(|| format!("installed {file} is unavailable; set {variable}"))?
        };
    ensure!(
        executable(&path),
        "{variable} must name an executable regular file"
    );
    fs::canonicalize(path)
        .map_err(|_| anyhow::anyhow!("could not resolve the installed {file} executable"))
}

fn digest_file(path: &Path, limit: u64) -> Result<(u64, [u8; 32])> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .map_err(|_| anyhow::anyhow!("could not open a qualification file safely"))?;
    let metadata = file
        .metadata()
        .map_err(|_| anyhow::anyhow!("could not inspect a qualification file"))?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "qualification file is not regular or exceeds the byte limit"
    );
    let mut hash = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|_| anyhow::anyhow!("could not read a qualification file"))?;
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(count as u64)
            .context("qualification file size overflow")?;
        ensure!(bytes <= limit, "qualification file exceeds the byte limit");
        hash.update(&buffer[..count]);
    }
    ensure!(
        bytes == metadata.len(),
        "qualification file changed during measurement"
    );
    Ok((bytes, hash.finalize().into()))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(encoded, "{byte:02x}").expect("writing to String is infallible");
    }
    encoded
}

pub fn binary_digest(path: &Path) -> Result<String> {
    Ok(hex(&digest_file(path, MAX_BINARY_BYTES)?.1))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub file_count: usize,
    pub total_bytes: u64,
    pub manifest_sha256: String,
}

/// The previous independent P0 manifest format, with a fail-closed ordinary-tree
/// scope. Path components determine ordering, and native metadata is excluded.
pub fn manifest(root: &Path) -> Result<Manifest> {
    ensure!(
        fs::symlink_metadata(root).is_ok_and(|metadata| metadata.is_dir()),
        "qualification checkout is not an ordinary directory"
    );
    let mut pending = vec![(root.to_owned(), Vec::<String>::new())];
    let mut files = Vec::new();
    let mut entries = 0;
    while let Some((directory, components)) = pending.pop() {
        for entry in fs::read_dir(directory)
            .map_err(|_| anyhow::anyhow!("could not enumerate the qualification checkout"))?
        {
            let entry = entry.map_err(|_| {
                anyhow::anyhow!("could not enumerate a qualification checkout entry")
            })?;
            entries += 1;
            ensure!(
                entries <= MAX_ENTRIES,
                "qualification checkout exceeds its entry limit"
            );
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("qualification path is not UTF-8"))?;
            if name == ".lore" {
                continue;
            }
            let mut relative = components.clone();
            relative.push(name);
            let kind = entry
                .file_type()
                .map_err(|_| anyhow::anyhow!("could not inspect a qualification checkout entry"))?;
            if kind.is_dir() {
                pending.push((entry.path(), relative));
            } else if kind.is_file() {
                files.push((relative, entry.path()));
                ensure!(
                    files.len() <= MAX_FILES,
                    "qualification checkout exceeds its file limit"
                );
            } else {
                anyhow::bail!("qualification checkout contains a symlink or special file");
            }
        }
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    let mut digest = Sha256::new();
    let mut total_bytes = 0_u64;
    for (components, path) in &files {
        let relative = components.join("/");
        let (length, content_hash) = digest_file(path, MAX_FILE_BYTES - total_bytes)?;
        total_bytes += length;
        digest.update(
            u32::try_from(relative.len())
                .context("qualification path exceeds the format limit")?
                .to_be_bytes(),
        );
        digest.update(relative.as_bytes());
        digest.update(length.to_be_bytes());
        digest.update(content_hash);
    }
    Ok(Manifest {
        file_count: files.len(),
        total_bytes,
        manifest_sha256: hex(&digest.finalize()),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Assertion {
    name: &'static str,
    passed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Stage {
    name: &'static str,
    elapsed_ms: u128,
    exit: Option<i32>,
    stdout_bytes: usize,
    stderr_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
    assertions: Vec<Assertion>,
    #[serde(skip_serializing_if = "Value::is_null")]
    facts: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Evidence {
    scenario: &'static str,
    binary_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    installer_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cli_version: Option<String>,
    completed: bool,
    stages: Vec<Stage>,
}

pub struct Answer {
    pub stage: usize,
    pub exit: i32,
    pub document: Value,
}

pub struct Runner {
    binary: PathBuf,
    evidence: Evidence,
}

impl Runner {
    pub fn new(scenario: &'static str) -> Result<Self> {
        let expected = expected_hex("VEOVEO_QUALIFY_CLI_SHA256", 64)?;
        let binary = resolve_binary(
            "VEOVEO_QUALIFY_CLI",
            None,
            if cfg!(windows) {
                "veoveo.exe"
            } else {
                "veoveo"
            },
        )?;
        let actual = binary_digest(&binary)?;
        let runner = Self {
            binary,
            evidence: Evidence {
                scenario,
                binary_sha256: actual,
                installer_sha256: None,
                cli_version: None,
                completed: false,
                stages: Vec::new(),
            },
        };
        ensure!(
            runner.evidence.binary_sha256 == expected,
            "installed CLI SHA-256 does not match the supplied reference"
        );
        Ok(runner)
    }

    pub fn installer(&mut self) -> Result<PathBuf> {
        let expected = expected_hex("VEOVEO_QUALIFY_INSTALLER_SHA256", 64)?;
        let binary = resolve_binary(
            "VEOVEO_QUALIFY_INSTALLER",
            Some("VEOVEO_INSTALLER"),
            if cfg!(windows) {
                "veoveo-installer.exe"
            } else {
                "veoveo-installer"
            },
        )?;
        let actual = binary_digest(&binary)?;
        let matches = actual == expected;
        self.evidence.installer_sha256 = Some(actual);
        ensure!(
            matches,
            "installed installer SHA-256 does not match the supplied reference"
        );
        Ok(binary)
    }

    pub async fn version(&mut self, cwd: &Path) -> Result<()> {
        let capture = self
            .capture("cli_version", &["--version"], cwd, Duration::from_secs(10))
            .await?;
        let stage = capture.stage;
        self.check(stage, "version_exit_success", capture.exit == 0)?;
        let text = std::str::from_utf8(&capture.stdout)
            .map(str::trim)
            .unwrap_or_default();
        let version = text
            .strip_prefix("veoveo ")
            .filter(|version| safe_label(version, 80))
            .context("installed CLI did not report a recognized version")?;
        self.evidence.cli_version = Some(version.to_owned());
        Ok(())
    }

    pub async fn command(
        &mut self,
        name: &'static str,
        cwd: &Path,
        seconds: u64,
        args: &[&str],
    ) -> Result<Answer> {
        let limit = seconds.to_string();
        let mut arguments = vec!["--non-interactive", "--json", "--timeout", limit.as_str()];
        arguments.extend_from_slice(args);
        let capture = self
            .capture(name, &arguments, cwd, Duration::from_secs(seconds + 15))
            .await?;
        let doc = match parse_document(&capture.stdout) {
            Ok(value) => value,
            Err(error) => {
                self.evidence.stages[capture.stage].error_code = Some("invalid_json");
                return Err(error);
            }
        };
        let stage = capture.stage;
        self.evidence.stages[stage].error_code = safe_error_code(&doc);
        // Receipts are valuable even when a subsequent wait failed. Only fixed
        // identifiers and the known fixture branch can enter the evidence.
        for key in ["push", "partialPush"] {
            if let Some(receipt) = doc.get(key).and_then(safe_receipt) {
                self.fact(stage, key, receipt);
            }
        }
        if doc["error"]["outcome"] == "push_completed" {
            self.fact(stage, "reportedOutcome", json!("push_completed"));
        }
        Ok(Answer {
            stage,
            exit: capture.exit,
            document: doc,
        })
    }

    pub fn check(&mut self, stage: usize, assertion: &'static str, passed: bool) -> Result<()> {
        let stage = &mut self.evidence.stages[stage];
        stage.assertions.push(Assertion {
            name: assertion,
            passed,
        });
        ensure!(passed, "{}: {assertion} failed", stage.name);
        Ok(())
    }

    pub fn fact(&mut self, stage: usize, key: &'static str, value: Value) {
        self.evidence.stages[stage].facts[key] = value;
    }

    pub fn success(&mut self, answer: &Answer) -> Result<()> {
        self.check(answer.stage, "command_exit_success", answer.exit == 0)
    }

    pub fn finish(&mut self) {
        self.evidence.completed = true;
    }

    async fn capture(
        &mut self,
        name: &'static str,
        args: &[&str],
        cwd: &Path,
        duration: Duration,
    ) -> Result<Capture> {
        let started = Instant::now();
        let mut stage = Stage {
            name,
            elapsed_ms: 0,
            exit: None,
            stdout_bytes: 0,
            stderr_bytes: 0,
            error_code: None,
            assertions: Vec::new(),
            facts: Value::Null,
        };
        let captured = capture_child(&self.binary, args, cwd, duration).await;
        stage.elapsed_ms = started.elapsed().as_millis();
        stage.stdout_bytes = captured.stdout.len();
        stage.stderr_bytes = captured.stderr_bytes;
        stage.exit = captured.status.and_then(|status| status.code());
        stage.error_code = captured.failure;
        let index = self.evidence.stages.len();
        self.evidence.stages.push(stage);
        ensure!(
            captured.failure.is_none(),
            "{name}: installed command did not complete within its capture contract"
        );
        let exit = self.evidence.stages[index]
            .exit
            .context("installed command has no normal exit status")?;
        Ok(Capture {
            stage: index,
            exit,
            stdout: captured.stdout,
        })
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        if let Ok(report) = serde_json::to_string_pretty(&self.evidence) {
            println!("{report}");
        }
    }
}

struct Capture {
    stage: usize,
    exit: i32,
    stdout: Vec<u8>,
}
struct Captured {
    status: Option<ExitStatus>,
    stdout: Vec<u8>,
    stderr_bytes: usize,
    failure: Option<&'static str>,
}

async fn read_output(
    reader: impl AsyncRead + Unpin,
    bytes: &mut Vec<u8>,
    limit: usize,
) -> std::result::Result<(), &'static str> {
    reader
        .take((limit + 1) as u64)
        .read_to_end(bytes)
        .await
        .map_err(|_| "output_read_failed")?;
    if bytes.len() > limit {
        return Err("output_limit");
    }
    Ok(())
}

async fn capture_child(binary: &Path, args: &[&str], cwd: &Path, duration: Duration) -> Captured {
    let mut result = Captured {
        status: None,
        stdout: Vec::new(),
        stderr_bytes: 0,
        failure: None,
    };
    let mut child = match tokio::process::Command::new(binary)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            result.failure = Some("spawn_failed");
            return result;
        }
    };
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let mut discarded = Vec::new();
    let completed = tokio::time::timeout(duration, async {
        let (status, (), ()) = tokio::try_join!(
            async { child.wait().await.map_err(|_| "wait_failed") },
            read_output(stdout, &mut result.stdout, MAX_STDOUT),
            read_output(stderr, &mut discarded, MAX_STDERR),
        )?;
        Ok::<_, &'static str>(status)
    })
    .await;
    result.stderr_bytes = discarded.len();
    match completed {
        Ok(Ok(status)) => result.status = Some(status),
        other => {
            result.failure = Some(match other {
                Ok(Err(code)) => code,
                _ => "outer_timeout",
            });
            let _ = child.kill().await;
            result.status = child.wait().await.ok();
        }
    }
    result
}

fn parse_document(bytes: &[u8]) -> Result<Value> {
    ensure!(
        bytes.len() <= MAX_STDOUT,
        "installed CLI JSON exceeded its output limit"
    );
    serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("installed CLI did not return one complete JSON document"))
}

fn safe_error_code(doc: &Value) -> Option<&'static str> {
    Some(match doc["error"]["code"].as_str()? {
        "sign_in_required" => "sign_in_required",
        "timeout" => "timeout",
        "command_failed" => "command_failed",
        "diagnostic_failed" => "diagnostic_failed",
        "tool_error" => "tool_error",
        "factory_wait_failed" => "factory_wait_failed",
        "usage_error" => "usage_error",
        "interrupted" => "interrupted",
        "installer_failed" => "installer_failed",
        "differences" => "differences",
        "unreadable" => "unreadable",
        "differences_and_unreadable" => "differences_and_unreadable",
        _ => "unrecognized_error",
    })
}

fn safe_receipt(value: &Value) -> Option<Value> {
    let repository = value["repository"].as_str()?;
    let branch = value["branch"].as_str()?;
    let revision = value["revision"].as_str()?;
    if is_hex(repository, 32) && branch == "main" && is_hex(revision, 64) {
        Some(json!({"repository":repository,"branch":"main","revision":revision}))
    } else {
        None
    }
}

pub fn event<'a>(document: &'a Value, kind: &str) -> Option<&'a Value> {
    let mut entries = document["events"]
        .as_array()?
        .iter()
        .filter(|event| event["kind"] == kind);
    let entry = entries.next()?;
    if entries.next().is_some() {
        return None;
    }
    entry.get("data")
}

pub fn structured(document: &Value) -> Option<&Value> {
    (document["isError"] == false)
        .then(|| document.get("structuredContent"))
        .flatten()
        .filter(|value| value.is_object())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_or_concatenated_documents_never_relay_raw_output() {
        for input in [
            b"secret-fixture-response".as_slice(),
            b"{} {}",
            b"{\"secret\":\"fixture-private",
        ] {
            let error = parse_document(input).unwrap_err().to_string();
            assert_eq!(
                error,
                "installed CLI did not return one complete JSON document"
            );
            assert!(!error.contains("secret"));
        }
        assert_eq!(parse_document(b"{\"status\":0}\n").unwrap()["status"], 0);
    }

    #[test]
    fn manifest_changes_only_for_ordinary_checkout_bytes() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("a")).unwrap();
        fs::create_dir(root.path().join(".lore")).unwrap();
        fs::write(root.path().join("a/x"), b"alpha").unwrap();
        fs::write(root.path().join("a.txt"), b"beta").unwrap();
        fs::write(root.path().join(".lore/metadata"), b"private metadata").unwrap();
        let first = manifest(root.path()).unwrap();
        assert_eq!(first.file_count, 2);
        assert_eq!(first.total_bytes, 9);
        assert_eq!(
            first.manifest_sha256,
            "4a85ecce1a4d0fa0a09251062b52e612b86285122114280a70481209b922e7a9"
        );
        fs::write(
            root.path().join(".lore/metadata"),
            b"different native metadata",
        )
        .unwrap();
        assert_eq!(manifest(root.path()).unwrap(), first);
        fs::write(root.path().join("a/x"), b"ALPHA").unwrap();
        assert_ne!(
            manifest(root.path()).unwrap().manifest_sha256,
            first.manifest_sha256
        );
    }

    #[cfg(unix)]
    #[test]
    fn manifest_rejects_symlinks_without_following_their_targets() {
        let root = tempfile::tempdir().unwrap();
        let other = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(other.path(), root.path().join("foreign")).unwrap();
        assert!(manifest(root.path()).is_err());
    }
}
