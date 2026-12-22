use std::{
    ffi::OsString,
    fs::File,
    io::{self, BufReader},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
};

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::AsyncReadExt as _;
use veoveo_installation_contract::ComponentLock;

use crate::{CommandExit, automation::Budget, print_json};

#[derive(Args)]
pub struct InstallationArgs {
    /// Checkout of the installation repository.
    #[arg(long, global = true, default_value = ".")]
    repository: PathBuf,
    /// The operator's private inputs directory.
    #[arg(long, global = true, env = "VEOVEO_INSTALLER_PRIVATE")]
    private: Option<PathBuf>,
    /// Installer executable. Defaults to veoveo-installer on PATH.
    #[arg(long, global = true, env = "VEOVEO_INSTALLER")]
    installer: Option<PathBuf>,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Show the pins in this checkout's public component lock.
    Versions,
    /// Check operator connectivity and authenticated access.
    Doctor,
    /// Check operator access, node pressure and capacity for a planned build.
    Preflight {
        /// Estimated additional peak bytes the work will require.
        #[arg(long, default_value_t = 0)]
        peak_bytes: u64,
    },
    /// Read live installation state and compare it with the desired inputs.
    #[command(visible_aliases = ["status", "drift", "verify"])]
    Plan {
        /// Limit the inspection to this installer step. Repeat for multiple steps.
        #[arg(long = "step")]
        steps: Vec<String>,
    },
    /// Reconcile the installation using the operator's installer.
    Apply {
        /// Apply only this installer step. Repeat for multiple steps.
        #[arg(long = "step")]
        steps: Vec<String>,
    },
    /// Reconcile specific installation steps after a failure.
    Recover {
        /// Step to reconcile. Repeat for multiple steps.
        #[arg(long = "step", required = true)]
        steps: Vec<String>,
        /// Only start existing, stopped always-on sandboxes. Refuse other changes.
        #[arg(long)]
        start_stopped: bool,
    },
    /// Check the operator's existing Hub identity files.
    IdentityCheck,
}

impl Action {
    fn name(&self) -> &'static str {
        match self {
            Self::Versions => "versions",
            Self::Doctor => "doctor",
            Self::Preflight { .. } => "preflight",
            Self::Plan { .. } => "plan",
            Self::Apply { .. } => "apply",
            Self::Recover { .. } => "recover",
            Self::IdentityCheck => "identity-check",
        }
    }

    fn installer_arguments(&self) -> Vec<OsString> {
        let (verb, steps) = match self {
            Self::Doctor => return vec!["doctor".into()],
            Self::Preflight { peak_bytes } => {
                return vec![
                    "preflight".into(),
                    format!("--peak-bytes={peak_bytes}").into(),
                ];
            }
            Self::Plan { steps } => ("plan", steps),
            Self::Apply { steps } | Self::Recover { steps, .. } => ("apply", steps),
            Self::IdentityCheck => {
                return ["identity", "hub", "--check"].map(OsString::from).into();
            }
            Self::Versions => unreachable!("versions reads the public lock locally"),
        };
        std::iter::once(verb.into())
            .chain(
                matches!(
                    self,
                    Self::Recover {
                        start_stopped: true,
                        ..
                    }
                )
                .then(|| "--start-stopped".into()),
            )
            .chain(steps.iter().map(|step| format!("--step={step}").into()))
            .collect()
    }
}

impl InstallationArgs {
    pub fn read_only(&self) -> bool {
        !matches!(self.action, Action::Apply { .. } | Action::Recover { .. })
    }

    fn typed_report(&self) -> bool {
        matches!(
            self.action,
            Action::Doctor | Action::Preflight { .. } | Action::Plan { .. }
        )
    }

    fn command(&self, json: bool) -> Command {
        let executable = self
            .installer
            .as_deref()
            .unwrap_or_else(|| Path::new("veoveo-installer"));
        let mut command = Command::new(executable);
        command.arg("--repository").arg(&self.repository);
        if let Some(private) = &self.private {
            command.arg("--private").arg(private);
        }
        if json && self.typed_report() {
            command.arg("--json");
        }
        command
            .args(self.action.installer_arguments())
            .stdin(Stdio::null());
        if json {
            command
                .stdout(if self.typed_report() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stderr(Stdio::null());
        }
        command
    }
}

pub async fn run(args: InstallationArgs, json: bool) -> Result<()> {
    if matches!(args.action, Action::Versions) {
        return versions(&args.repository, json);
    }
    args.private.as_ref().context(
        "supply the operator's private directory with --private or VEOVEO_INSTALLER_PRIVATE",
    )?;
    let action = args.action.name();
    let mut command = tokio::process::Command::from(args.command(json));
    let mut child = match command.kill_on_drop(true).spawn() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            bail!("veoveo-installer was not found; install it or set --installer to its executable")
        }
        result => result.context("run the configured veoveo-installer")?,
    };
    let result = Budget::current()
        .run(async {
            let mut bytes = Vec::new();
            if let Some(stdout) = child.stdout.take() {
                stdout
                    .take(MAX_REPORT_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .await?;
                ensure!(
                    bytes.len() as u64 <= MAX_REPORT_BYTES,
                    "the installer exceeded the diagnostic JSON response limit"
                );
            }
            Ok((child.wait().await?, bytes))
        })
        .await;
    let (status, bytes) = match result {
        Ok(result) => result,
        Err(error) => {
            let _ = child.kill().await;
            return Err(error);
        }
    };
    if json && args.typed_report() {
        return typed_report(action, status, &bytes);
    }
    report(action, status, json)
}

const MAX_REPORT_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum CheckName {
    Initialization,
    Comparison,
    LocalTools,
    Kubernetes,
    #[serde(rename = "openshell")]
    OpenShell,
    Sandbox,
    Hub,
    Nodes,
    NodeFilesystem,
    ImageFilesystem,
    Registry,
    Buildkit,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum CheckCode {
    Ok,
    Skipped,
    Missing,
    Unreachable,
    Unauthenticated,
    Refused,
    Unreadable,
    Unhealthy,
    InsufficientCapacity,
    InvalidConfiguration,
    Timeout,
    Failed,
    Matches,
    Differences,
    DifferencesAndUnreadable,
    NotReady,
    RuntimeTerminated,
    Stopped,
    DiskPressure,
    MemoryPressure,
    PidPressure,
    MissingHelm,
    MissingKubectl,
}

impl CheckCode {
    fn next_action(self) -> &'static str {
        match self {
            Self::MissingHelm | Self::MissingKubectl | Self::Missing => {
                "Install the required operator tool or check the declared dependency."
            }
            Self::Unauthenticated => {
                "Verify the operator's existing sign-in and credential configuration."
            }
            Self::Refused => "Check the operator's authorization with the resource owner.",
            Self::Unreachable | Self::Timeout => {
                "Check connectivity to the declared service and retry the read."
            }
            Self::InsufficientCapacity | Self::DiskPressure => {
                "Provide more available filesystem capacity before starting work."
            }
            Self::RuntimeTerminated | Self::Stopped => {
                "Review veoveo installation plan --step <step>. If the sandbox should run, use veoveo installation recover --step <step> --start-stopped."
            }
            Self::NotReady | Self::MemoryPressure | Self::PidPressure | Self::Unhealthy => {
                "Inspect the affected node or workload and restore readiness."
            }
            Self::Unreadable | Self::InvalidConfiguration => {
                "Check the declaration, operator access and required measurements."
            }
            Self::Differences | Self::DifferencesAndUnreadable => {
                "Review the human-readable installation plan before making changes."
            }
            _ => "Inspect the installer diagnostic in human-readable mode.",
        }
    }

    fn retryable(self) -> bool {
        matches!(self, Self::Timeout | Self::Unreachable)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Route {
    Configured,
    KubernetesPortforward,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Counts {
    matching: u64,
    differences: u64,
    unreadable: u64,
}

impl Counts {
    fn status(self) -> u8 {
        match (self.differences != 0, self.unreadable != 0) {
            (false, false) => 0,
            (true, false) => 2,
            (false, true) => 3,
            (true, true) => 4,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Check {
    name: CheckName,
    code: CheckCode,
    elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    step: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route: Option<Route>,
    #[serde(skip_serializing_if = "Option::is_none")]
    counts: Option<Counts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capacity_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    eviction_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    minimum_reclaim_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_count: Option<u32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Ready,
    Failed,
    Matches,
    Differences,
    Unreadable,
    DifferencesAndUnreadable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InstallerReport {
    action: String,
    status: u8,
    outcome: Outcome,
    checks: Vec<Check>,
    #[serde(skip_serializing_if = "Option::is_none")]
    counts: Option<Counts>,
}

fn typed_report(action: &str, status: ExitStatus, bytes: &[u8]) -> Result<()> {
    let report: InstallerReport = serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("the installer returned no valid diagnostic JSON; use an installer with the current diagnostic contract"))?;
    ensure!(
        report.action == action
            && status.code() == Some(i32::from(report.status))
            && !report.checks.is_empty(),
        "the installer diagnostic did not match its requested action and exit status"
    );
    validate_report(action, &report)?;
    let mut result = serde_json::to_value(&report)?;
    result["installerExit"] = json!(report.status);
    for (check, value) in report.checks.iter().zip(
        result["checks"]
            .as_array_mut()
            .expect("typed checks are an array"),
    ) {
        let passed = matches!(
            check.code,
            CheckCode::Ok | CheckCode::Skipped | CheckCode::Matches
        );
        if !passed {
            value["nextAction"] = json!(check.code.next_action());
            value["retryable"] = json!(check.code.retryable());
        }
    }
    if report.status != 0 {
        let (code, message) = match report.outcome {
            Outcome::Differences => (
                "differences",
                "The installer found differences between desired and live state.",
            ),
            Outcome::Unreadable => ("unreadable", "The installer could not compare some state."),
            Outcome::DifferencesAndUnreadable => (
                "differences_and_unreadable",
                "The installer found differences and could not compare some state.",
            ),
            _ => ("installer_failed", "One or more installer checks failed."),
        };
        result["error"] = json!({"code": code, "message": message, "retryable": false, "nextAction": "Follow the check's next action and inspect the human-readable installer report before making changes."});
    }
    print_json(&result)?;
    if report.status != 0 {
        Err(CommandExit(report.status).into())
    } else {
        Ok(())
    }
}

fn validate_report(action: &str, report: &InstallerReport) -> Result<()> {
    let plan_outcome = match report.status {
        0 => Outcome::Matches,
        1 => Outcome::Failed,
        2 => Outcome::Differences,
        3 => Outcome::Unreadable,
        4 => Outcome::DifferencesAndUnreadable,
        _ => bail!("the installer diagnostic returned an unsupported exit status"),
    };
    if action == "plan" && report.status != 1 {
        let counts = report
            .counts
            .context("the installer plan did not report comparison counts")?;
        ensure!(
            counts.status() == report.status && report.outcome == plan_outcome,
            "the installer plan counts and outcome disagree"
        );
        let mut total = Counts::default();
        let mut steps = std::collections::BTreeSet::new();
        for check in &report.checks {
            let step = check
                .step
                .context("an installer comparison lacks its step position")?;
            let counts = check
                .counts
                .context("an installer comparison lacks counts")?;
            let code = match counts.status() {
                0 => CheckCode::Matches,
                2 => CheckCode::Differences,
                3 => CheckCode::Unreadable,
                _ => CheckCode::DifferencesAndUnreadable,
            };
            ensure!(
                check.name == CheckName::Comparison
                    && check.sandbox.is_none()
                    && check.code == code
                    && step > 0
                    && steps.insert(step),
                "the installer plan contains an inconsistent comparison"
            );
            total.matching = total
                .matching
                .checked_add(counts.matching)
                .context("installer matching count overflow")?;
            total.differences = total
                .differences
                .checked_add(counts.differences)
                .context("installer differences count overflow")?;
            total.unreadable = total
                .unreadable
                .checked_add(counts.unreadable)
                .context("installer unreadable count overflow")?;
        }
        ensure!(
            total == counts,
            "the installer plan's step counts disagree with its aggregate"
        );
    } else {
        let failed = report
            .checks
            .iter()
            .any(|check| !matches!(check.code, CheckCode::Ok | CheckCode::Skipped));
        if report.status == 0 {
            ensure!(
                report
                    .checks
                    .iter()
                    .any(|check| check.name == CheckName::Kubernetes && check.code == CheckCode::Ok)
                    && report
                        .checks
                        .iter()
                        .any(|check| check.name == CheckName::LocalTools
                            && check.code == CheckCode::Ok),
                "the installer did not verify required operator access"
            );
            if action == "preflight" {
                for name in [
                    CheckName::Nodes,
                    CheckName::NodeFilesystem,
                    CheckName::ImageFilesystem,
                    CheckName::Registry,
                    CheckName::Buildkit,
                ] {
                    ensure!(
                        report
                            .checks
                            .iter()
                            .any(|check| check.name == name && check.code == CheckCode::Ok),
                        "the installer did not verify required deployment evidence"
                    );
                }
            }
        }
        ensure!(
            report.counts.is_none()
                && report.status == u8::from(failed)
                && report.outcome
                    == if failed {
                        Outcome::Failed
                    } else {
                        Outcome::Ready
                    },
            "the installer diagnostic outcome disagrees with its checks"
        );
        let mut sandboxes = std::collections::BTreeSet::new();
        for check in &report.checks {
            if check.name == CheckName::Sandbox {
                ensure!(
                    matches!((check.step, check.sandbox), (Some(1..), Some(1..)))
                        && sandboxes.insert((check.step, check.sandbox))
                        && check.node.is_none()
                        && check.route.is_none(),
                    "the installer returned invalid sandbox positions"
                );
            } else {
                ensure!(
                    check.step.is_none()
                        && check.sandbox.is_none()
                        && !matches!(
                            check.code,
                            CheckCode::RuntimeTerminated | CheckCode::Stopped
                        ),
                    "the installer returned a misplaced sandbox diagnostic"
                );
            }
            ensure!(
                check.counts.is_none()
                    && check.name != CheckName::Comparison
                    && !matches!(
                        check.code,
                        CheckCode::Matches
                            | CheckCode::Differences
                            | CheckCode::DifferencesAndUnreadable
                    ),
                "the installer returned a plan comparison in a diagnostic report"
            );
            ensure!(
                check.node.is_none_or(|node| node > 0),
                "the installer returned an invalid node position"
            );
            if action == "doctor" {
                ensure!(
                    matches!(
                        check.name,
                        CheckName::Initialization
                            | CheckName::LocalTools
                            | CheckName::Kubernetes
                            | CheckName::OpenShell
                            | CheckName::Sandbox
                            | CheckName::Hub
                    ),
                    "the installer returned an unsupported doctor check"
                );
            }
        }
    }
    Ok(())
}

fn versions(repository: &Path, json: bool) -> Result<()> {
    let path = repository.join("component-lock.json");
    let file = File::open(&path).with_context(|| format!("read {}", path.display()))?;
    let lock: ComponentLock = serde_json::from_reader(BufReader::new(file))
        .map_err(|_| anyhow::anyhow!("{} contains an invalid component lock", path.display()))?;
    if json {
        return print_json(&json!({"source": "desired", "lock": lock}));
    }
    println!("Desired versions in {}", path.display());
    for component in lock.components() {
        println!("{}  {}", component.name(), component.revision());
    }
    for (name, image) in lock.images() {
        println!("{name}  {image}");
    }
    Ok(())
}

fn report(action: &str, status: ExitStatus, json: bool) -> Result<()> {
    let (exit, outcome) = match (action, status.code()) {
        ("plan", Some(0)) => (0, "matches"),
        ("plan", Some(2)) => (2, "differences"),
        ("plan", Some(3)) => (3, "unreadable"),
        ("plan", Some(4)) => (4, "differences_and_unreadable"),
        (_, Some(0)) => (0, "completed"),
        _ => (1, "failed"),
    };
    if json {
        let mut result = json!({"status": exit, "action": action, "outcome": outcome, "installerExit": status.code()});
        if exit != 0 {
            result["error"] = json!({"code": "installer_failed", "message": "The installer did not complete this action.", "retryable": false, "nextAction": "Inspect the installation plan before retrying an operator action."});
        }
        print_json(&result)?;
    } else if exit != 0 {
        eprintln!("The installer reported {outcome} for {action}.");
    }
    if exit != 0 {
        return Err(CommandExit(exit).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn explicit_recovery_restricts_apply_to_starts() {
        let action = Action::Recover {
            steps: vec!["workloads".into()],
            start_stopped: true,
        };
        assert_eq!(
            action.installer_arguments(),
            ["apply", "--start-stopped", "--step=workloads"]
        );
    }

    #[test]
    fn diagnostics_require_unique_scoped_sandbox_positions() {
        let check = json!({"name":"sandbox","code":"runtime_terminated","elapsedMs":3,"step":5,"sandbox":1});
        let valid = |checks: Value| {
            let report: InstallerReport = serde_json::from_value(
                json!({"action":"doctor","status":1,"outcome":"failed","checks":checks}),
            )
            .unwrap();
            validate_report("doctor", &report).is_ok()
        };
        assert!(valid(json!([check])));
        assert!(!valid(json!([check, check])));
        for (field, value) in [
            ("step", json!(0)),
            ("sandbox", Value::Null),
            ("name", json!("hub")),
        ] {
            let mut invalid = check.clone();
            invalid[field] = value;
            assert!(!valid(json!([invalid])));
        }
    }

    #[test]
    fn recovery_passes_only_the_named_step_in_one_argument() {
        let args = InstallationArgs {
            repository: "checkout with spaces".into(),
            private: Some("private dir".into()),
            installer: Some("chosen-installer".into()),
            action: Action::Recover {
                start_stopped: false,
                steps: vec!["first".into(), "--next".into()],
            },
        };
        let command = args.command(true);
        assert_eq!(command.get_program(), "chosen-installer");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "--repository",
                "checkout with spaces",
                "--private",
                "private dir",
                "apply",
                "--step=first",
                "--step=--next"
            ]
        );
    }
}
