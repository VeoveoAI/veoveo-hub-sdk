use std::{
    ffi::OsString,
    fs::File,
    io::{self, BufReader},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use serde_json::json;
use veoveo_installation_contract::ComponentLock;

use crate::{CommandExit, print_json};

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
    },
    /// Check the operator's existing Hub identity files.
    IdentityCheck,
}

impl Action {
    fn name(&self) -> &'static str {
        match self {
            Self::Versions => "versions",
            Self::Plan { .. } => "plan",
            Self::Apply { .. } => "apply",
            Self::Recover { .. } => "recover",
            Self::IdentityCheck => "identity-check",
        }
    }

    fn installer_arguments(&self) -> Vec<OsString> {
        let (verb, steps) = match self {
            Self::Plan { steps } => ("plan", steps),
            Self::Apply { steps } | Self::Recover { steps } => ("apply", steps),
            Self::IdentityCheck => {
                return ["identity", "hub", "--check"].map(OsString::from).into();
            }
            Self::Versions => unreachable!("versions reads the public lock locally"),
        };
        std::iter::once(verb.into())
            .chain(steps.iter().map(|step| format!("--step={step}").into()))
            .collect()
    }
}

impl InstallationArgs {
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
        command
            .args(self.action.installer_arguments())
            .stdin(Stdio::null());
        if json {
            command.stdout(Stdio::null()).stderr(Stdio::null());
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
    let result = command.kill_on_drop(true).status().await;
    let status = match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            bail!("veoveo-installer was not found; install it or set --installer to its executable")
        }
        result => result.context("run the configured veoveo-installer")?,
    };
    report(action, status, json)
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
        ("plan", Some(2)) => (2, "differences_or_unreadable"),
        (_, Some(0)) => (0, "completed"),
        _ => (1, "failed"),
    };
    if json {
        let mut result = json!({
            "status": exit, "action": action, "outcome": outcome, "installerExit": status.code()
        });
        if exit == 2 {
            result["error"] = json!({"code": "differences_or_unreadable", "message": "The installer found differences or could not read some state. Run veoveo installation plan without --json to see the details."});
        } else if exit != 0 {
            result["error"] = json!({"code": "installer_failed", "message": "The installer did not complete this action. Run veoveo installation plan without --json to inspect the installation."});
        }
        print_json(&result)?;
    } else if exit == 2 {
        eprintln!(
            "The installation differs from its desired state, or some of it could not be read."
        );
    } else if exit != 0 {
        eprintln!("The installer could not complete {action}.");
    }
    if exit != 0 {
        return Err(CommandExit(exit).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_passes_only_the_named_step_in_one_argument() {
        let args = InstallationArgs {
            repository: "checkout with spaces".into(),
            private: Some("private dir".into()),
            installer: Some("chosen-installer".into()),
            action: Action::Recover {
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
