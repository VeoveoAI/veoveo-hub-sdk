use std::{
    env,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use lore::{
    auth::{self, LoreAuthLocalUserInfoArgs, LoreAuthLoginInteractiveArgs, LoreAuthLogoutArgs},
    branch::{
        self, LoreBranchCreateArgs, LoreBranchListArgs, LoreBranchPushArgs, LoreBranchSwitchArgs,
    },
    file::{self, LoreFileDiffArgs, LoreFileStageArgs},
    interface::{
        LoreArray, LoreEvent, LoreEventCallback, LoreGlobalArgs, LoreSharedStoreMode, LoreString,
    },
    link::{self, LoreLinkAddArgs},
    repository::{
        self, LoreRepositoryCloneArgs, LoreRepositoryCreateArgs, LoreRepositoryListArgs,
        LoreRepositoryStatusArgs,
    },
    revision::{self, LoreRevisionCommitArgs, LoreRevisionHistoryArgs, LoreRevisionSyncArgs},
};
use lore_revision::{
    auth::login::remote_auth_endpoint, interface::ExecutionContext, relay::EventDispatcher,
    runtime::LORE_CONTEXT,
};
use lore_transport::{
    auth::oidc::{self, discovery::DiscoveryError},
    traits::Environment,
};
#[cfg(target_os = "macos")]
use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::Instant;
use url::{Host, Url};
use veoveo_hub_sdk::registration::RepositoryId;

use crate::{
    HubArgs, SIGN_IN_CHECK_TIMEOUT, SignInRequired, automation, native_transport, platform,
    print_json,
};

#[derive(Args)]
pub struct LoreArgs {
    #[command(subcommand)]
    command: LoreCommand,
    /// Run against this working tree. Relative file arguments resolve from this directory.
    #[arg(long, global = true)]
    repository_path: Option<PathBuf>,
    /// The author or runtime identity to use for native Lore operations.
    #[arg(long, env = "LORE_IDENTITY", global = true)]
    identity: Option<String>,
}

impl LoreArgs {
    pub fn native_command(&self) -> bool {
        !matches!(
            self.command,
            LoreCommand::Repositories
                | LoreCommand::Create { .. }
                | LoreCommand::Share { .. }
                | LoreCommand::Activity { .. }
                | LoreCommand::Access { .. }
        )
    }

    pub fn read_only(&self) -> bool {
        matches!(
            self.command,
            LoreCommand::Repositories
                | LoreCommand::Activity { .. }
                | LoreCommand::Access { .. }
                | LoreCommand::Status { .. }
                | LoreCommand::Diff { .. }
                | LoreCommand::History { .. }
                | LoreCommand::Branch(BranchCommand::List { .. })
        )
    }

    pub fn uses_context(&self) -> bool {
        matches!(
            &self.command,
            LoreCommand::Repositories
                | LoreCommand::Create { .. }
                | LoreCommand::Share { .. }
                | LoreCommand::Activity { .. }
                | LoreCommand::Access { .. }
                | LoreCommand::Login(_)
                | LoreCommand::Logout { .. }
                | LoreCommand::Clone { .. }
                | LoreCommand::Init {
                    remote: Some(_),
                    ..
                }
                | LoreCommand::Link(_)
                | LoreCommand::Push { .. }
                | LoreCommand::Sync { .. }
                | LoreCommand::Status { offline: false, .. }
                | LoreCommand::Stage { offline: false, .. }
                | LoreCommand::Commit { offline: false, .. }
                | LoreCommand::Branch(
                    BranchCommand::List { remote: true, .. }
                        | BranchCommand::Create { offline: false, .. }
                        | BranchCommand::Switch { offline: false, .. }
                )
        )
    }
}

#[derive(Subcommand)]
enum LoreCommand {
    /// List the repositories the Hub lets you read.
    #[command(visible_alias = "list")]
    Repositories,
    /// Read recent pushes from Repo.
    Activity {
        /// The repository's ID or an exact readable name.
        repository: Option<String>,
        #[arg(long, requires = "repository")]
        branch: Option<String>,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=50))]
        limit: Option<u32>,
    },
    /// Show repository access reported by Console.
    Access {
        /// The repository's ID or an exact readable name.
        repository: String,
    },
    /// Create a shared repository on the installation through Hub.
    Create {
        name: String,
        /// Complete registration for this ID after an interrupted creation.
        #[arg(long)]
        id: Option<String>,
    },
    /// Set a person or group's access to a repository through Hub.
    Share {
        /// The repository's ID.
        repository: String,
        /// The person's sign-in email. The Hub resolves the account.
        #[arg(
            long,
            value_name = "EMAIL",
            required_unless_present = "group",
            conflicts_with = "group"
        )]
        person: Option<String>,
        /// The name of a group in the current tenant.
        #[arg(long, value_name = "NAME", required_unless_present = "person")]
        group: Option<String>,
        #[arg(value_enum)]
        access: platform::ShareAccess,
    },
    /// Verify a native Lore sign-in, or ask a human to approve a new one.
    Login(NativeLogin),
    /// Remove native Lore sign-ins at the issuer. Use --user to remove just one.
    Logout {
        /// OAuth issuer. Defaults to the working tree's issuer or the selected Hub's /oauth issuer.
        #[arg(long)]
        issuer: Option<Url>,
        /// Remove only this identity's sign-in.
        #[arg(long)]
        user: Option<String>,
    },
    /// Make an ordinary working tree from a repository URL, name or ID.
    Clone {
        source: String,
        directory: Option<PathBuf>,
        #[arg(long)]
        revision: Option<String>,
        /// Clone the latest revision on this branch.
        #[arg(long, conflicts_with = "revision")]
        branch: Option<String>,
    },
    /// Create an ordinary repository, offline unless a remote is supplied.
    Init {
        #[arg(default_value = ".")]
        directory: PathBuf,
        #[arg(long)]
        name: Option<String>,
        /// Create the repository on this native Lore remote and set it as the working tree's remote.
        #[arg(long, conflicts_with = "name")]
        remote: Option<Url>,
    },
    /// Show the current branch and pending file changes.
    Status {
        #[arg(long, conflicts_with = "no_scan")]
        scan: bool,
        /// Use the recorded dirty state instead of scanning the working tree.
        #[arg(long)]
        no_scan: bool,
        #[arg(long)]
        offline: bool,
        paths: Vec<PathBuf>,
    },
    /// Stage files. Directories are scanned recursively by default.
    Stage {
        #[arg(long, conflicts_with = "no_scan")]
        scan: bool,
        /// Use the recorded dirty state in directories.
        #[arg(long)]
        no_scan: bool,
        /// Stage using only local data, without contacting the remote.
        #[arg(long)]
        offline: bool,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Commit the staged changes as a revision.
    Commit {
        #[arg(short, long)]
        message: String,
        #[arg(long)]
        offline: bool,
    },
    /// List, create and switch native branches.
    #[command(subcommand)]
    Branch(BranchCommand),
    /// Work with native repository links.
    #[command(subcommand)]
    Link(LinkCommand),
    /// Publish revisions to the configured native remote.
    Push {
        /// Defaults to the current branch.
        branch: Option<String>,
        /// Wait for this exact pushed revision to serve in Factory (default 120 seconds).
        #[arg(long, num_args = 0..=1, default_missing_value = "120", value_parser = clap::value_parser!(u64).range(1..=900))]
        wait: Option<u64>,
        #[command(flatten)]
        runner: platform::RunnerExpectation,
    },
    /// Synchronize with the configured native remote.
    Sync {
        /// Defaults to the current branch tip.
        revision: Option<String>,
        /// Discard local modifications while synchronizing.
        #[arg(long)]
        reset: bool,
    },
    /// Print a unified diff against the working tree or a target revision.
    Diff {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(short = 'U', long = "unified", default_value_t = 3)]
        unified: u32,
        paths: Vec<PathBuf>,
    },
    /// List native revision identifiers and their parents.
    History {
        #[arg(long)]
        revision: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..))]
        limit: u32,
    },
}

#[derive(Args)]
struct NativeLogin {
    remote: Option<Url>,
    /// Print the approval instructions for you to open.
    #[arg(long)]
    no_browser: bool,
    /// Keep an existing valid sign-in (the default).
    #[arg(long, conflicts_with = "reauthenticate")]
    reuse_session: bool,
    /// Start a fresh human sign-in. This does not change a Computer's managed owner.
    #[arg(long)]
    reauthenticate: bool,
    /// Private, noninteractive diagnostic mode used by doctor --all.
    #[arg(long, hide = true, conflicts_with = "reauthenticate")]
    diagnostic: bool,
    #[arg(long, hide = true, requires = "diagnostic")]
    check_repository: Option<String>,
    /// Maximum time to wait for human approval.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=900))]
    timeout_seconds: u64,
}

struct SignInMode {
    interactive: bool,
    headless: bool,
    json: bool,
    verified_issuer: Option<String>,
}

const LINK_GUIDANCE: &str = "Check the target, mount path and native access. Mounts of one repository must use disjoint source paths and share the same revision, branch and branching mode. A root mount covers all folders.";

#[derive(Subcommand)]
enum LinkCommand {
    /// Stage a pinned link without creating a branch in the target repository.
    #[command(after_help = LINK_GUIDANCE)]
    Add {
        /// Mount point in this working tree.
        path: PathBuf,
        /// Exact repository ID on the checkout's native remote.
        #[arg(value_parser = |value: &str| RepositoryId::parse(value))]
        repository_id: RepositoryId,
        /// Path in the target repository. Use / for its root.
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        source_path: String,
        /// Full Lore revision of the target.
        #[arg(long, value_parser = platform::revision_id)]
        pin: String,
    },
}

#[derive(Subcommand)]
enum BranchCommand {
    /// List the branches in this working tree.
    List {
        /// List remote branches instead.
        #[arg(long)]
        remote: bool,
        /// Include archived local branches.
        #[arg(long, conflicts_with = "remote")]
        archived: bool,
    },
    /// Create and enter a branch at the current revision.
    Create {
        name: String,
        /// Use only local data.
        #[arg(long)]
        offline: bool,
    },
    /// Switch to an existing branch using Lore's normal safeguards.
    Switch {
        name: String,
        /// Stop at a particular revision on the target branch.
        #[arg(long)]
        revision: Option<String>,
        /// Switch to the latest local revision without contacting the remote.
        #[arg(long)]
        offline: bool,
    },
}

fn check_share_recipient(address: &str) -> Result<()> {
    ensure!(
        !address.contains("://")
            && address.rsplit_once('@').is_some_and(|(name, domain)| {
                !name.trim().is_empty() && !domain.trim().is_empty()
            }),
        "Use the person's sign-in email for --person. Use --group for a group name."
    );
    Ok(())
}

pub async fn run(hub: &HubArgs, mut args: LoreArgs) -> Result<()> {
    match &mut args.command {
        LoreCommand::Repositories => {
            let result = platform::repositories(hub).await?;
            if hub.json {
                return print_json(&result);
            }
            for repo in result.repositories {
                println!(
                    "{}  {}{}",
                    repo.id,
                    repo.name,
                    repo.access.map_or_else(String::new, |a| format!(" ({a})"))
                );
            }
            return Ok(());
        }
        LoreCommand::Create { name, id } => {
            return platform::create_repository(hub, std::mem::take(name), id.take()).await;
        }
        LoreCommand::Activity {
            repository,
            branch,
            cursor,
            limit,
        } => {
            return platform::activity(
                hub,
                repository.take(),
                branch.take(),
                cursor.take(),
                *limit,
            )
            .await;
        }
        LoreCommand::Access { repository } => {
            return platform::repository_access(hub, std::mem::take(repository)).await;
        }
        LoreCommand::Share {
            repository,
            person,
            group,
            access,
        } => {
            if let Some(address) = person {
                check_share_recipient(address)?;
            }
            return platform::share_repository(
                hub,
                std::mem::take(repository),
                person.take(),
                group.take(),
                *access,
            )
            .await;
        }
        _ => {}
    }
    if matches!(&args.command, LoreCommand::Login(login) if login.diagnostic)
        && hub.bearer_env.is_some()
        && (hub.profile.as_deref() == Some("computer")
            || environment("LORE_ACCESS_TOKEN")
                .is_some_and(|token| token.starts_with("openshell:")))
    {
        ensure!(
            managed_remote().is_some()
                && environment("LORE_ACCESS_TOKEN").is_some()
                && environment("LORE_IDENTITY").is_some(),
            "the Computer's managed native Lore identity or recipient is unavailable"
        );
    }
    let connection = match native_connection(hub, &args)? {
        NativePlan::Local(connection) => connection,
        NativePlan::Hub { access, expected } => {
            return native_transport::run(access, &expected, hub.json).await;
        }
    };
    if native_transport::needs_direct_worker()? {
        return native_transport::run_direct(hub.json).await;
    }
    if let LoreCommand::Clone {
        source, directory, ..
    } = &mut args.command
    {
        let target =
            clone_target(hub, connection.remote.as_ref(), source, directory.take()).await?;
        *source = target.0.to_string();
        *directory = Some(target.1);
    }
    let json = hub.json;
    let interactive = hub.allows_interactive_login()
        && !matches!(&args.command, LoreCommand::Login(login) if login.diagnostic);
    let headless = hub.profile.as_deref() == Some("computer");
    let selected_hub = hub.hub.clone();
    let completion = match &args.command {
        LoreCommand::Push { .. } => Completion::Push,
        LoreCommand::Link(LinkCommand::Add { .. }) => Completion::Link,
        _ => Completion::Ordinary,
    };
    let wait = match &args.command {
        LoreCommand::Push {
            wait: Some(seconds),
            runner,
            ..
        } => Some((
            Duration::from_secs(*seconds),
            hub.access()?.client().await?,
            runner.clone(),
        )),
        LoreCommand::Push { runner, .. } if runner.selected() => {
            bail!("--link and --linked-revision require --wait")
        }
        _ => None,
    };
    let (output, status) = tokio::task::spawn_blocking(move || {
        run_native(
            args,
            selected_hub.as_ref(),
            connection,
            json,
            interactive,
            headless,
        )
    })
    .await
    .context("the native Lore command did not finish")??;
    if let Some((timeout, client, runner)) = wait {
        if status != 0 {
            return output.finish(status, json, completion);
        }
        let receipt = output.receipt().context("Lore did not acknowledge a final push revision; inspect repository activity before retrying")?;
        let timeout = automation::Budget::current().remaining(timeout);
        let factory = platform::wait_for_revision(&client, &receipt, &runner, timeout).await;
        return output.finish_wait(&receipt, factory, json);
    }
    output.finish(status, json, completion)
}

#[derive(Default)]
struct NativeConnection {
    remote: Option<Url>,
    worker: Option<native_transport::Worker>,
    offline: bool,
}

enum NativePlan {
    Local(NativeConnection),
    Hub {
        access: veoveo_hub_sdk_cli::hub::HubAccess,
        expected: Vec<Url>,
    },
}

fn native_connection(hub: &HubArgs, args: &LoreArgs) -> Result<NativePlan> {
    let cwd = env::current_dir().context("find the current directory")?;
    let root = working_tree(
        &args
            .repository_path
            .as_ref()
            .map_or_else(|| cwd.clone(), |path| cwd.join(path)),
    );
    let worktree = root.as_ref().filter(|_| {
        !matches!(
            &args.command,
            LoreCommand::Clone { .. } | LoreCommand::Init { .. }
        )
    });
    let stored = worktree
        .and_then(|root| lore_revision::repository::load_repository_config(root).ok())
        .and_then(|config| config.remote_url)
        .filter(|remote| !remote.is_empty());
    let uses_remote = match &args.command {
        LoreCommand::Login(_)
        | LoreCommand::Clone { .. }
        | LoreCommand::Init {
            remote: Some(_), ..
        }
        | LoreCommand::Link(_)
        | LoreCommand::Push { .. }
        | LoreCommand::Sync { .. } => true,
        LoreCommand::Logout { issuer: None, .. } => true,
        LoreCommand::Status { offline: false, .. }
        | LoreCommand::Stage { offline: false, .. }
        | LoreCommand::Commit { offline: false, .. }
        | LoreCommand::Branch(
            BranchCommand::List { remote: true, .. }
            | BranchCommand::Create { offline: false, .. }
            | BranchCommand::Switch { offline: false, .. },
        ) => stored.is_some(),
        _ => false,
    };
    if !uses_remote {
        return Ok(NativePlan::Local(NativeConnection {
            offline: true,
            ..Default::default()
        }));
    }
    let stored = stored
        .as_deref()
        .map(Url::parse)
        .transpose()
        .context("the working tree names an invalid native Lore remote")?;
    let explicit = match &args.command {
        LoreCommand::Clone { source, .. } if source.contains("://") => {
            Some(Url::parse(source).context("invalid native Lore URL")?)
        }
        LoreCommand::Init { remote, .. } => remote.clone(),
        LoreCommand::Login(login) => login.remote.clone(),
        _ => None,
    };
    let mut expected = Vec::new();
    expected.extend(stored.iter().cloned());
    expected.extend(explicit.iter().cloned());
    expected.extend(hub.lore_remote.iter().cloned());
    let chosen = explicit
        .as_ref()
        .or(stored.as_ref())
        .or(hub.lore_remote.as_ref());
    let bound = worktree
        .map(|root| native_transport::bound_hub(root))
        .transpose()?
        .flatten();
    let managed = managed_remote().filter(|_| {
        hub.bearer_env.is_some()
            && (hub.profile.as_deref() == Some("computer")
                || environment("LORE_ACCESS_TOKEN")
                    .is_some_and(|token| token.starts_with("openshell:")))
    });
    if let Some(remote) = managed {
        if let Some(root) = worktree.filter(|_| bound.is_some()) {
            native_transport::require_bound_hub(root, &hub.access()?.hub)?;
        }
        for target in &expected {
            native_transport::require_recipient(target, &remote)?;
        }
        return Ok(NativePlan::Local(NativeConnection {
            remote: Some(remote),
            ..Default::default()
        }));
    }
    if bound.is_none() {
        if let Some(direct) = chosen.filter(|url| is_loopback(url)) {
            return Ok(NativePlan::Local(NativeConnection {
                remote: Some(direct.clone()),
                ..Default::default()
            }));
        }
        if worktree.is_some()
            && stored.is_some()
            && !matches!(
                &args.command,
                LoreCommand::Login(_) | LoreCommand::Logout { .. }
            )
        {
            bail!(
                "this checkout has no Hub binding; clone it again through its Hub to use native network operations"
            );
        }
    }
    let access = hub.access()?;
    if let Some(bound) = bound {
        ensure!(
            bound.origin() == access.hub.origin(),
            "this checkout belongs to {}; select that Hub or clone another checkout",
            bound.origin().ascii_serialization()
        );
    }
    if let Some(worker) = native_transport::Worker::read()? {
        worker.verify(hub)?;
        for remote in &expected {
            native_transport::require_recipient(remote, &worker.target.endpoint)?;
        }
        return Ok(NativePlan::Local(NativeConnection {
            remote: Some(worker.target.endpoint.clone()),
            worker: Some(worker),
            offline: false,
        }));
    }
    Ok(NativePlan::Hub { access, expected })
}

async fn clone_target(
    hub: &HubArgs,
    server: Option<&Url>,
    source: &str,
    directory: Option<PathBuf>,
) -> Result<(Url, PathBuf)> {
    if source.contains("://") {
        let remote = Url::parse(source).context("invalid native Lore URL")?;
        validate_remote(&remote, false)?;
        let name = remote
            .path_segments()
            .and_then(Iterator::last)
            .unwrap_or_default();
        let directory = directory.map_or_else(|| default_directory(name), Ok)?;
        return Ok((remote, directory));
    }

    let server =
        server.context("the selected Hub or Computer did not provide a native Lore endpoint")?;
    if source.len() == 32 && source.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let directory = directory.map_or_else(|| default_directory(source), Ok)?;
        return Ok((repository_url(server, source)?, directory));
    }
    let repositories = platform::repositories(hub).await?;
    let repository = repositories.resolve(source)?;
    let directory = directory.map_or_else(|| default_directory(&repository.name), Ok)?;
    Ok((repository_url(server, &repository.id)?, directory))
}

fn repository_url(server: &Url, repository: &str) -> Result<Url> {
    validate_remote(server, true)?;
    ensure!(
        !repository.is_empty() && !repository.contains('/') && !repository.contains('\\'),
        "the Hub returned an invalid repository ID"
    );
    let mut url = server.clone();
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("the native Lore server URL has no path segments"))?
        .pop_if_empty()
        .push(repository);
    Ok(url)
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(host)) => {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        }
        None => false,
    }
}

pub fn validate_remote(url: &Url, base: bool) -> Result<()> {
    ensure!(
        url.has_host()
            && (matches!(url.scheme(), "grpcs" | "lores")
                || (is_loopback(url) && matches!(url.scheme(), "grpc" | "lore"))),
        "use a secure grpcs:// or lores:// Lore URL; plaintext is only supported on loopback",
    );
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "the Lore URL must not contain credentials, query parameters or a fragment",
    );
    if base {
        ensure!(
            matches!(url.path(), "" | "/"),
            "the Lore server URL must not name a repository"
        );
    } else {
        ensure!(
            url.path_segments()
                .and_then(Iterator::last)
                .is_some_and(|name| !name.is_empty()),
            "the Lore URL must name a repository"
        );
    }
    Ok(())
}

fn default_directory(name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    if let (Some(Component::Normal(_)), None) = (path.components().next(), path.components().nth(1))
        && !name.contains(['/', '\\', ':'])
    {
        return Ok(path.to_path_buf());
    }
    bail!("the remote name cannot be used as a local directory; supply the directory explicitly")
}

fn path_value(path: &Path) -> Result<LoreString> {
    let value = path
        .to_str()
        .with_context(|| format!("{} is not a Unicode path", path.display()))?;
    Ok(value.into())
}

fn working_tree(cwd: &Path) -> Option<PathBuf> {
    cwd.ancestors()
        .find(|directory| directory.join(".lore").is_dir() || directory.join(".urc").is_dir())
        .map(Path::to_path_buf)
}

/// Inspect only native metadata before a doctor check, so a missing or local-only
/// working tree is distinguishable from a mismatched or malformed remote.
pub fn remote_checkout() -> Result<Option<bool>> {
    let cwd = env::current_dir().context("find the current directory")?;
    let Some(root) = working_tree(&cwd) else {
        return Ok(None);
    };
    check_virtual(&root)?;
    let config = lore_revision::repository::load_repository_config(&root)
        .map_err(|_| anyhow::anyhow!("the native working tree configuration could not be read"))?;
    if let Some(remote) = config.remote_url.filter(|remote| !remote.is_empty()) {
        let remote =
            Url::parse(&remote).context("the working tree names an invalid native Lore remote")?;
        validate_remote(&remote, matches!(remote.path(), "" | "/"))?;
        Ok(Some(true))
    } else {
        ensure!(
            native_transport::bound_hub(&root)?.is_none(),
            "the checkout has a Hub binding but no configured native remote"
        );
        Ok(Some(false))
    }
}

pub async fn checkout(hub: &HubArgs) -> Result<Option<Checkout>> {
    let cwd = env::current_dir().context("find the current directory")?;
    let Some(root) = working_tree(&cwd) else {
        return Ok(None);
    };
    check_virtual(&root)?;
    if native_transport::bound_hub(&root)?.is_some() {
        native_transport::require_bound_hub(&root, &hub.access()?.hub)?;
    } else if let Ok(config) = lore_revision::repository::load_repository_config(&root)
        && let Some(remote) = config
            .remote_url
            .and_then(|remote| Url::parse(&remote).ok())
        && !is_loopback(&remote)
        && !managed_remote()
            .is_some_and(|managed| hub.bearer_env.is_some() && same_authority(&remote, &managed))
    {
        bail!(
            "this checkout has no Hub binding; supply the repository and branch explicitly or clone again through its Hub"
        );
    }
    #[cfg(target_os = "macos")]
    let interactive = hub.allows_interactive_login();
    tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "macos")]
        let _keychain = suppress_keychain_prompts(interactive)?;
        lore::install_tls_profile()?;
        ensure!(
            !lore::will_use_service(),
            "use an ordinary working tree with in-process Lore"
        );
        let mut globals = LoreGlobalArgs {
            repository_path: path_value(&root)?,
            working_directory: path_value(&root)?,
            offline: 1,
            ..Default::default()
        };
        globals
            .validate()
            .map_err(|_| anyhow::anyhow!("the native Lore arguments are invalid"))?;
        let output = Output::default();
        let status = lore::runtime().block_on(repository::status(
            globals,
            LoreRepositoryStatusArgs {
                staged: 0,
                scan: 0,
                check_dirty: 0,
                reset: 0,
                sync_point: 0,
                revision_only: 1,
                count: 0,
                paths: Default::default(),
            },
            output.callback(true),
        ));
        lore::shutdown();
        ensure!(
            status == 0,
            "read the native checkout revision failed (Lore status {status})"
        );
        let checkout = output
            .state
            .lock()
            .expect("Lore output lock poisoned")
            .checkout
            .clone();
        checkout
            .context("Lore did not report a current repository and branch")
            .map(Some)
    })
    .await
    .context("read the native Lore working tree")?
}

#[derive(Clone)]
pub struct Checkout {
    pub repository: String,
    pub branch: String,
}

#[derive(Clone, Serialize)]
pub struct PushReceipt {
    pub repository: String,
    pub branch: String,
    pub revision: String,
}

fn check_virtual(path: &Path) -> Result<()> {
    if let Ok(config) = lore_revision::repository::load_repository_config(path) {
        ensure!(
            !config.vfs_type().is_virtual(),
            "veoveo lore requires an ordinary working tree"
        );
    }
    Ok(())
}

fn environment(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.trim().is_empty())
}

pub fn same_authority(first: &Url, second: &Url) -> bool {
    // The native schemes have opaque URL origins, so compare their components.
    first.scheme() == second.scheme()
        && first.port() == second.port()
        && first
            .host_str()
            .zip(second.host_str())
            .is_some_and(|(first, second)| first.eq_ignore_ascii_case(second))
}

fn managed_remote() -> Option<Url> {
    let url = Url::parse(&environment("VEOVEO_LORE_REMOTE")?).ok()?;
    validate_remote(&url, true).ok()?;
    Some(url)
}

#[cfg(target_os = "macos")]
fn suppress_keychain_prompts(interactive: bool) -> Result<Option<KeychainUserInteractionLock>> {
    let failure = "could not disable macOS Keychain prompts for native Lore";
    if interactive || !SecKeychain::user_interaction_allowed().context(failure)? {
        return Ok(None);
    }
    // The guard restores interaction on drop. Only acquire it if interaction was enabled.
    Ok(Some(
        SecKeychain::disable_user_interaction().context(failure)?,
    ))
}

fn run_native(
    args: LoreArgs,
    selected_hub: Option<&Url>,
    connection: NativeConnection,
    json: bool,
    interactive: bool,
    headless: bool,
) -> Result<(Output, i32)> {
    #[cfg(target_os = "macos")]
    let _keychain = suppress_keychain_prompts(interactive).map_err(|error| {
        if matches!(args.command, LoreCommand::Login(_)) {
            SignInRequired::new(format!(
                "{error}. Run veoveo --interactive lore login and allow Keychain access if prompted"
            ))
            .into()
        } else {
            error
        }
    })?;
    lore::install_tls_profile()?;
    ensure!(
        !lore::will_use_service(),
        "veoveo lore runs in-process; set LORE_USE_SERVICE=0 to turn off automatic service relaying"
    );
    let cwd = env::current_dir().context("find the current directory")?;
    let working_directory = args
        .repository_path
        .map_or_else(|| cwd.clone(), |path| cwd.join(path));
    let root = working_tree(&working_directory).unwrap_or_else(|| working_directory.clone());
    let worktree_remote = lore_revision::repository::load_repository_config(&root)
        .ok()
        .and_then(|config| config.remote_url)
        .and_then(|remote| Url::parse(&remote).ok());
    if let LoreCommand::Push { wait: Some(_), .. } = &args.command
        && let Some(expected) = connection.remote.as_ref()
    {
        ensure!(
            worktree_remote
                .as_ref()
                .is_some_and(|remote| same_authority(remote, expected)),
            "the working tree's native Lore remote differs from this connection; select the context for this checkout before using --wait"
        );
    }
    let bound_destination = match &args.command {
        LoreCommand::Clone { directory, .. } => directory.as_ref().map(|path| cwd.join(path)),
        LoreCommand::Init {
            directory,
            remote: Some(_),
            ..
        } => Some(cwd.join(directory)),
        _ => None,
    };
    let diagnostic = matches!(&args.command, LoreCommand::Login(login) if login.diagnostic);
    let target = match &args.command {
        LoreCommand::Login(login) => login
            .remote
            .clone()
            .or(worktree_remote)
            .or(connection.remote),
        LoreCommand::Clone { source, .. } => Url::parse(source).ok(),
        LoreCommand::Init { remote, .. } => remote.clone(),
        _ => worktree_remote,
    };
    let access_token = environment("LORE_ACCESS_TOKEN");
    let owner = environment("LORE_IDENTITY");
    let same_managed_authority = target
        .as_ref()
        .zip(managed_remote().as_ref())
        .is_some_and(|(target, configured)| same_authority(target, configured));
    let opaque_reference = access_token
        .as_deref()
        .is_some_and(|token| token.starts_with("openshell:"));
    let managed = same_managed_authority && access_token.is_some() && owner.is_some();
    if diagnostic && headless {
        ensure!(
            managed && connection.worker.is_none(),
            "the Computer's managed native Lore identity or recipient is unavailable"
        );
    }
    let auth_sensitive = matches!(
        args.command,
        LoreCommand::Login(_) | LoreCommand::Logout { .. }
    );
    let include_environment_credentials = connection.worker.is_none()
        && !connection.offline
        && !auth_sensitive
        && (!opaque_reference || same_managed_authority);
    let identity = if opaque_reference && same_managed_authority && !auth_sensitive {
        owner.clone().or(args.identity)
    } else {
        args.identity
    };
    let mut globals = LoreGlobalArgs {
        repository_path: path_value(&root)?,
        working_directory: path_value(&working_directory)?,
        identity_token: if include_environment_credentials && identity.is_none() {
            environment("LORE_IDENTITY_TOKEN").into()
        } else {
            Default::default()
        },
        identity: identity.into(),
        access_token: if include_environment_credentials {
            access_token.clone().into()
        } else {
            Default::default()
        },
        offline: connection.offline.into(),
        ..Default::default()
    };
    if connection.worker.is_some() {
        globals.auth_mode = lore_revision::auth::AuthMode::Oidc;
    }
    globals
        .validate()
        .map_err(|_| anyhow::anyhow!("the native Lore arguments are invalid"))?;
    let output = Output::default();
    let events = output.callback(json);
    let result = lore::runtime().block_on(async {
        // Keep the verified environment alive so Lore can reuse its connection.
        let (verified_issuer, _environment) = match &connection.worker {
            Some(worker) => {
                let (issuer, environment) = verify_native_issuer(worker, globals.clone()).await?;
                if diagnostic {
                    output
                        .state
                        .lock()
                        .expect("Lore output lock poisoned")
                        .record(
                            true,
                            "transport",
                            &json!({"route": "hub"}),
                            format_args!("Verified Hub Lore transport"),
                        );
                }
                (Some(issuer), Some(environment))
            }
            None => (None, None),
        };
        Ok::<_, anyhow::Error>(match args.command {
            LoreCommand::Login(login) => {
                check_virtual(Path::new(globals.repository_path()))?;
                let remote =
                    target.context("the selected Hub did not provide a native Lore endpoint")?;
                validate_remote(&remote, matches!(remote.path(), "" | "/"))?;
                let managed_identity = if managed && connection.worker.is_none() {
                    owner.zip(access_token)
                } else {
                    None
                };
                if opaque_reference {
                    globals.identity = Default::default();
                }
                let mode = SignInMode {
                    interactive: interactive && !login.diagnostic,
                    headless: headless || opaque_reference,
                    json,
                    verified_issuer,
                };
                run_login(globals, &remote, login, managed_identity, &output, mode).await?
            }
            LoreCommand::Logout { issuer, user } => {
                let issuer = if let Some(worker) = &connection.worker {
                    Some(worker.target.issuer.clone())
                } else {
                    logout_issuer(issuer, selected_hub, Path::new(globals.repository_path()))?
                };
                if let Some(url) = &issuer {
                    crate::check_http_origin(url)?;
                }
                check_virtual(Path::new(globals.repository_path()))?;
                tokio::time::timeout(
                    SIGN_IN_CHECK_TIMEOUT,
                    auth::logout(
                        globals,
                        LoreAuthLogoutArgs {
                            auth_url: issuer.map(|url| oidc::endpoint(url.as_str())).into(),
                            resource: Default::default(),
                            user_id: user.into(),
                        },
                        events,
                    ),
                )
                .await
                .context("timed out signing out of native Lore")?
            }
            LoreCommand::Clone {
                source,
                directory,
                revision,
                branch,
            } => {
                let directory = cwd.join(directory.context("the Lore clone needs a destination")?);
                check_virtual(&directory)?;
                globals.repository_path = path_value(&directory)?;
                // Clone still connects to the selected remote and prepares metadata for local edits.
                globals.offline = 1;
                let started = Instant::now();
                let status = repository::clone(
                    globals,
                    LoreRepositoryCloneArgs {
                        repository_url: source.into(),
                        revision: branch
                            .map(|name| format!("{name}@latest"))
                            .or(revision)
                            .into(),
                        use_shared_store: LoreSharedStoreMode::Disabled,
                        ..Default::default()
                    },
                    events,
                )
                .await;
                native_transport::record_timing(
                    "native Lore clone",
                    started,
                    if status == 0 { "ok" } else { "failed" },
                );
                status
            }
            LoreCommand::Init {
                directory,
                name,
                remote,
            } => {
                let directory = cwd.join(directory);
                check_virtual(&directory)?;
                globals.repository_path = path_value(&directory)?;
                if let Some(url) = &remote {
                    validate_remote(url, false)?;
                }
                globals.offline = remote.is_none().into();
                repository::create(
                    globals,
                    LoreRepositoryCreateArgs {
                        repository_url: remote.map(|url| url.to_string()).or(name).into(),
                        description: Default::default(),
                        id: Default::default(),
                        use_shared_store: LoreSharedStoreMode::Disabled,
                        shared_store_path: Default::default(),
                        vfs: Default::default(),
                    },
                    events,
                )
                .await
            }
            other => {
                check_virtual(Path::new(globals.repository_path()))?;
                let working_dir = PathBuf::from(
                    globals
                        .working_directory()
                        .context("the working directory is missing")?,
                );
                run_working_tree(other, globals, &working_dir, events).await?
            }
        })
    });
    lore::shutdown();
    let status = match result {
        Ok(status) => status,
        Err(error) if diagnostic && json => {
            let mut document = automation::document(&error, true);
            document["events"] = json!(
                output
                    .state
                    .lock()
                    .expect("Lore output lock poisoned")
                    .events
            );
            print_json(&document)?;
            return Err(crate::CommandExit(1).into());
        }
        Err(error) => return Err(error),
    };
    if status == 0
        && let Some((worker, directory)) = connection.worker.zip(bound_destination)
    {
        let recorded = lore_revision::repository::load_repository_config(&directory)
            .ok()
            .and_then(|config| config.remote_url)
            .and_then(|url| Url::parse(&url).ok())
            .context("the native checkout did not record its Lore remote")?;
        native_transport::require_recipient(&recorded, &worker.target.endpoint)?;
        native_transport::bind(&directory, &worker.hub)?;
    }
    Ok((output, status))
}

async fn verify_native_issuer(
    worker: &native_transport::Worker,
    globals: LoreGlobalArgs,
) -> Result<(String, Arc<dyn Environment>)> {
    let context = Arc::new(ExecutionContext::new_client(
        globals,
        EventDispatcher::new(None),
    ));
    let deadline = Instant::now() + SIGN_IN_CHECK_TIMEOUT;
    let read_environment = LORE_CONTEXT.scope(context, async {
        let (url, protocol) = lore_transport::parse(worker.target.endpoint.as_str())
            .map_err(|_| anyhow::anyhow!("read the Hub's advertised native Lore endpoint"))?;
        let environment = protocol
            .environment(std::sync::Weak::new(), url.as_str())
            .await
            .map_err(|_| {
                anyhow::anyhow!("could not connect to the native Lore environment through the selected Hub; retry or check the Hub with veoveo doctor")
            })?;
        let config = environment
            .get()
            .await
            .map_err(|_| anyhow::anyhow!("the native Lore environment did not provide authentication settings; check the Hub with veoveo doctor"))?;
        let oidc = config
            .oidc
            .context("the native Lore server does not advertise the selected Hub's OIDC issuer")?;
        let expected = worker.target.issuer.as_str().trim_end_matches('/');
        ensure!(
            oidc.issuer.trim_end_matches('/') == expected
                && oidc
                    .token_exchange_issuer
                    .as_deref()
                    .is_none_or(|issuer| issuer.trim_end_matches('/') == expected),
            "the native Lore authentication issuer differs from the selected Hub's discovery"
        );
        Ok((oidc, environment))
    });
    let (native_oidc, environment) = native_transport::phase(
        deadline,
        "native Lore environment discovery",
        read_environment,
    )
    .await?;
    native_transport::phase(deadline, "native Lore OIDC discovery", async {
        let discovery = oidc::discovery::discover(&native_oidc.issuer)
            .await
            .map_err(oidc_discovery_error)?;
        for endpoint in [
            Some(discovery.token_endpoint.as_str()),
            discovery.device_authorization_endpoint.as_deref(),
            discovery.revocation_endpoint.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let endpoint = Url::parse(endpoint)
                .map_err(|_| anyhow::anyhow!("invalid native Lore OIDC endpoint"))?;
            crate::check_http_origin(&endpoint)?;
            ensure!(
                endpoint.origin() == worker.hub.origin(),
                "a native Lore OIDC endpoint is outside the selected Hub's origin"
            );
        }
        Ok((oidc::endpoint(&native_oidc.issuer), environment))
    })
    .await
}

fn oidc_discovery_error(error: DiscoveryError) -> anyhow::Error {
    let reason = match error {
        DiscoveryError::Status { status, .. } => format!("returned HTTP {status}"),
        DiscoveryError::Request { source, .. } => {
            native_transport::http_failure(&source, source.is_timeout(), source.is_connect()).into()
        }
        DiscoveryError::InvalidIssuer | DiscoveryError::InsecureIssuer { .. } => {
            "has an invalid or insecure issuer".into()
        }
        DiscoveryError::CrossOriginRedirect { .. } => "redirected outside the selected Hub".into(),
        DiscoveryError::Oversized { .. } => "returned oversized provider metadata".into(),
        DiscoveryError::IssuerMismatch { .. } => "returned metadata for a different issuer".into(),
        DiscoveryError::InsecureEndpoint { .. } => "returned an insecure endpoint".into(),
        DiscoveryError::Malformed { .. } => "returned malformed provider metadata".into(),
        DiscoveryError::Client { .. } => "could not initialize the HTTPS client".into(),
        DiscoveryError::Task { .. } => "request could not finish".into(),
    };
    anyhow::anyhow!(
        "native Lore OIDC discovery {reason}; retry or check the Hub with veoveo doctor"
    )
}

fn logout_issuer(issuer: Option<Url>, hub: Option<&Url>, worktree: &Path) -> Result<Option<Url>> {
    if issuer.is_some() || working_tree(worktree).is_some() {
        return Ok(issuer);
    }
    let hub = hub.context(
        "run from a Lore repository or select the sign-in to remove with --issuer or --hub",
    )?;
    Ok(Some(hub.join("/oauth")?))
}

async fn run_login(
    mut globals: LoreGlobalArgs,
    remote: &Url,
    args: NativeLogin,
    managed: Option<(String, String)>,
    output: &Output,
    mode: SignInMode,
) -> Result<i32> {
    if !args.reauthenticate {
        let deadline = Instant::now() + SIGN_IN_CHECK_TIMEOUT;
        let identity = if let Some((owner, token)) = managed {
            globals.identity = owner.clone().into();
            globals.access_token = token.into();
            Some((owner, true))
        } else {
            native_transport::phase(
                deadline,
                "native Lore stored sign-in lookup",
                stored_identity(&globals, remote, mode.verified_issuer.as_deref()),
            )
            .await?
            .map(|identity| {
                globals.identity = identity.clone().into();
                (identity, false)
            })
        };
        if let Some((identity, managed)) = identity {
            let visibility = native_transport::phase(
                deadline,
                "native Lore sign-in verification (repository listing)",
                verify_native_session(globals.clone(), remote, args.check_repository.as_deref()),
            )
            .await?;
            if args.diagnostic {
                let mut state = output.state.lock().expect("Lore output lock poisoned");
                if mode.verified_issuer.is_none() {
                    state.record(
                        true,
                        "transport",
                        &json!({"route": if managed { "managed" } else { "loopback" }}),
                        format_args!("Verified native Lore transport"),
                    );
                }
                state.record(
                    true,
                    "identity",
                    &json!({"managed": managed}),
                    format_args!("Verified native identity"),
                );
                if let Some(matches) = visibility {
                    state.record(
                        true,
                        "repositoryAccess",
                        &json!({"matches": matches}),
                        format_args!("Checked native repository visibility"),
                    );
                }
                return Ok(0);
            }
            let label = if managed { " (managed)" } else { "" };
            output
                .state
                .lock()
                .expect("Lore output lock poisoned")
                .record(
                    mode.json,
                    "identity",
                    &json!({"id": identity, "managed": managed}),
                    format_args!("Already signed in to Lore as {identity}{label}"),
                );
            return Ok(0);
        }
    }
    if !mode.interactive {
        let message = if cfg!(target_os = "macos") {
            "native Lore has no usable sign-in. Run veoveo --interactive lore login and allow Keychain access if prompted"
        } else {
            "native Lore approval requires human input. Run veoveo --interactive lore login to sign in"
        };
        return Err(SignInRequired::new(message).into());
    }
    tokio::time::timeout(
        Duration::from_secs(args.timeout_seconds),
        auth::login_interactive(
            globals,
            LoreAuthLoginInteractiveArgs {
                remote_url: remote.as_str().into(),
                no_browser: (args.no_browser || mode.headless).into(),
                reuse_session: (args.reuse_session || !args.reauthenticate).into(),
            },
            output.callback(mode.json),
        ),
    )
    .await
    .context("timed out signing in to native Lore")
}

async fn verify_native_session(
    globals: LoreGlobalArgs,
    remote: &Url,
    target: Option<&str>,
) -> Result<Option<usize>> {
    let matches = Arc::new(Mutex::new(0_usize));
    let callback: LoreEventCallback = target.map(|target| {
        let target = target.to_owned();
        let is_id = target.len() == 32 && target.bytes().all(|byte| byte.is_ascii_hexdigit());
        let matches = Arc::clone(&matches);
        let callback: Box<dyn Fn(&LoreEvent) + Send + Sync> = Box::new(move |event: &LoreEvent| {
            if let LoreEvent::RepositoryListEntry(data) = event
                && if is_id {
                    data.id.to_string().eq_ignore_ascii_case(&target)
                } else {
                    data.name.as_str() == target
                }
            {
                *matches.lock().expect("Lore diagnostic lock poisoned") += 1;
            }
        });
        callback
    });
    let status = repository::list(
        globals,
        LoreRepositoryListArgs {
            url: remote.as_str().into(),
        },
        callback,
    )
    .await;
    ensure!(
        status == 0,
        "native Lore sign-in verification failed during repository listing (Lore status {status}); retry or check the Hub with veoveo doctor"
    );
    Ok(target.map(|_| *matches.lock().expect("Lore diagnostic lock poisoned")))
}

async fn stored_identity(
    globals: &LoreGlobalArgs,
    remote: &Url,
    verified_issuer: Option<&str>,
) -> Result<Option<String>> {
    let host = remote
        .host_str()
        .context("the native Lore server URL has no host")?;
    let context = Arc::new(ExecutionContext::new_client(
        globals.clone(),
        EventDispatcher::new(None),
    ));
    let logins = LORE_CONTEXT
        .scope(
            context.clone(),
            lore_credential::token_store::logins_accepted_by_domain(host),
        )
        .await;
    if logins.is_empty() {
        return Ok(None);
    }
    // Discovery is read-only. The issuer must match a stored session before sending
    // any credential to this remote or reporting it as the current sign-in.
    let issuer = match verified_issuer {
        Some(issuer) => issuer.to_owned(),
        None => {
            LORE_CONTEXT
                .scope(context, remote_auth_endpoint(remote.as_str()))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "could not discover the native Lore issuer for the stored sign-in"
                    )
                })?
                .0
                .url
        }
    };
    let requested = globals.identity().filter(|id| !id.is_empty());
    for (stored_issuer, identities) in logins {
        if stored_issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
            continue;
        }
        for id in identities {
            if requested.is_none_or(|requested| requested == id)
                && valid_stored_session(globals.clone(), &issuer, &id).await
            {
                return Ok(Some(id));
            }
        }
    }
    Ok(None)
}

async fn valid_stored_session(globals: LoreGlobalArgs, issuer: &str, id: &str) -> bool {
    let valid = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let session = Arc::clone(&valid);
    let status = auth::local_user_info(
        globals,
        LoreAuthLocalUserInfoArgs {
            auth_endpoint: issuer.into(),
            user_ids: LoreArray::from_vec(vec![id.into()]),
            with_identity_token: 0,
            with_access_token: 0,
            with_claims: 0,
        },
        Some(Box::new(move |event| {
            if let LoreEvent::AuthUserToken(data) = event {
                session.store(
                    data.session_valid != 0,
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
        })),
    )
    .await;
    status == 0 && valid.load(std::sync::atomic::Ordering::Relaxed)
}

async fn run_working_tree(
    command: LoreCommand,
    mut globals: LoreGlobalArgs,
    working_dir: &Path,
    events: LoreEventCallback,
) -> Result<i32> {
    Ok(match command {
        LoreCommand::Status {
            scan,
            no_scan,
            offline,
            paths,
        } => {
            globals.offline = (globals.offline() || offline).into();
            repository::status(
                globals,
                LoreRepositoryStatusArgs {
                    staged: 1,
                    scan: (scan || !no_scan).into(),
                    check_dirty: 0,
                    reset: 0,
                    sync_point: 0,
                    revision_only: 0,
                    count: 0,
                    paths: file_paths(working_dir, paths)?,
                },
                events,
            )
            .await
        }
        LoreCommand::Stage {
            scan,
            no_scan,
            paths,
            ..
        } => {
            file::stage(
                globals,
                LoreFileStageArgs {
                    paths: file_paths(working_dir, paths)?,
                    case_change: 0,
                    scan: (scan || !no_scan).into(),
                },
                events,
            )
            .await
        }
        LoreCommand::Commit { message, offline } => {
            ensure!(
                !message.trim().is_empty(),
                "the commit message cannot be empty"
            );
            globals.offline = (globals.offline() || offline).into();
            revision::commit(
                globals,
                LoreRevisionCommitArgs {
                    message: message.into(),
                    ..Default::default()
                },
                events,
            )
            .await
        }
        LoreCommand::Branch(BranchCommand::List { remote, archived }) => {
            globals.remote = remote.into();
            branch::list(
                globals,
                LoreBranchListArgs {
                    archived: archived.into(),
                },
                events,
            )
            .await
        }
        LoreCommand::Branch(BranchCommand::Create { name, offline }) => {
            globals.offline = (globals.offline() || offline).into();
            branch::create(
                globals,
                LoreBranchCreateArgs {
                    branch: name.into(),
                    category: Default::default(),
                    id: Default::default(),
                    scope: Default::default(),
                },
                events,
            )
            .await
        }
        LoreCommand::Branch(BranchCommand::Switch {
            name,
            revision,
            offline,
        }) => {
            globals.offline = (globals.offline() || offline).into();
            branch::switch(
                globals,
                LoreBranchSwitchArgs {
                    branch: name.into(),
                    revision: revision.into(),
                    reset: 0,
                    bare: 0,
                },
                events,
            )
            .await
        }
        LoreCommand::Link(LinkCommand::Add {
            path,
            repository_id,
            source_path,
            pin,
        }) => {
            link::add(
                globals,
                LoreLinkAddArgs {
                    link: repository_id.to_string().into(),
                    link_path: path_value(&working_dir.join(path))?,
                    source_path: source_path.into(),
                    pin: pin.into(),
                    disable_branching: 1,
                },
                events,
            )
            .await
        }
        LoreCommand::Push { branch: name, .. } => {
            branch::push(
                globals,
                LoreBranchPushArgs {
                    branch: name.into(),
                    fast_forward_merge: 0,
                },
                events,
            )
            .await
        }
        LoreCommand::Sync {
            revision: target,
            reset,
        } => {
            revision::sync(
                globals,
                LoreRevisionSyncArgs {
                    revision: target.into(),
                    reset: reset.into(),
                    ..Default::default()
                },
                events,
            )
            .await
        }
        LoreCommand::Diff {
            from,
            to,
            unified,
            paths,
        } => {
            file::diff(
                globals,
                LoreFileDiffArgs {
                    paths: file_paths(working_dir, paths)?,
                    source_revision: from.into(),
                    target_revision: to.into(),
                    diff3: 0,
                    context_lines: unified,
                    ignore_whitespace_eol: 0,
                    ignore_whitespace_inline: 0,
                },
                events,
            )
            .await
        }
        LoreCommand::History {
            revision: start,
            branch,
            limit,
        } => {
            revision::history(
                globals,
                LoreRevisionHistoryArgs {
                    revision: start.into(),
                    branch: branch.into(),
                    length: limit,
                    ..Default::default()
                },
                events,
            )
            .await
        }
        _ => bail!("expected a Lore working-tree command"),
    })
}

fn file_paths(cwd: &Path, paths: Vec<PathBuf>) -> Result<LoreArray<LoreString>> {
    paths
        .into_iter()
        .map(|path| path_value(&cwd.join(path)))
        .collect::<Result<Vec<_>>>()
        .map(LoreArray::from_vec)
}

enum Completion {
    Ordinary,
    Push,
    Link,
}

#[derive(Default)]
struct Output {
    state: Arc<Mutex<OutputState>>,
}

#[derive(Default)]
struct OutputState {
    events: Vec<Value>,
    message: Option<String>,
    checkout: Option<Checkout>,
    push: Option<PushObservation>,
}

struct PushObservation {
    repository: String,
    branch_id: String,
    branch: String,
    acknowledged_revision: Option<String>,
}

impl PushObservation {
    fn acknowledge(&mut self, repository: &str, branch_id: &str, revision: String) {
        if self.repository == repository && self.branch_id == branch_id {
            self.acknowledged_revision = Some(revision);
        }
    }

    fn receipt(&self) -> Option<PushReceipt> {
        Some(PushReceipt {
            repository: self.repository.clone(),
            branch: self.branch.clone(),
            revision: self.acknowledged_revision.clone()?,
        })
    }
}

impl Output {
    fn callback(&self, json: bool) -> LoreEventCallback {
        let state = Arc::clone(&self.state);
        Some(Box::new(move |event| {
            let mut state = state.lock().expect("Lore output lock poisoned");
            match event {
                LoreEvent::Complete(data) if data.status != 0 => {
                    state.message = Some(data.error.message_with_trace());
                }
                LoreEvent::AuthUrl(data) => {
                    eprintln!("Approve Lore sign-in at {}", data.url.as_str());
                    if !data.user_code.is_empty() {
                        eprintln!("Confirmation code {}", data.user_code.as_str());
                    }
                }
                LoreEvent::AuthUserInfo(data) => {
                    let identity = json!({"id": data.id, "name": data.name, "managed": false});
                    state.record(
                        json,
                        "identity",
                        &identity,
                        format_args!("Signed in to Lore as {}", data.name.as_str()),
                    );
                }
                LoreEvent::RepositoryCreate(data) => state.record(
                    json,
                    "repository",
                    data,
                    format_args!("Created {} at {}", data.id, data.path.as_str()),
                ),
                LoreEvent::LinkChange(data) => state.record(
                    json,
                    "link",
                    data,
                    format_args!(
                        "{:?}  {}  {} at {}",
                        data.action,
                        data.link_path.as_str(),
                        data.link_repository,
                        data.revision
                    ),
                ),
                LoreEvent::RepositoryCloneEnd(data) => state.record(
                    json,
                    "clone",
                    data,
                    format_args!("Cloned {} at {}", data.branch.as_str(), data.revision),
                ),
                LoreEvent::RepositoryStatusRevision(data) => {
                    state.checkout = Some(Checkout {
                        repository: data.repository.to_string(),
                        branch: data.branch_name.to_string(),
                    });
                    state.record(
                        json,
                        "head",
                        data,
                        format_args!(
                            "{}  {}  #{}",
                            data.branch_name.as_str(),
                            data.revision,
                            data.revision_number
                        ),
                    );
                }
                LoreEvent::RepositoryStatusFile(data) => state.record(
                    json,
                    "file",
                    data,
                    format_args!(
                        "{} {:?}  {}",
                        if data.flag_staged != 0 {
                            "staged"
                        } else {
                            "working"
                        },
                        data.action,
                        data.path.as_str()
                    ),
                ),
                LoreEvent::FileStageFile(data) => state.record(
                    json,
                    "file",
                    data,
                    format_args!("{:?}  {}", data.action, data.path.as_str()),
                ),
                LoreEvent::RevisionCommitRevision(data) => state.record(
                    json,
                    "revision",
                    data,
                    format_args!("Committed {}  #{}", data.revision, data.revision_number),
                ),
                LoreEvent::RevisionSyncRevision(data) => state.record(
                    json,
                    "revision",
                    data,
                    format_args!("Synced {}  #{}", data.revision, data.revision_number),
                ),
                LoreEvent::RevisionHistoryEntry(data) => state.record(
                    json,
                    "revision",
                    data,
                    format_args!("{}  #{}", data.revision, data.revision_number),
                ),
                LoreEvent::FileDiff(data) => state.record(
                    json,
                    "diff",
                    data,
                    format_args!(
                        "{}\n{}",
                        data.path.as_str(),
                        data.patch.as_str().trim_end_matches('\n')
                    ),
                ),
                LoreEvent::BranchCreate(data) => state.record(
                    json,
                    "branch",
                    data,
                    format_args!(
                        "Created and entered {}  {}",
                        data.name.as_str(),
                        data.latest
                    ),
                ),
                LoreEvent::BranchListEntry(data) => state.record(
                    json,
                    "branch",
                    data,
                    format_args!(
                        "{} {}  {}",
                        if data.is_current != 0 { "*" } else { " " },
                        data.name.as_str(),
                        data.latest
                    ),
                ),
                LoreEvent::BranchSwitchEnd(data) => state.record(
                    json,
                    "branch",
                    data,
                    format_args!(
                        "Switched to {}  {}",
                        data.branch.name.as_str(),
                        data.branch.revision
                    ),
                ),
                LoreEvent::BranchPush(data) => {
                    if data.flag_link == 0 && data.flag_layer == 0 && !data.local_revision.is_zero()
                    {
                        let repository = data.repository.to_string();
                        let branch_id = data.branch.to_string();
                        if state.push.as_ref().is_none_or(|push| {
                            push.repository != repository || push.branch_id != branch_id
                        }) {
                            state.push = Some(PushObservation {
                                repository: repository.clone(),
                                branch_id: branch_id.clone(),
                                branch: data.branch_name.to_string(),
                                acknowledged_revision: None,
                            });
                        }
                        if data.flag_already_pushed != 0
                            && data.local_revision == data.remote_revision
                            && let Some(push) = &mut state.push
                        {
                            push.acknowledge(
                                &repository,
                                &branch_id,
                                data.remote_revision.to_string(),
                            );
                        }
                    }
                    // Show identifiers from this event, but leave the remote address off output.
                    let result = json!({
                        "repository": data.repository,
                        "branch": data.branch_name,
                        "localRevision": data.local_revision,
                        "remoteRevision": data.remote_revision,
                        "alreadyPushed": data.flag_already_pushed != 0
                    });
                    state.record(
                        json,
                        "branch",
                        &result,
                        format_args!("{}  {}", data.branch_name.as_str(), data.local_revision),
                    );
                }
                LoreEvent::BranchPushBranchCreateEnd(data) => {
                    if !data.remote_revision.is_zero()
                        && let Some(push) = &mut state.push
                    {
                        push.acknowledge(
                            &data.repository.to_string(),
                            &data.branch.to_string(),
                            data.remote_revision.to_string(),
                        );
                    }
                }
                LoreEvent::BranchPushRevisionPushEnd(data) => {
                    if !data.new_remote_revision.is_zero()
                        && let Some(push) = &mut state.push
                    {
                        push.acknowledge(
                            &data.repository.to_string(),
                            &data.branch.to_string(),
                            data.new_remote_revision.to_string(),
                        );
                    }
                }
                _ => {}
            }
        }))
    }

    fn check_status(&self, status: i32) -> Result<()> {
        if status != 0 {
            let state = self.state.lock().expect("Lore output lock poisoned");
            let message = state
                .message
                .as_deref()
                .unwrap_or("the Lore command failed");
            bail!("Lore status {status}: {message}");
        }
        Ok(())
    }

    fn receipt(&self) -> Option<PushReceipt> {
        self.state
            .lock()
            .expect("Lore output lock poisoned")
            .push
            .as_ref()
            .and_then(PushObservation::receipt)
    }

    fn finish(self, status: i32, json: bool, completion: Completion) -> Result<()> {
        let push = matches!(completion, Completion::Push);
        let receipt = self.receipt();
        if !json {
            if let Some(receipt) = &receipt {
                println!(
                    "{} {} {}",
                    receipt.repository, receipt.branch, receipt.revision
                );
            }
            self.check_status(status)?;
            ensure!(
                !push || receipt.is_some(),
                "Lore did not acknowledge a final push revision; inspect repository activity before retrying"
            );
            return Ok(());
        }
        let state = self.state.lock().expect("Lore output lock poisoned");
        let mut result = json!({"status": 0, "events": state.events});
        if status == 0 && (!push || receipt.is_some()) {
            if let Some(receipt) = receipt {
                result["push"] = json!(receipt);
            }
            return print_json(&result);
        }
        result["status"] = json!(1);
        let next_action = match completion {
            Completion::Link => LINK_GUIDANCE,
            _ => {
                "Inspect the working tree, repository activity and native sign-in before retrying."
            }
        };
        result["error"] = json!({
            "code": "command_failed",
            "message": if status == 0 {
                "Lore did not acknowledge a final push revision".into()
            } else {
                format!("native Lore command failed (Lore status {status})")
            },
            "retryable": false,
            "nextAction": next_action,
        });
        if push {
            result["error"]["outcome"] = json!("unknown");
            if let Some(receipt) = receipt {
                result["partialPush"] = json!(receipt);
            }
        }
        print_json(&result)?;
        Err(crate::CommandExit(1).into())
    }

    fn wait_document(&self, push: &PushReceipt, factory: Result<Value>) -> Value {
        let state = self.state.lock().expect("Lore output lock poisoned");
        match factory {
            Ok(instance) => {
                json!({"status": 0, "events": state.events, "push": push, "factory": instance})
            }
            Err(error) => {
                let error_detail = automation::error_value(&error, true);
                let message = format!(
                    "pushed {} on {} in {}; {}",
                    push.revision,
                    push.branch,
                    push.repository,
                    error_detail["message"]
                        .as_str()
                        .unwrap_or("Factory wait failed")
                );
                json!({"status": 1, "events": state.events, "push": push, "error": {"code": "factory_wait_failed", "message": message, "retryable": false, "nextAction": "The push succeeded. Resume with veoveo factory wait <repository> <branch> --revision <revision> and the same link options.", "outcome": "push_completed"}})
            }
        }
    }

    fn finish_wait(self, push: &PushReceipt, factory: Result<Value>, json: bool) -> Result<()> {
        if json {
            let document = self.wait_document(push, factory);
            print_json(&document)?;
            return if document["status"] == 0 {
                Ok(())
            } else {
                Err(crate::CommandExit(1).into())
            };
        }
        match factory {
            Ok(_) => {
                println!("Factory is serving {} on {}", push.revision, push.branch);
                Ok(())
            }
            Err(error) => bail!(
                "pushed {} on {} in {}; {error}",
                push.revision,
                push.branch,
                push.repository
            ),
        }
    }
}

impl OutputState {
    fn record(
        &mut self,
        json: bool,
        kind: &str,
        data: &impl Serialize,
        human: std::fmt::Arguments<'_>,
    ) {
        if json {
            self.events.push(json!({ "kind": kind, "data": data }));
        } else {
            println!("{human}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharing_guides_people_to_sign_in_emails_without_echoing_the_recipient() {
        check_share_recipient("person+work@example.org").unwrap();
        for wrong in [
            "https://issuer.example#person@example.org",
            "actor-id",
            "person@",
        ] {
            let error = check_share_recipient(wrong).unwrap_err().to_string();
            assert!(error.contains("sign-in email"));
            assert!(!error.contains(wrong));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_approval_policy_controls_keychain_interaction() {
        use clap::Parser as _;

        const CHILD: &str = "_VEOVEO_KEYCHAIN_POLICY_TEST_CHILD";
        if env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "lore_client::tests::native_approval_policy_controls_keychain_interaction",
                ])
                .env(CHILD, "1")
                .env_remove("VEOVEO_CLI_NON_INTERACTIVE")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}"
            );
            return;
        }

        let before = SecKeychain::user_interaction_allowed().unwrap();
        for (flags, interactive) in [
            (&[][..], false),
            (&["--non-interactive"][..], false),
            (&["--json"][..], false),
            (&["--interactive", "--json"][..], true),
        ] {
            let cli = crate::Cli::try_parse_from(
                ["veoveo"]
                    .into_iter()
                    .chain(flags.iter().copied())
                    .chain(["lore", "login"]),
            )
            .unwrap();
            assert_eq!(cli.hub.allows_interactive_login(), interactive);
            {
                let _guard = suppress_keychain_prompts(interactive).unwrap();
                assert_eq!(
                    SecKeychain::user_interaction_allowed().unwrap(),
                    before && interactive
                );
                if !interactive {
                    assert!(
                        !std::thread::spawn(|| SecKeychain::user_interaction_allowed().unwrap())
                            .join()
                            .unwrap()
                    );
                    assert!(suppress_keychain_prompts(false).unwrap().is_none());
                    assert!(!SecKeychain::user_interaction_allowed().unwrap());
                }
            }
            assert_eq!(SecKeychain::user_interaction_allowed().unwrap(), before);
        }
    }

    #[test]
    fn oidc_diagnostics_classify_failures_without_printing_provider_data() {
        for (error, expected) in [
            (
                DiscoveryError::Status {
                    issuer: "https://example.test/private".into(),
                    status: 429,
                },
                "returned HTTP 429",
            ),
            (
                DiscoveryError::IssuerMismatch {
                    expected: "https://example.test/private".into(),
                    actual: "https://other.test/untrusted".into(),
                },
                "returned metadata for a different issuer",
            ),
        ] {
            let diagnostic = format!("{:?}", oidc_discovery_error(error));
            assert!(diagnostic.contains(expected), "{diagnostic}");
            assert!(!diagnostic.contains(".test"), "{diagnostic}");
        }
    }

    #[test]
    fn push_receipt_requires_acknowledgment_from_the_same_native_branch() {
        let mut observation = PushObservation {
            repository: "repo".into(),
            branch_id: "branch-id".into(),
            branch: "main".into(),
            acknowledged_revision: None,
        };
        assert!(observation.receipt().is_none());
        observation.acknowledge("linked", "branch-id", "other-revision".into());
        observation.acknowledge("repo", "other-branch", "other-revision".into());
        assert!(observation.receipt().is_none());
        observation.acknowledge("repo", "branch-id", "actual-revision".into());
        assert_eq!(observation.receipt().unwrap().revision, "actual-revision");
        observation.acknowledge("repo", "branch-id", "last-revision".into());
        assert_eq!(observation.receipt().unwrap().revision, "last-revision");
    }

    #[tokio::test]
    async fn an_expired_factory_wait_budget_keeps_the_acknowledged_native_push() {
        let output = Output::default();
        let push = PushReceipt {
            repository: "fixture-repository".into(),
            branch: "main".into(),
            revision: "acknowledged-revision".into(),
        };
        let factory = tokio::time::timeout(Duration::ZERO, std::future::pending::<Value>())
            .await
            .map_err(anyhow::Error::from);
        let document = output.wait_document(&push, factory);
        assert_eq!(document["status"], 1);
        assert_eq!(document["error"]["code"], "factory_wait_failed");
        assert_eq!(document["error"]["outcome"], "push_completed");
        assert_eq!(document["error"]["retryable"], false);
        assert_eq!(document["push"], json!(push));
    }

    #[test]
    fn clone_names_stay_inside_the_current_directory_and_urls_have_no_credentials() {
        for name in ["", ".", "..", "nested/name", "nested\\name", "C:drive"] {
            assert!(default_directory(name).is_err(), "{name:?}");
        }
        assert_eq!(
            default_directory("Turbine model").unwrap(),
            Path::new("Turbine model")
        );
        let base = Url::parse("grpcs://lore.example.test:41337").unwrap();
        assert_eq!(
            repository_url(&base, "abc").unwrap().as_str(),
            "grpcs://lore.example.test:41337/abc"
        );
        assert!(repository_url(&base, "a/b").is_err());
        let plain = Url::parse("grpc://192.0.2.1:41337").unwrap();
        assert!(validate_remote(&plain, true).is_err());
        let loopback = Url::parse("grpc://127.0.0.1:41337").unwrap();
        assert!(validate_remote(&loopback, true).is_ok());
        let credential = Url::parse("grpcs://user:secret@lore.example.test/repo").unwrap();
        assert!(validate_remote(&credential, false).is_err());
    }
}
