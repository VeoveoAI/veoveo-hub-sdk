use std::{io::IsTerminal as _, net::SocketAddr, path::PathBuf, process::ExitCode, time::Duration};

use anyhow::{Context, Result, anyhow};
use clap::{Args, CommandFactory as _, Parser, Subcommand};
use clap_complete::Shell;
use rmcp::model::JsonObject;
use serde_json::Value;
use url::Url;
use veoveo_hub_sdk::{
    HubProfileId,
    client::{CallError, CatalogListing, HubClient},
    hub::{HubDiscovery, HubToolName},
    skills::SkillUri,
};
use veoveo_hub_sdk_cli::{
    agent::{self, Limits, Step, Stop},
    grant::{GrantStore, SignInUnavailable, login_command},
    hub::{HubAccess, HubAuthentication, USER_AGENT},
    model::ChatModel,
    sign_in::{self, Revocation, SignIn, SignedOut},
};
use veoveo_types::{OAuthClientId, ResourceUri, ScopeName};

mod automation;
mod context;
mod diagnostics;
mod installation;
mod lore_client;
mod native_transport;
mod platform;

const DEFAULT_HUB_ORIGIN: &str = "http://vv-hub.internal:8080";
const SIGN_IN_CHECK_TIMEOUT: Duration = Duration::from_secs(15);

/// Work with a Veoveo installation and its Lore repositories.
#[derive(Parser)]
#[command(
    name = "veoveo",
    version,
    after_help = "Examples\n  veoveo --hub https://veoveo.example.com --interactive login\n  veoveo status\n  veoveo doctor --all\n  veoveo --non-interactive --json --timeout 60 tools\n  veoveo capabilities console\n  veoveo --non-interactive --json factory list\n  veoveo --interactive lore login\n  veoveo lore clone demo\n  veoveo lore status"
)]
struct Cli {
    #[command(flatten)]
    hub: HubArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct HubArgs {
    /// The Hub's public origin. Standalone commands can reuse one saved origin for the profile.
    #[arg(long, env = "VEOVEO_CLI_HUB", global = true)]
    hub: Option<Url>,
    /// A saved context used for connection defaults.
    #[arg(long, env = "VEOVEO_CLI_CONTEXT", global = true)]
    context: Option<String>,
    /// The native Lore server base URL.
    #[arg(long, env = "VEOVEO_LORE_REMOTE", global = true)]
    lore_remote: Option<Url>,
    /// The address the Hub's host reaches, such as 127.0.0.1:8080 on a host where a
    /// local installation publishes its edge.
    #[arg(long, env = "VEOVEO_CLI_CONNECT", global = true)]
    connect: Option<SocketAddr>,
    /// The directory holding the caller's ML-DSA-87 key `<caller>.pem`.
    #[arg(long, env = "VEOVEO_CLI_KEY_DIRECTORY", global = true)]
    keys: Option<PathBuf>,
    /// The directory holding the grants `login` stores (default
    /// `$XDG_CONFIG_HOME/veoveo-hub-sdk-cli/grants`, or `~/.config/...`).
    #[arg(long, env = "VEOVEO_CLI_GRANT_DIRECTORY", global = true)]
    grants: Option<PathBuf>,
    /// Environment variable holding an existing bearer or opaque credential reference.
    #[arg(
        long,
        env = "VEOVEO_CLI_BEARER_ENV",
        conflicts_with = "keys",
        global = true
    )]
    bearer_env: Option<String>,
    /// The installation caller to act as.
    #[arg(
        long,
        env = "VEOVEO_CLI_CALLER",
        default_value = "acceptance-member",
        global = true
    )]
    caller: String,
    /// The Hub profile whose MCP endpoint, `{hub}/mcp/{profile}`, the caller uses.
    #[arg(long, env = "VEOVEO_CLI_PROFILE", global = true)]
    profile: Option<String>,
    #[arg(long, default_value = "mcp", global = true)]
    scope: String,
    /// Print JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
    /// Verify or reuse credentials without starting a browser or device approval.
    #[arg(
        long,
        env = "VEOVEO_CLI_NON_INTERACTIVE",
        conflicts_with = "interactive",
        global = true
    )]
    non_interactive: bool,
    /// Limit the whole invocation in seconds, including setup and waiting.
    #[arg(long, env = "VEOVEO_CLI_TIMEOUT", global = true, value_parser = clap::value_parser!(u64).range(1..=86400))]
    timeout: Option<u64>,
    /// Allow human approval even with redirected input or output.
    #[arg(long, global = true)]
    interactive: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Save and choose local connection defaults.
    #[command(subcommand)]
    Context(context::ContextCommand),
    /// Identify the caller verified by the Hub.
    Whoami,
    /// Summarize the current Hub and Factory routes.
    Status,
    /// Check local connection settings and read the caller's MCP capabilities.
    Doctor {
        /// Also verify native Lore transport, identity and repository access.
        #[arg(long)]
        all: bool,
        /// Check an explicit repository by name or ID instead of the current checkout.
        #[arg(long, requires = "all")]
        repository: Option<String>,
    },
    /// Search available MCP tools by name or description.
    Capabilities {
        filter: Option<String>,
        /// Show the input schema for the exact tool named as the filter.
        #[arg(long, requires = "filter")]
        schema: bool,
    },
    /// Generate shell completions.
    #[command(visible_alias = "completion")]
    Completions { shell: Shell },
    /// Read desired installation versions or delegate to the operator's installer.
    Installation(installation::InstallationArgs),
    /// Inspect or restart the caller's Computer.
    #[command(subcommand)]
    Computer(platform::ComputerCommand),
    /// Verify the current Hub sign-in or sign in through the browser in interactive mode.
    Login(LoginArgs),
    /// Revoke the stored grant at the Hub and delete it.
    Logout,
    /// Work with native Lore repositories.
    Lore(lore_client::LoreArgs),
    /// Inspect, watch and select Factory instances.
    #[command(subcommand)]
    Factory(platform::FactoryCommand),
    #[command(flatten)]
    Hub(HubCommand),
}

#[derive(Args)]
struct ListingArgs {
    /// Print a JSON envelope containing the original items, completeness and discovery failures.
    #[arg(long)]
    coverage: bool,
}

/// The commands that act as the caller through the Hub.
#[derive(Subcommand)]
enum HubCommand {
    /// List the tools the caller sees, with their input schemas.
    Tools(ListingArgs),
    /// List the resources and resource templates the caller sees.
    Resources(ListingArgs),
    /// List the prompts the caller sees.
    Prompts(ListingArgs),
    /// List the skills the caller sees, by the address of each skill's SKILL.md.
    Skills(ListingArgs),
    /// Show one skill: its frontmatter and the manifest of its files, each read with `read`.
    Skill { uri: String },
    /// Read one resource.
    Read { uri: String },
    /// Call one tool and print its result; a Task-backed tool runs to its end.
    Call {
        tool: String,
        /// The arguments as a JSON object.
        #[arg(default_value = "{}")]
        arguments: String,
        #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..=86400))]
        timeout_seconds: u64,
    },
    /// Let a chat model work on a request with the caller's tools.
    Ask(AskArgs),
    /// Read or cancel a Task by its identifier.
    #[command(subcommand)]
    Tasks(TasksCommand),
}

/// A Task the caller reaches by its identifier, as the Hub decides.
#[derive(Subcommand)]
enum TasksCommand {
    /// Print the Task's status, its status message and, once it ended, its result or error.
    Get { task: String },
    /// Request the Task's cancellation, then print its status.
    Cancel { task: String },
}

#[derive(Args)]
struct LoginArgs {
    /// The public OAuth client the installation registers for the redirect URI.
    #[arg(long, env = "VEOVEO_CLI_CLIENT", default_value = "veoveo-hub-sdk-cli")]
    client: String,
    /// The client's registered loopback redirect; the CLI listens on its address.
    #[arg(
        long,
        env = "VEOVEO_CLI_REDIRECT_URI",
        default_value = "http://127.0.0.1:3211/callback"
    )]
    redirect_uri: Url,
    /// Print the sign-in address instead of opening a browser.
    #[arg(long)]
    no_browser: bool,
    /// Ask for new browser approval even when a stored sign-in is usable.
    #[arg(long)]
    reauthenticate: bool,
    /// How long to wait for the browser to return.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=900))]
    timeout_seconds: u64,
}

#[derive(Args)]
struct AskArgs {
    request: String,
    /// The OpenAI-compatible API's base URL.
    #[arg(
        long,
        env = "VEOVEO_CLI_MODEL_URL",
        default_value = "https://router.huggingface.co/v1"
    )]
    model_url: Url,
    #[arg(
        long,
        env = "VEOVEO_CLI_MODEL",
        default_value = "XiaomiMiMo/MiMo-V2.6-Pro-RL:novita"
    )]
    model: String,
    /// The environment variable holding the model endpoint's token.
    #[arg(long, default_value = "HF_TOKEN")]
    model_token_env: String,
    /// A dotenv file to read the token variable from when the environment lacks it.
    #[arg(long)]
    env_file: Option<PathBuf>,
    #[arg(long, default_value_t = 4096)]
    max_tokens: u32,
    #[arg(long, default_value_t = 16)]
    max_turns: usize,
    #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..=86400))]
    tool_timeout_seconds: u64,
}

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("Error: could not start the CLI runtime");
            return ExitCode::FAILURE;
        }
    };
    let status = runtime.block_on(main_async());
    // A timed-out read-only native checkout inspection may still be draining locally.
    // Native mutations run under the separately reaped worker boundary.
    runtime.shutdown_timeout(Duration::from_secs(1));
    status
}

async fn main_async() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 1 {
        let _ = Cli::command().print_help();
        println!();
        return ExitCode::SUCCESS;
    }
    let json_requested = args
        .iter()
        .take_while(|arg| arg.as_os_str() != "--")
        .any(|arg| arg.as_os_str() == "--json");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) if !error.use_stderr() => error.exit(),
        Err(error) if json_requested => {
            write_error(
                2,
                "usage_error",
                &format!("{}; see `veoveo --help`", error.kind()),
            );
            return ExitCode::from(2);
        }
        Err(error) => error.exit(),
    };
    let json_errors = cli.hub.json;
    let read_only = cli.command.read_only();
    let native_worker = matches!(&cli.command, Command::Lore(args) if args.native_command());
    let diagnostic = matches!(&cli.command, Command::Doctor { all: true, .. });
    let default_limit = if native_worker {
        3600
    } else if diagnostic {
        90
    } else {
        600
    };
    let budget =
        automation::Budget::new(cli.hub.timeout.or_else(|| {
            (!cli.hub.allows_interactive_login() || diagnostic).then_some(default_limit)
        }));
    budget
        .scope(async move {
            let result = match veoveo_hub_sdk::tls::install() {
                Ok(())
                    if budget
                        .deadline()
                        .is_some_and(|deadline| deadline <= tokio::time::Instant::now()) =>
                {
                    Err(automation::DeadlineExceeded.into())
                }
                Ok(())
                    if native_worker
                        || diagnostic
                        || matches!(&cli.command, Command::Installation(_)) =>
                {
                    execute(cli).await
                }
                Ok(()) => budget.run(execute(cli)).await,
                Err(error) => Err(error.into()),
            };
            let Err(error) = result else {
                return ExitCode::SUCCESS;
            };
            if let Some(exit) = error.downcast_ref::<CommandExit>() {
                return ExitCode::from(exit.0);
            }
            if !json_errors {
                eprintln!("Error: {error:?}");
            } else if !error.is::<ReportedError>() {
                let _ = print_json(&automation::document(&error, read_only));
            }
            ExitCode::FAILURE
        })
        .await
}

fn write_error(status: u8, code: &str, message: &str) {
    println!(
        "{}",
        serde_json::json!({"status": status, "error": {"code": code, "message": message, "retryable": false, "nextAction": "See veoveo --help and correct the arguments."}})
    );
}

async fn execute(mut cli: Cli) -> Result<()> {
    let hub = &mut cli.hub;
    hub.admits(&cli.command)?;
    let json = hub.json;
    let needs_defaults = match &cli.command {
        Command::Context(_) | Command::Completions { .. } | Command::Installation(_) => false,
        Command::Lore(args) => args.uses_context(),
        _ => true,
    };
    if needs_defaults && !matches!(&cli.command, Command::Doctor { .. }) {
        hub.apply_context()?;
    }
    match cli.command {
        Command::Context(command) => context::run(hub, command),
        Command::Completions { shell } => {
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "veoveo", &mut script);
            let script = String::from_utf8(script).context("the completion script is not UTF-8")?;
            if json {
                print_json(&serde_json::json!({"shell": shell.to_string(), "script": script}))
            } else {
                print!("{script}");
                Ok(())
            }
        }
        Command::Installation(args) => installation::run(args, json).await,
        Command::Whoami => platform::identity(hub, false).await,
        Command::Status => platform::identity(hub, true).await,
        Command::Doctor {
            all: true,
            repository,
        } => diagnostics::all(hub, repository).await,
        Command::Doctor { all: false, .. } => platform::doctor(hub).await,
        Command::Capabilities { filter, schema } => {
            platform::capabilities(hub, filter, schema).await
        }
        Command::Computer(command) => platform::computer(hub, command).await,
        Command::Login(args) => login(hub, args).await,
        Command::Logout => logout(hub).await,
        Command::Lore(args) => lore_client::run(hub, args).await,
        Command::Factory(command) => platform::factory(hub, command).await,
        Command::Hub(command) => {
            let client = hub.access()?.client().await?;
            run(&client, command, json).await
        }
    }
}

impl Command {
    fn read_only(&self) -> bool {
        match self {
            Self::Context(context::ContextCommand::List | context::ContextCommand::Show { .. })
            | Self::Whoami
            | Self::Status
            | Self::Doctor { .. }
            | Self::Capabilities { .. }
            | Self::Completions { .. }
            | Self::Computer(platform::ComputerCommand::Status)
            | Self::Factory(
                platform::FactoryCommand::List { .. }
                | platform::FactoryCommand::Status { .. }
                | platform::FactoryCommand::Wait { .. }
                | platform::FactoryCommand::Logs { .. },
            )
            | Self::Hub(
                HubCommand::Tools(_)
                | HubCommand::Resources(_)
                | HubCommand::Prompts(_)
                | HubCommand::Skills(_)
                | HubCommand::Skill { .. }
                | HubCommand::Read { .. }
                | HubCommand::Tasks(TasksCommand::Get { .. }),
            ) => true,
            Self::Lore(args) => args.read_only(),
            Self::Installation(args) => args.read_only(),
            // An arbitrary MCP tool, agent run or operator action can have side effects.
            _ => false,
        }
    }
}

impl HubArgs {
    fn apply_context(&mut self) -> Result<()> {
        if self.keys.is_some() || self.bearer_env.is_some() {
            anyhow::ensure!(
                self.context.is_none(),
                "--context cannot select a connection for --keys or --bearer-env"
            );
            return Ok(());
        }
        let path = match self.context_path() {
            Ok(path) => path,
            Err(error) if self.context.is_some() => return Err(error),
            Err(_) => return Ok(()),
        };
        if let Some((name, connection)) =
            context::ContextStore::new(path).selected(self.context.as_deref())?
        {
            self.context = Some(name);
            if self
                .hub
                .as_ref()
                .is_none_or(|hub| hub.origin() == connection.hub.origin())
            {
                self.lore_remote = self.lore_remote.take().or(connection.lore_remote);
            }
            self.hub.get_or_insert(connection.hub);
            self.profile
                .get_or_insert_with(|| connection.profile.as_str().to_owned());
        }
        Ok(())
    }

    fn profile_id(&self) -> Result<HubProfileId> {
        Ok(HubProfileId::parse(
            self.profile.as_deref().unwrap_or("local"),
        )?)
    }

    fn context_path(&self) -> Result<PathBuf> {
        Ok(Self::default_grant_directory()?.with_file_name("contexts.json"))
    }

    fn allows_interactive_login(&self) -> bool {
        self.interactive
            || (!self.non_interactive
                && !self.json
                && std::io::stdin().is_terminal()
                && std::io::stdout().is_terminal())
    }

    /// Refuses, before anything is contacted, the commands that rest on credentials of
    /// the CLI's own when a trusted runtime, such as a Computer, supplies the caller's
    /// bearer: that runtime signs the caller in, renews and revokes the credential and
    /// runs its own agent, so the CLI has no grant to store or revoke and no chat model.
    fn admits(&self, command: &Command) -> Result<()> {
        let Some(variable) = &self.bearer_env else {
            return Ok(());
        };
        let (name, reason) = match command {
            Command::Logout => ("logout", "that runtime holds and revokes the credential"),
            Command::Hub(HubCommand::Ask(_)) => (
                "ask",
                "that runtime runs its own agent and gives the CLI no chat model; use `tools` and `call`",
            ),
            _ => return Ok(()),
        };
        Err(anyhow!(
            "`{name}` does not apply here: the Hub credential comes from {variable} \
             (--bearer-env or VEOVEO_CLI_BEARER_ENV), which a trusted runtime such as a \
             Computer supplies, and {reason}"
        ))
    }

    fn access(&self) -> Result<HubAccess> {
        let authentication = match (&self.bearer_env, &self.keys) {
            (Some(variable), _) => HubAuthentication::BearerFromEnvironment {
                variable: variable.clone(),
            },
            (None, Some(keys)) => HubAuthentication::ClientCredentials {
                keys: keys.clone(),
                caller: OAuthClientId::parse(&self.caller)?,
                scope: ScopeName::parse(&self.scope)?,
            },
            (None, None) => HubAuthentication::StoredGrant {
                grants: self.grants()?,
            },
        };
        self.with(authentication)
    }

    /// Access to the personal sign-in store, independent of --keys.
    fn grant_access(&self) -> Result<(HubAccess, GrantStore)> {
        let grants = self.grants()?;
        let access = self.with(HubAuthentication::StoredGrant {
            grants: grants.clone(),
        })?;
        Ok((access, grants))
    }

    fn with(&self, authentication: HubAuthentication) -> Result<HubAccess> {
        let profile = self.profile_id()?;
        let hub = match (&self.hub, &authentication) {
            (Some(hub), _) => hub.clone(),
            (None, HubAuthentication::StoredGrant { grants }) => {
                Self::saved_origin(grants, &profile)?
            }
            (None, _) => Url::parse(DEFAULT_HUB_ORIGIN).expect("the internal Hub origin is valid"),
        };
        if matches!(&authentication, HubAuthentication::StoredGrant { .. }) {
            automation::set_login_hint(login_command(&hub, &profile));
        }
        Ok(HubAccess {
            hub,
            connect: self.connect,
            authentication,
            profile,
        })
    }

    fn saved_origin(grants: &GrantStore, profile: &HubProfileId) -> Result<Url> {
        let origins = grants.saved_origins(profile)?;
        match origins.as_slice() {
            [hub] => Ok(hub.clone()),
            [] => {
                let example =
                    Url::parse("https://veoveo.example.com").expect("the example origin is valid");
                Err(SignInRequired::new(format!(
                    "no Hub origin is configured for profile {profile}; specify your Hub with --hub. To sign in, run `{}` with your Hub's public origin",
                    login_command(&example, profile),
                )).into())
            }
            _ => {
                let mut choices: Vec<_> = origins
                    .iter()
                    .map(|hub| hub.origin().ascii_serialization())
                    .collect();
                choices.sort_unstable();
                Err(anyhow!(
                    "multiple Hub origins are saved for profile {profile}: {}; choose one with --hub or VEOVEO_CLI_HUB",
                    choices.join(", ")
                ))
            }
        }
    }

    fn default_grant_directory() -> Result<PathBuf> {
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
        let xdg = std::env::var_os("XDG_CONFIG_HOME");
        #[cfg(windows)]
        let xdg = xdg.or_else(|| {
            if std::env::var_os("HOME").is_none() {
                std::env::var_os("LOCALAPPDATA")
            } else {
                None
            }
        });
        GrantStore::default_directory(xdg, home)
    }

    fn grants(&self) -> Result<GrantStore> {
        let directory = self
            .grants
            .clone()
            .map_or_else(Self::default_grant_directory, Ok)?;
        Ok(GrantStore::new(directory))
    }
}

async fn login(hub: &HubArgs, args: LoginArgs) -> Result<()> {
    let managed = hub.bearer_env.is_some();
    let interactive = hub.allows_interactive_login();
    let (access, grants) = if managed {
        (hub.access()?, None)
    } else {
        let (access, grants) = hub.grant_access()?;
        (access, Some(grants))
    };
    let origin = access.hub.origin().ascii_serialization();
    if args.reauthenticate && (!interactive || managed) {
        return Err(SignInRequired::new(if managed {
            format!(
                "the runtime manages the Hub sign-in at {origin}; use `veoveo login` to verify it"
            )
        } else {
            format!(
                "fresh approval for {origin} requires human input; run `{} --reauthenticate`",
                login_command(&access.hub, &access.profile)
            )
        })
        .into());
    }
    if !args.reauthenticate {
        let check = tokio::time::timeout(SIGN_IN_CHECK_TIMEOUT, async {
            access.client().await?.tools().await?;
            Ok::<_, anyhow::Error>(())
        })
        .await;
        match check {
            Ok(Ok(())) => {
                if hub.json {
                    return print_json(
                        &serde_json::json!({"status": 0, "managed": managed, "profile": access.profile, "hub": access.hub}),
                    );
                }
                let kind = if managed { " (managed)" } else { "" };
                println!(
                    "Already signed in to {} for {}{kind}",
                    origin, access.profile
                );
                return Ok(());
            }
            Ok(Err(error)) if managed => {
                return Err(error.context(format!("verify the runtime's Hub sign-in at {origin}")));
            }
            Ok(Err(error))
                if !error.is::<SignInUnavailable>()
                    && !error
                        .downcast_ref::<CallError>()
                        .is_some_and(automation::stored_sign_in_refused) =>
            {
                return Err(error);
            }
            Ok(Err(error)) if !interactive => return Err(error),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("timed out verifying the Hub sign-in at {origin}"));
            }
            Ok(Err(_)) => {}
        }
    }

    let grants = grants.expect("interactive sign-in uses a personal grant store");
    let request = SignIn {
        client: OAuthClientId::parse(&args.client)?,
        redirect_uri: args.redirect_uri,
        scope: ScopeName::parse(&hub.scope)?,
        timeout: Duration::from_secs(args.timeout_seconds),
    };
    let signed_in = tokio::time::timeout(
        request.timeout,
        sign_in::sign_in(&access, &grants, &request, |address| {
            if args.no_browser || !open_browser(address) {
                eprintln!("Open this address in a browser to sign in:\n\n  {address}\n");
            } else {
                eprintln!(
                    "Signing in through the browser. If no window opened, open:\n\n  {address}\n"
                );
            }
        }),
    )
    .await
    .context("timed out signing in to the Hub")??;
    if hub.json {
        return print_json(
            &serde_json::json!({"status": 0, "managed": false, "profile": access.profile, "hub": origin}),
        );
    }
    println!(
        "Signed in to {origin} profile {} as client {}. The grant is in {}.",
        access.profile,
        request.client,
        signed_in.path.display()
    );
    match signed_in.refresh_token_expires_at {
        Some(expiry) => println!(
            "Its access token renews until {}.",
            expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
        None => println!(
            "The Hub issued no refresh token; the sign-in ends at {}.",
            signed_in
                .access_token_expires_at
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
    }
    Ok(())
}

#[derive(Debug)]
struct SignInRequired(String);

impl SignInRequired {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl std::fmt::Display for SignInRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for SignInRequired {}

#[derive(Debug)]
struct ReportedError(String);

impl std::fmt::Display for ReportedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ReportedError {}

#[derive(Debug)]
struct CommandExit(u8);

impl std::fmt::Display for CommandExit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "command exited with status {}", self.0)
    }
}

impl std::error::Error for CommandExit {}

/// Opens `address` in the person's browser through the platform's opener. The address
/// carries the PKCE challenge and state, never a token.
fn open_browser(address: &Url) -> bool {
    open::that_detached(address.as_str()).is_ok()
}

fn check_http_origin(url: &Url) -> Result<()> {
    let loopback = match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    anyhow::ensure!(
        url.has_host()
            && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "use an HTTPS OAuth issuer URL without credentials, a query or a fragment"
    );
    Ok(())
}

async fn logout(hub: &HubArgs) -> Result<()> {
    let (access, grants) = hub.grant_access()?;
    let origin = access.hub.origin().ascii_serialization();
    match tokio::time::timeout(SIGN_IN_CHECK_TIMEOUT, sign_in::sign_out(&access, &grants))
        .await
        .context("timed out signing out of the Hub")??
    {
        SignedOut::NotSignedIn => {
            if hub.json {
                return print_json(&serde_json::json!({"status": 0, "removed": false}));
            }
            println!(
                "There is no sign-in to {origin} for profile {}.",
                access.profile
            );
        }
        SignedOut::Deleted { path, revocation } => {
            if hub.json {
                let revocation = match revocation {
                    Revocation::Revoked => "revoked",
                    Revocation::Unavailable => "unavailable",
                    Revocation::Failed(_) => "failed",
                };
                return print_json(
                    &serde_json::json!({"status": 0, "removed": true, "revocation": revocation}),
                );
            }
            println!(
                "Signed out of {origin} profile {}: deleted {}.",
                access.profile,
                path.display()
            );
            match revocation {
                Revocation::Revoked => println!("The Hub revoked the grant."),
                Revocation::Unavailable => {}
                Revocation::Failed(reason) => eprintln!(
                    "The Hub did not confirm the revocation ({reason}); the deleted refresh token stays valid until it expires."
                ),
            }
        }
    }
    Ok(())
}

async fn run(client: &HubClient, command: HubCommand, json: bool) -> Result<()> {
    match command {
        HubCommand::Tools(args) => {
            let listing = client.tools().await?;
            if args.coverage {
                return print_json(&covered(listing.items, listing.discovery));
            }
            let tools = listed(listing);
            if json {
                return print_json(&tools);
            }
            for tool in tools {
                println!(
                    "{}\n  {}",
                    tool.name,
                    tool.description.as_deref().unwrap_or("")
                );
                if let Some(annotations) = &tool.annotations {
                    println!("  annotations: {}", serde_json::to_string(annotations)?);
                }
                println!("  input: {}", Value::Object((*tool.input_schema).clone()));
            }
            Ok(())
        }
        HubCommand::Resources(args) => {
            let resources = client.resources().await?;
            let templates = client.resource_templates().await?;
            if args.coverage {
                let mut discovery = resources.discovery;
                discovery.merge(templates.discovery);
                let items =
                    serde_json::json!({"resources":resources.items,"templates":templates.items});
                return print_json(&covered(items, discovery));
            }
            let resources = listed(resources);
            let templates = listed(templates);
            if json {
                return print_json(
                    &serde_json::json!({ "resources": resources, "templates": templates }),
                );
            }
            for resource in resources {
                println!(
                    "{} — {}",
                    resource.uri,
                    resource.description.as_deref().unwrap_or("")
                );
            }
            for template in templates {
                println!(
                    "{} — {}",
                    template.uri_template,
                    template.description.as_deref().unwrap_or("")
                );
            }
            Ok(())
        }
        HubCommand::Prompts(args) => {
            let listing = client.prompts().await?;
            if args.coverage {
                return print_json(&covered(listing.items, listing.discovery));
            }
            let prompts = listed(listing);
            if json {
                return print_json(&prompts);
            }
            for prompt in prompts {
                println!(
                    "{} — {}",
                    prompt.name,
                    prompt.description.as_deref().unwrap_or("")
                );
            }
            Ok(())
        }
        HubCommand::Skills(args) => {
            let listing = client.skills_listing().await?;
            if args.coverage {
                return print_json(&covered(listing.items, listing.discovery));
            }
            let skills = listed(listing);
            if json {
                return print_json(&skills);
            }
            for skill in skills {
                println!("{} — {}", skill.uri, skill.frontmatter.description);
            }
            Ok(())
        }
        HubCommand::Skill { uri } => print_json(&client.skill(&SkillUri::parse(&uri)?).await?),
        HubCommand::Read { uri } => {
            print_json(&client.read_resource(&ResourceUri::new(uri)?).await?)
        }
        HubCommand::Call {
            tool,
            arguments,
            timeout_seconds,
        } => {
            let arguments: JsonObject =
                serde_json::from_str(&arguments).context("the arguments must be a JSON object")?;
            let result = client
                .call_tool(HubToolName::parse(tool.as_str())?, arguments)
                .on_task(automation::record_task)
                .timeout(Duration::from_secs(timeout_seconds))
                .await?;
            let mut value = agent::result_value(&result);
            // The result's `_meta`, such as the Task a write started for its caller,
            // which `tasks get` follows.
            if let Some(meta) = &result.meta {
                value["_meta"] = serde_json::to_value(meta)?;
            }
            if let Some(task) = agent::related_task_id(&result) {
                automation::record_task(task);
            }
            let tasks = automation::observed_tasks();
            if json && !tasks.is_empty() {
                value["taskIds"] = serde_json::json!(tasks);
            }
            if result.is_error == Some(true) {
                if json {
                    value["status"] = serde_json::json!(1);
                    value["error"] = serde_json::json!({"code": "tool_error", "message": "the tool returned an error result", "retryable": false, "nextAction": "Inspect the tool result and operation state before retrying."});
                }
                print_json(&value)?;
                return Err(ReportedError(format!("`{tool}` returned an error result")).into());
            }
            print_json(&value)
        }
        HubCommand::Ask(args) => ask(client, args, json).await,
        HubCommand::Tasks(command) => tasks(client, command, json).await,
    }
}

/// Reads, or cancels and then reads, one Task; a refused identifier fails the command
/// after printing the Hub's JSON-RPC error.
async fn tasks(client: &HubClient, command: TasksCommand, json: bool) -> Result<()> {
    let (task, cancel) = match command {
        TasksCommand::Get { task } => (task, false),
        TasksCommand::Cancel { task } => (task, true),
    };
    let answer = async {
        if cancel {
            client.cancel_task(&task).await?;
        }
        client.get_task(&task).await
    }
    .await;
    match answer {
        Ok(status) if json => print_json(&status),
        Ok(status) => {
            let status = serde_json::to_value(&status)?;
            println!(
                "{} {}",
                task,
                status["status"].as_str().unwrap_or("unknown")
            );
            if let Some(message) = status["statusMessage"].as_str() {
                println!("  {message}");
            }
            for ended in ["result", "error"] {
                if let Some(value) = status.get(ended) {
                    println!("  {ended}: {value}");
                }
            }
            Ok(())
        }
        Err(CallError::Rejected { code, message }) => {
            let error =
                format!("the Hub refused Task `{task}` with JSON-RPC error {code}: {message}");
            if json {
                print_json(&serde_json::json!({
                    "refused": { "code": code, "message": "the Hub refused this Task" },
                    "status": 1,
                    "error": {"code": "task_refused", "message": "the Hub refused this Task", "retryable": false, "nextAction": "Check the Task identifier, selected profile and caller permissions."},
                    "taskId": task
                }))?;
                return Err(ReportedError(error).into());
            }
            Err(anyhow!(error))
        }
        Err(error) => Err(error.into()),
    }
}

/// A listing's items, after telling the reader which servers it misses.
#[derive(serde::Serialize)]
struct Covered<T> {
    items: T,
    complete: bool,
    discovery: HubDiscovery,
}

fn covered<T>(items: T, discovery: HubDiscovery) -> Covered<T> {
    Covered {
        items,
        complete: discovery.is_empty(),
        discovery,
    }
}

fn listed<T>(listing: CatalogListing<T>) -> Vec<T> {
    for failure in &listing.discovery.failures {
        eprintln!(
            "the Hub could not list the {:?} of `{}`: {:?}",
            failure.surface, failure.server, failure.code
        );
    }
    listing.items
}

async fn ask(client: &HubClient, args: AskArgs, json: bool) -> Result<()> {
    let token = model_token(&args.model_token_env, args.env_file.as_deref())?;
    let mut base = args.model_url.clone();
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    let model = ChatModel {
        base,
        model: args.model.clone(),
        token,
        max_tokens: args.max_tokens,
        http: reqwest::Client::builder().user_agent(USER_AGENT).build()?,
    };
    let limits = Limits {
        max_turns: args.max_turns,
        tool_deadline: Duration::from_secs(args.tool_timeout_seconds),
    };
    let transcript = agent::ask_with_tasks(
        client,
        &model,
        &args.request,
        limits,
        |step: &Step| {
            if !step.is_error {
                automation::record_completed_call();
            }
            if !json {
                println!("→ {} {}", step.tool, step.arguments);
                let marker = if step.is_error { "✗" } else { "←" };
                let result = step.result.to_string();
                let shown: String = result.chars().take(1_200).collect();
                let more = if result.chars().count() > 1_200 {
                    " …"
                } else {
                    ""
                };
                println!("{marker} {shown}{more}");
            }
        },
        automation::record_task,
    )
    .await?;
    if json {
        let mut value = serde_json::to_value(&transcript)?;
        let tasks = automation::observed_tasks();
        if !tasks.is_empty() {
            value["taskIds"] = serde_json::json!(tasks);
        }
        return print_json(&value);
    }
    match transcript.stop {
        Stop::Answered => println!(
            "\n{}",
            transcript.answer.as_deref().unwrap_or("(no answer)")
        ),
        Stop::TurnLimit => println!("\nstopped after {} turns without an answer", args.max_turns),
        Stop::Length => println!("\nthe model ran out of output tokens; raise --max-tokens"),
    }
    Ok(())
}

/// The model endpoint's token, from the environment or else from `env_file`.
fn model_token(variable: &str, env_file: Option<&std::path::Path>) -> Result<String> {
    if let Ok(token) = std::env::var(variable)
        && !token.is_empty()
    {
        return Ok(token);
    }
    let path = env_file
        .with_context(|| format!("set {variable} or name a file holding it with --env-file"))?;
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{variable}=")))
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{} holds no {variable}", path.display()))
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adding_a_link_requires_an_exact_target_and_is_a_native_write() {
        let repo = "ab".repeat(16);
        let rev = "cd".repeat(32);
        let parse = |id: &str, pin: &[&str]| {
            Cli::try_parse_from(
                ["veoveo", "lore", "link", "add", "mount", id, "/"]
                    .into_iter()
                    .chain(pin.iter().copied()),
            )
        };
        for pin in [&[][..], &["--pin", "main"], &["--pin", "abcdef"]] {
            assert!(parse(&repo, pin).is_err());
        }
        let pin = ["--pin", rev.as_str()];
        assert!(parse("https://elsewhere.test/target", &pin).is_err());
        let cli = parse(&repo, &pin).unwrap();
        assert!(!cli.command.read_only());
        let Command::Lore(args) = cli.command else {
            panic!()
        };
        assert!(args.native_command() && args.uses_context());
    }

    #[test]
    fn observing_an_existing_push_is_retryable_but_publishing_is_not() {
        let revision = "ab".repeat(32);
        let wait = Cli::try_parse_from([
            "veoveo",
            "factory",
            "wait",
            "repo",
            "branch",
            "--revision",
            &revision,
            "--link",
            "lab",
            "--linked-revision",
            &revision,
        ])
        .unwrap();
        let push = Cli::try_parse_from(["veoveo", "lore", "push", "--wait"]).unwrap();
        let timeout = anyhow::Error::new(automation::DeadlineExceeded);
        assert_eq!(
            automation::error_value(&timeout, wait.command.read_only())["retryable"],
            true
        );
        assert_eq!(
            automation::error_value(&timeout, push.command.read_only())["retryable"],
            false
        );
    }

    #[test]
    fn coverage_keeps_items_distinct_from_completeness() {
        let partial: HubDiscovery = serde_json::from_value(serde_json::json!({
            "failures": [{"server":"lab","surface":"tools","code":"discovery_pending"}]
        }))
        .unwrap();
        let report = serde_json::to_value(covered(["healthy"], partial)).unwrap();
        assert_eq!(report["items"][0], "healthy");
        assert_eq!(report["complete"], false);
        assert_eq!(report["discovery"]["failures"][0]["server"], "lab");
        assert!(covered(Vec::<String>::new(), HubDiscovery::default()).complete);
        for command in ["tools", "resources", "skills", "prompts"] {
            assert!(Cli::try_parse_from(["veoveo", "--json", command, "--coverage"]).is_ok());
        }
    }

    #[test]
    fn command_graph_and_diff_options_are_unambiguous() {
        Cli::command().debug_assert();
        let cli = Cli::try_parse_from(["veoveo", "--context", "work", "lore", "diff", "-U", "2"])
            .unwrap();
        assert_eq!(cli.hub.context.as_deref(), Some("work"));
    }

    #[test]
    fn environment_bearer_needs_no_key_or_client_credentials_inputs() {
        let cli = Cli::try_parse_from([
            "veoveo-hub-sdk-cli",
            "--bearer-env",
            "HUB_TOKEN",
            "--caller",
            "",
            "--scope",
            "",
            "tools",
        ])
        .unwrap();
        assert!(matches!(cli.hub.access().unwrap().authentication,
            HubAuthentication::BearerFromEnvironment { variable } if variable == "HUB_TOKEN"));
    }

    #[test]
    fn key_and_environment_modes_are_exclusive() {
        assert!(
            Cli::try_parse_from([
                "veoveo-hub-sdk-cli",
                "--bearer-env",
                "HUB_TOKEN",
                "--keys",
                "/keys",
                "tools",
            ])
            .is_err()
        );
    }

    #[test]
    fn without_keys_or_an_environment_bearer_commands_use_the_stored_grant() {
        let cli = Cli::try_parse_from([
            "veoveo-hub-sdk-cli",
            "--hub",
            "https://veoveo.example.com",
            "--grants",
            "/grants",
            "tools",
        ])
        .unwrap();
        assert!(matches!(cli.hub.access().unwrap().authentication,
            HubAuthentication::StoredGrant { grants } if grants.directory() == std::path::Path::new("/grants")));
        let cli = Cli::try_parse_from([
            "veoveo-hub-sdk-cli",
            "--grants",
            "/grants",
            "--keys",
            "/keys",
            "tools",
        ])
        .unwrap();
        assert!(matches!(
            cli.hub.access().unwrap().authentication,
            HubAuthentication::ClientCredentials { .. }
        ));
    }

    #[test]
    fn a_runtime_bearer_refuses_the_commands_that_need_the_clis_own_credentials() {
        for command in [&["logout"][..], &["ask", "What time is it?"]] {
            let cli = Cli::try_parse_from(
                [
                    "veoveo-hub-sdk-cli",
                    "--bearer-env",
                    "COMPUTER_HUB_REFERENCE",
                ]
                .iter()
                .chain(command),
            )
            .unwrap();
            let error = cli.hub.admits(&cli.command).unwrap_err().to_string();
            assert!(
                error.starts_with(&format!("`{}` does not apply here", command[0]))
                    && error.contains("COMPUTER_HUB_REFERENCE"),
                "{error}"
            );
        }
        for command in [
            &["tools"][..],
            &["login"],
            &["call", "console__computer"],
            &["read", "x://y"],
            &["skills"],
            &["skill", "skill://console/watch/SKILL.md"],
        ] {
            let cli = Cli::try_parse_from(
                [
                    "veoveo-hub-sdk-cli",
                    "--bearer-env",
                    "COMPUTER_HUB_REFERENCE",
                ]
                .iter()
                .chain(command),
            )
            .unwrap();
            cli.hub.admits(&cli.command).unwrap();
        }
        let cli =
            Cli::try_parse_from(["veoveo-hub-sdk-cli", "--grants", "/grants", "login"]).unwrap();
        cli.hub.admits(&cli.command).unwrap();
    }

    #[test]
    fn the_profile_names_the_mcp_endpoint() {
        let cli = Cli::try_parse_from([
            "veoveo-hub-sdk-cli",
            "--hub",
            "https://veoveo.example.com",
            "--bearer-env",
            "COMPUTER_HUB_REFERENCE",
            "--profile",
            "computer",
            "tools",
        ])
        .unwrap();
        assert_eq!(
            cli.hub.access().unwrap().endpoint().unwrap().as_str(),
            "https://veoveo.example.com/mcp/computer"
        );
    }

    #[test]
    fn login_defaults_to_the_registered_loopback_client() {
        let cli = Cli::try_parse_from(["veoveo-hub-sdk-cli", "login"]).unwrap();
        let Command::Login(args) = cli.command else {
            panic!("login parses as login");
        };
        assert_eq!(args.client, "veoveo-hub-sdk-cli");
        assert_eq!(args.redirect_uri.as_str(), "http://127.0.0.1:3211/callback");
    }
}
