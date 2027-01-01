use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use veoveo_hub_sdk::{client::HubClient, hub::HubToolName};

use crate::{CommandExit, HubArgs, SIGN_IN_CHECK_TIMEOUT, automation, lore_client, print_json};

#[derive(Subcommand)]
pub enum ComputerCommand {
    /// Show the caller's Computer, including any newly installed update.
    Status,
    /// Request a restart of the caller's Computer.
    Restart,
}

pub async fn computer(hub: &HubArgs, command: ComputerCommand) -> Result<()> {
    let access = hub.access()?;
    let client = access.client().await?;
    let arguments = match command {
        ComputerCommand::Status => json!({}),
        ComputerCommand::Restart => json!({"restart": true}),
    };
    let result = tool(&client, "console__computer", arguments)
        .await
        .with_context(|| {
            format!(
                "No Computer status returned through profile `{}`. The tool requires the installation's Computer profile. Check your Computer at {}/computer/status before retrying.",
                access.profile, access.hub.origin().ascii_serialization()
            )
        })?;
    if hub.json {
        return print_json(&result);
    }
    println!(
        "Computer {}  {}",
        result["computer"].as_str().unwrap_or(""),
        result["sandbox"].as_str().unwrap_or("unknown")
    );
    if let Some(version) = result["version"]["version"].as_str() {
        println!("Version {version}");
    }
    if result["updateAvailable"] == true
        && let Some(current) = result["current"]["version"].as_str()
    {
        println!("Update available {current}");
    }
    for field in ["restart", "updated", "failure"] {
        if !result[field].is_null() {
            println!("{field}  {}", result[field]);
        }
    }
    for field in ["blocked", "currentUnavailable"] {
        if let Some(reason) = result[field].as_str() {
            println!("{reason}");
        }
    }
    if let Some(note) = result["whatsNew"]["note"].as_str() {
        println!("{note}");
    }
    Ok(())
}

pub async fn identity(hub: &HubArgs, status: bool) -> Result<()> {
    let access = hub.access()?;
    let client = access.client().await?;
    let factory = tool(&client, "console__factory", json!({"scope": "own"})).await?;
    let caller = factory["caller"]
        .as_str()
        .filter(|caller| !caller.is_empty())
        .context("Console's Factory inventory names no caller")?;
    let origin = access.hub.origin().ascii_serialization();
    let mut result =
        json!({"caller": caller, "hub": origin, "profile": access.profile, "context": hub.context});
    if status {
        result["factory"] = json!({
            "repositories": factory["repositories"].as_array().map_or(0, Vec::len),
            "baseBranch": factory["baseBranch"],
            "routes": factory["routes"],
        });
    }
    if hub.json {
        return print_json(&result);
    }
    println!("{caller}  {origin}  {}", access.profile);
    if status {
        println!(
            "Factory repositories  {}",
            result["factory"]["repositories"]
        );
        for route in factory["routes"].as_array().into_iter().flatten() {
            println!(
                "{}  {}",
                route["server"].as_str().unwrap_or(""),
                route["unavailable"]
                    .as_str()
                    .or(route["branch"].as_str())
                    .unwrap_or("installed")
            );
        }
    }
    Ok(())
}

pub async fn doctor(hub: &mut HubArgs) -> Result<()> {
    let mut result = json!({"status": 0, "checks": {
        "credentialSource": if hub.bearer_env.is_some() { "runtime" } else if hub.keys.is_some() { "caller_key" } else { "stored_grant" },
        "interactive": hub.allows_interactive_login(),
    }});
    let check = tokio::time::timeout(SIGN_IN_CHECK_TIMEOUT, async {
        hub.apply_context()?;
        result["checks"]["context"] = json!(hub.context);
        let access = hub.access()?;
        result["checks"]["hub"] = json!(access.hub.origin().ascii_serialization());
        result["checks"]["profile"] = json!(access.profile);
        let listing = access.client().await?.tools().await?;
        result["checks"]["mcp"] =
            crate::diagnostics::discovery_detail(listing.items.len(), &listing.discovery);
        Ok::<_, anyhow::Error>(!listing.discovery.failures.is_empty())
    })
    .await
    .context("timed out checking the Hub's MCP capabilities")
    .and_then(|check| check);
    let partial = matches!(check, Ok(true));
    if let Err(error) = &check {
        result["status"] = json!(1);
        result["error"] = automation::error_value(error, true);
    } else if partial {
        result["status"] = json!(1);
        result["error"] = json!({"code":"provider_discovery_failed", "message":"Some providers could not list tools.", "retryable":true, "nextAction":"Check the affected providers in veoveo factory list or veoveo installation doctor."});
    }
    if hub.json {
        print_json(&result)?;
    } else if let Some(checks) = result["checks"].as_object() {
        for (name, detail) in checks {
            println!("{name}  {detail}");
        }
        if let Err(error) = &check {
            eprintln!("{error}");
        }
    }
    if partial || check.is_err() {
        return Err(CommandExit(1).into());
    }
    Ok(())
}

pub async fn capabilities(hub: &HubArgs, filter: Option<String>, schema: bool) -> Result<()> {
    let client = hub.access()?.client().await?;
    let tools = crate::listed(client.tools().await?);
    if schema {
        let tool = tools
            .iter()
            .find(|tool| Some(tool.name.as_ref()) == filter.as_deref())
            .context("there is no visible tool with that exact name")?;
        return print_json(tool.input_schema.as_ref());
    }
    let filter = filter.map(|filter| filter.to_lowercase());
    let capabilities: Vec<_> = tools
        .iter()
        .filter_map(|tool| {
            let name = tool.name.as_ref();
            let description = tool.description.as_deref().unwrap_or("");
            filter
                .as_ref()
                .is_none_or(|filter| {
                    name.to_lowercase().contains(filter)
                        || description.to_lowercase().contains(filter)
                })
                .then_some((name, description))
        })
        .collect();
    if hub.json {
        let result: Vec<_> = capabilities
            .iter()
            .map(|(name, description)| json!({"name": name, "description": description}))
            .collect();
        return print_json(&result);
    }
    for (name, description) in capabilities {
        println!("{name}  {description}");
    }
    Ok(())
}

pub(crate) fn revision_id(value: &str) -> Result<String, String> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err("expected a full 64-digit Lore revision".into())
    }
}

#[derive(clap::Args, Clone, Default)]
pub struct RunnerExpectation {
    /// Wait for this exact runner of the program branch.
    #[arg(long, requires="linked_revision", value_parser=|value: &str| veoveo_hub_sdk::hub::LinkName::parse(value))]
    link: Option<veoveo_hub_sdk::hub::LinkName>,
    /// Full content revision that must serve together with the program.
    #[arg(long, requires="link", value_parser=revision_id)]
    linked_revision: Option<String>,
}

impl RunnerExpectation {
    pub fn selected(&self) -> bool {
        self.link.is_some()
    }

    fn matches(&self, status: &Value) -> bool {
        match (&self.link, &self.linked_revision) {
            (None, None) => status["runner"].is_null(),
            (Some(link), Some(revision)) => {
                status["runner"]["link"] == link.as_str()
                    && status["runner"]["servingLinkedRevision"] == revision.as_str()
            }
            _ => false,
        }
    }
}

#[derive(Subcommand)]
pub enum FactoryCommand {
    /// List the Factory instances your grants reach.
    List {
        /// Include the whole tenant. Requires the administrator role.
        #[arg(long)]
        tenant: bool,
    },
    /// Show a branch instance and the state of its build.
    Status {
        /// The Lore repository's ID.
        repository: Option<String>,
        branch: Option<String>,
        #[arg(long)]
        link: Option<String>,
        /// Seconds to wait for the revision to serve or fail.
        #[arg(long, value_parser = clap::value_parser!(u32).range(..=60))]
        wait: Option<u32>,
    },
    /// Observe a previously pushed program revision without publishing anything.
    Wait {
        repository: String,
        branch: String,
        /// Full program revision acknowledged by Lore.
        #[arg(long, value_parser=revision_id)]
        revision: String,
        #[command(flatten)]
        runner: RunnerExpectation,
        /// Seconds to wait for the selected deployment.
        #[arg(long, default_value_t=120, value_parser=clap::value_parser!(u64).range(1..=900))]
        seconds: u64,
    },
    /// Read a branch instance's recent output.
    Logs {
        /// The Lore repository's ID.
        repository: Option<String>,
        branch: Option<String>,
        #[arg(long)]
        link: Option<String>,
        /// Only return lines since this RFC 3339 timestamp.
        #[arg(long)]
        since: Option<DateTime<Utc>>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: Option<u32>,
    },
    /// Watch a repository so the Factory builds its served branches.
    Watch {
        /// The Lore repository's ID.
        repository: Option<String>,
    },
    /// Select the branch that serves a tool provider. Omit it to restore the base branch.
    Select {
        server: String,
        branch: Option<String>,
        /// Select the current branch of the native Lore working tree.
        #[arg(long, conflicts_with = "branch")]
        current: bool,
    },
}

#[derive(Clone, Copy, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ShareAccess {
    Reader,
    Member,
    Owner,
    None,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Repository {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Repositories {
    #[serde(default)]
    pub repositories: Vec<Repository>,
}

pub async fn repositories(hub: &HubArgs) -> Result<Repositories> {
    let access = hub.access()?;
    let client = access.client().await?;
    if hub.bearer_env.is_some() {
        use veoveo_hub_sdk::client::catalog::{MAX_ITEMS, MAX_PAGES};
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct DirectoryPage {
            #[serde(default)]
            repositories: Vec<Repository>,
            next_cursor: Option<String>,
        }
        let mut repositories = Vec::new();
        let mut asked = json!({});
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let page: DirectoryPage =
                serde_json::from_value(tool(&client, "repo__list_files", asked).await?)
                    .context("read the Repo service's repository listing")?;
            if page.repositories.len() > MAX_ITEMS - repositories.len() {
                bail!("Repo exceeded the {MAX_ITEMS} repository limit.");
            }
            repositories.extend(page.repositories);
            let Some(cursor) = page.next_cursor else {
                return Ok(Repositories { repositories });
            };
            if !seen.insert(cursor.clone()) {
                bail!("Repo repeated a repository listing cursor. Restart the listing.");
            }
            if seen.len() >= MAX_PAGES {
                bail!("Repo exceeded the {MAX_PAGES} page limit.");
            }
            asked = json!({"cursor":cursor});
        }
    }

    let mut url = access.hub.clone();
    url.set_path("/lore/repositories");
    url.set_query(None);
    url.set_fragment(None);
    let bearer = client.hub_bearer().await?;
    let response = access
        .oauth_http()?
        .get(url)
        .bearer_auth(bearer.expose())
        .timeout(Duration::from_secs(60))
        .send()
        .await
        .context("request the Hub repository catalog")?;
    if !response.status().is_success() {
        bail!(
            "the Hub repository catalog returned HTTP {}",
            response.status()
        );
    }
    response
        .json()
        .await
        .context("read the Hub repository catalog")
}

impl Repositories {
    pub fn resolve(&self, target: &str) -> Result<&Repository> {
        if let Some(repository) = self.repositories.iter().find(|repo| repo.id == target) {
            return Ok(repository);
        }
        let mut names = self.repositories.iter().filter(|repo| repo.name == target);
        let repository = names.next().with_context(|| {
            format!("no readable repository named {target:?}; see `veoveo lore repositories`")
        })?;
        if names.next().is_some() {
            bail!("more than one readable repository is named {target:?}; use its ID");
        }
        Ok(repository)
    }
}

pub async fn create_repository(hub: &HubArgs, name: String, id: Option<String>) -> Result<()> {
    let client = hub.access()?.client().await?;
    let result = tool(
        &client,
        "console__create_repository",
        json!({ "name": name, "id": id }),
    )
    .await?;
    print_json(&result)
}

pub async fn share_repository(
    hub: &HubArgs,
    repository: String,
    person: Option<String>,
    group: Option<String>,
    access: ShareAccess,
) -> Result<()> {
    let client = hub.access()?.client().await?;
    let result = tool(
        &client,
        "console__share_repository",
        json!({
            "repository": repository, "person": person, "group": group, "access": access
        }),
    )
    .await?;
    print_json(&result)
}

pub async fn factory(hub: &HubArgs, command: FactoryCommand) -> Result<()> {
    let (name, arguments) = match command {
        FactoryCommand::List { tenant } => (
            "console__factory",
            json!({"scope": if tenant { "tenant" } else { "own" }}),
        ),
        FactoryCommand::Wait {
            repository,
            branch,
            revision,
            runner,
            seconds,
        } => {
            let receipt = lore_client::PushReceipt {
                repository: repository_id(hub, repository).await?,
                branch,
                revision,
            };
            let client = hub.access()?.client().await?;
            let timeout = automation::Budget::current().remaining(Duration::from_secs(seconds));
            let status = wait_for_revision(&client, &receipt, &runner, timeout).await?;
            return print_json(&status);
        }
        FactoryCommand::Status {
            repository,
            branch,
            link,
            wait,
        } => {
            let (repository, branch) = branch_target(hub, repository, branch).await?;
            (
                "console__status",
                json!({"repository": repository, "branch": branch, "link": link, "wait": wait}),
            )
        }
        FactoryCommand::Logs {
            repository,
            branch,
            link,
            since,
            limit,
        } => {
            let (repository, branch) = branch_target(hub, repository, branch).await?;
            (
                "console__logs",
                json!({"repository": repository, "branch": branch, "link": link, "since": since, "limit": limit}),
            )
        }
        FactoryCommand::Watch { repository } => {
            let repository = match repository {
                Some(repository) => repository_id(hub, repository).await?,
                None => current_checkout(hub).await?.repository,
            };
            ("console__watch", json!({"repository": repository}))
        }
        FactoryCommand::Select {
            server,
            branch,
            current,
        } => {
            let branch = if current {
                Some(current_checkout(hub).await?.branch)
            } else {
                branch
            };
            (
                "console__select",
                json!({"server": server, "branch": branch}),
            )
        }
    };
    let client = hub.access()?.client().await?;
    let result = tool(&client, name, arguments).await?;
    if name == "console__factory" && !hub.json {
        print_factory(&result)?;
        Ok(())
    } else if name == "console__logs" && !hub.json {
        #[derive(Deserialize)]
        struct Logs {
            lines: Vec<LogLine>,
            truncated: bool,
        }

        #[derive(Deserialize)]
        struct LogLine {
            time: DateTime<Utc>,
            source: String,
            text: String,
        }

        let logs: Logs = serde_json::from_value(result).context("read Factory logs")?;
        if logs.truncated {
            eprintln!("Earlier lines were omitted");
        }
        for line in logs.lines {
            println!("{} {} {}", line.time.to_rfc3339(), line.source, line.text);
        }
        Ok(())
    } else {
        print_json(&result)
    }
}

async fn repository_id(hub: &HubArgs, name: String) -> Result<String> {
    if name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(name);
    }
    Ok(repositories(hub).await?.resolve(&name)?.id.clone())
}

async fn current_checkout(hub: &HubArgs) -> Result<lore_client::Checkout> {
    lore_client::checkout(hub).await?.context(
        "run from a native Lore working tree or provide the repository and branch explicitly",
    )
}

async fn branch_target(
    hub: &HubArgs,
    repository: Option<String>,
    branch: Option<String>,
) -> Result<(String, String)> {
    match (repository, branch) {
        (Some(repository), Some(branch)) => Ok((repository_id(hub, repository).await?, branch)),
        (repository, branch) => {
            let checkout = current_checkout(hub).await?;
            let repository = match repository {
                Some(repository) => Some(repository_id(hub, repository).await?),
                None => None,
            };
            anyhow::ensure!(
                repository
                    .as_ref()
                    .is_none_or(|id| id.eq_ignore_ascii_case(&checkout.repository)),
                "provide the branch for a repository other than this working tree's repository"
            );
            Ok((
                repository.unwrap_or(checkout.repository),
                branch.unwrap_or(checkout.branch),
            ))
        }
    }
}

pub async fn repository_access(hub: &HubArgs, target: String) -> Result<()> {
    let repository = repository_id(hub, target).await?;
    let client = hub.access()?.client().await?;
    let result = tool(
        &client,
        "console__repository_access",
        json!({"repository": repository}),
    )
    .await?;
    print_json(&result)
}

pub async fn activity(
    hub: &HubArgs,
    repository: Option<String>,
    branch: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
) -> Result<()> {
    let repository = match repository {
        Some(repository) => Some(repository_id(hub, repository).await?),
        None => None,
    };
    let client = hub.access()?.client().await?;
    let result = tool(
        &client,
        "repo__activity",
        json!({"repository": repository, "branch": branch, "cursor": cursor, "limit": limit}),
    )
    .await?;
    if hub.json {
        return print_json(&result);
    }
    let pushes = result["pushes"]
        .as_array()
        .context("Repo did not return an activity page")?;
    for push in pushes {
        println!(
            "{}  {}  {}  {}",
            push["repositoryName"].as_str().unwrap_or(""),
            push["branch"].as_str().unwrap_or(""),
            push["revision"].as_str().unwrap_or(""),
            push["message"].as_str().unwrap_or("")
        );
    }
    if result["incomplete"] == true {
        eprintln!("Some activity was unavailable. Refresh to read the full listing.");
    }
    if let Some(next) = result["nextCursor"].as_str() {
        println!("Next cursor {next}");
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct MissingFactoryInventory;

impl std::fmt::Display for MissingFactoryInventory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Console could not confirm the Factory inventory. Serving status is unknown. Repeat the read without publishing again.")
    }
}

impl std::error::Error for MissingFactoryInventory {}

#[derive(Debug)]
pub(crate) struct UnconfirmedSelection;

impl UnconfirmedSelection {
    pub(crate) const MESSAGE: &str = "Console did not confirm the requested selection.";
    pub(crate) const ACTION: &str = "Check routes with `veoveo --json factory list` in the same profile before making another change.";
}

impl std::fmt::Display for UnconfirmedSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", Self::MESSAGE, Self::ACTION)
    }
}

impl std::error::Error for UnconfirmedSelection {}

pub async fn wait_for_revision(
    client: &HubClient,
    push: &lore_client::PushReceipt,
    runner: &RunnerExpectation,
    timeout: Duration,
) -> Result<Value> {
    const FIRST_POLL: Duration = Duration::from_secs(2);
    let deadline = tokio::time::Instant::now() + timeout;
    tokio::time::timeout_at(deadline, async {
        let mut delay = FIRST_POLL;
        loop {
            let factory = tool(client, "console__factory", json!({"scope": "own"})).await?;
            if let Some(status) = serving_revision(&factory, push, runner)? {
                return Ok(status);
            }
            // Leave time to observe a late transition without polling faster
            // than at startup. The same deadline bounds the sleep and the read.
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            tokio::time::sleep(delay.min((remaining / 2).max(FIRST_POLL))).await;
            delay = (delay * 2).min(Duration::from_secs(15));
        }
    })
    .await
    .context("timed out waiting for the exact Factory revision to serve")?
}

fn serving_revision(
    factory: &Value,
    push: &lore_client::PushReceipt,
    runner: &RunnerExpectation,
) -> Result<Option<Value>> {
    let repositories = factory["repositories"]
        .as_array()
        .context(MissingFactoryInventory)?;
    let Some(repository) = repositories
        .iter()
        .find(|repo| repo["id"] == push.repository)
    else {
        return Ok(None);
    };
    let branch = repository["branches"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|branch| branch["name"] == push.branch);
    let mut instances = repository["instances"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|instance| {
            instance["branch"] == push.branch
                && match &runner.link {
                    Some(link) => instance["link"] == link.as_str(),
                    None => instance["link"].is_null(),
                }
        });
    let instance = instances.next();
    anyhow::ensure!(
        instances.next().is_none(),
        "Factory returned duplicate instances for the selection"
    );
    if let Some(status) = instance.map(|instance| &instance["detail"]["status"]) {
        if status["servingRevision"] == push.revision && runner.matches(status) {
            return Ok(Some(status.clone()));
        }
        if status["appliedRevision"] == push.revision
            && runner
                .linked_revision
                .as_deref()
                .is_none_or(|revision| status["runner"]["linkedRevision"] == revision)
            && !status["failed"].is_null()
            && branch.is_some_and(|branch| branch["latest"] == push.revision)
        {
            let failure = &status["failed"];
            bail!(
                "Factory failed at {}: {}",
                failure["stage"].as_str().unwrap_or("unknown stage"),
                failure["message"]
                    .as_str()
                    .unwrap_or("see veoveo factory status")
            );
        }
    }
    if let Some(branch) = branch.filter(|branch| branch["latest"] == push.revision) {
        match (branch["state"].as_str(), &runner.link) {
            (Some("links_failed"), Some(link)) => {
                if branch["linkFailures"].as_array().is_some_and(|failures| {
                    failures.iter().any(|failure| {
                        failure["link"] == link.as_str() && failure["revision"] == push.revision
                    })
                }) {
                    bail!(
                        "Factory reports links_failed for {} at program revision {}. Inspect linkFailures with veoveo --json factory list.",
                        link.as_str(),
                        push.revision
                    );
                }
            }
            (Some(state @ ("no_run" | "name_refused" | "prepare_failed" | "links_failed")), _) => {
                bail!(
                    "Factory reports {state}: {}",
                    branch["message"]
                        .as_str()
                        .unwrap_or("see veoveo factory status")
                );
            }
            _ => {}
        }
    }
    if repository.get("watch").is_some_and(Value::is_null) {
        bail!(
            "Factory is not watching this repository; use veoveo factory watch explicitly to watch it"
        );
    }
    if let Some(failure) = repository["watch"]["failed"].as_str() {
        bail!("the Factory watch failed: {failure}");
    }
    if let Some(failure) = repository["branchesError"].as_str() {
        bail!("Factory could not read the repository's branches: {failure}");
    }
    Ok(None)
}

fn print_factory(result: &Value) -> Result<()> {
    #[derive(Deserialize)]
    struct Snapshot {
        repositories: Vec<FactoryRepository>,
    }

    #[derive(Deserialize)]
    struct FactoryRepository {
        id: String,
        title: String,
        server: Option<String>,
        instances: Vec<Instance>,
    }

    #[derive(Deserialize)]
    struct Instance {
        branch: String,
        link: Option<String>,
        health: String,
        detail: Option<InstanceDetail>,
    }

    #[derive(Deserialize)]
    struct InstanceDetail {
        server: Option<String>,
    }

    let snapshot: Snapshot =
        serde_json::from_value(result.clone()).context("read Factory listing")?;
    for repo in snapshot.repositories {
        println!("{}  {}", repo.id, repo.title);
        for instance in repo.instances {
            let link = instance
                .link
                .map_or_else(String::new, |link| format!("/{link}"));
            let server = instance
                .detail
                .and_then(|detail| detail.server)
                .or_else(|| repo.server.clone());
            println!(
                "  {}{link}  {}  {}",
                instance.branch,
                instance.health,
                server.as_deref().unwrap_or("-")
            );
        }
    }
    Ok(())
}

async fn tool(client: &HubClient, name: &str, arguments: Value) -> Result<Value> {
    let mut arguments = match arguments {
        Value::Object(arguments) => arguments,
        _ => bail!("MCP tool arguments must be a JSON object"),
    };
    // Optional Console fields use absence, except selection's explicit null.
    let selection = if name == "console__select" {
        Some(Value::Object(arguments.clone()))
    } else {
        arguments.retain(|_, value| !value.is_null());
        None
    };
    let result = client
        .call_tool(HubToolName::parse(name)?, arguments)
        .on_task(automation::record_task)
        .timeout(Duration::from_secs(90))
        .await?;
    if let Some(expected) = selection {
        return selection_result(&expected, result);
    }
    structured_result(name, result)
}

fn selection_result(expected: &Value, result: rmcp::model::CallToolResult) -> Result<Value> {
    // Console echoes both request fields, including an explicit null on clear.
    result
        .structured_content
        .filter(|v| result.is_error != Some(true) && v == expected)
        .context(UnconfirmedSelection)
}

fn structured_result(name: &str, result: rmcp::model::CallToolResult) -> Result<Value> {
    let value = result
        .structured_content
        .filter(|_| result.is_error != Some(true));
    if name == "console__factory" {
        return value
            .filter(|v| v["repositories"].is_array())
            .context(MissingFactoryInventory);
    }
    value.with_context(|| format!("{name} did not return a successful structured result"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_requires_an_exact_successful_receipt_even_when_clearing() {
        for branch in [json!("review"), Value::Null] {
            let request = json!({"server":"example", "branch":branch});
            let read = |reply| selection_result(&request, serde_json::from_value(reply).unwrap());
            assert_eq!(
                read(json!({"content":[], "structuredContent":request})).unwrap(),
                request
            );
            for reply in [
                json!({"isError":true, "content":[{"type":"text","text":"private detail"}],
                    "structuredContent":request}),
                json!({"content":[]}),
                json!({"content":[], "structuredContent":{"server":"example"}}),
                json!({"content":[], "structuredContent":{"server":"other", "branch":branch}}),
                json!({"content":[], "structuredContent":{"server":"example", "branch":"other"}}),
            ] {
                let err = read(reply).unwrap_err();
                let report = automation::error_value(&err, false);
                assert_eq!(report["outcome"], "unknown");
                assert_eq!(report["retryable"], false);
                assert!(
                    report["nextAction"]
                        .as_str()
                        .unwrap()
                        .contains("--json factory list")
                );
                assert!(!report.to_string().contains("private detail"));
            }
        }
    }

    #[test]
    fn unavailable_inventory_cannot_confirm_or_fail_a_deployment() {
        let read =
            |reply| structured_result("console__factory", serde_json::from_value(reply).unwrap());
        let inventory = json!({"repositories":[]});
        for reply in [
            json!({"isError":true,"content":[{"type":"text","text":"private detail"}],
                "structuredContent":inventory}),
            json!({"content":[]}),
            json!({"content":[],"structuredContent":{"repositories":false}}),
        ] {
            let error = read(reply).unwrap_err();
            let report = automation::error_value(&error, true);
            assert_eq!(report["retryable"], true);
            assert!(report["message"].as_str().unwrap().contains("unknown"));
            assert!(!report.to_string().contains("private detail"));
            assert_eq!(automation::error_value(&error, false)["retryable"], false);
        }
        assert_eq!(
            read(json!({"content":[],"structuredContent":inventory})).unwrap(),
            inventory
        );
        let denial = veoveo_hub_sdk::client::CallError::Rejected {
            code: -32600,
            message: "private detail".into(),
        };
        let report = automation::error_value(&denial.into(), true);
        assert_eq!(report["retryable"], false);
        assert!(!report.to_string().contains("private detail"));
    }

    #[test]
    fn deployment_wait_only_accepts_the_exact_serving_revision() {
        let standalone = RunnerExpectation::default();
        let push = lore_client::PushReceipt {
            repository: "repo".into(),
            branch: "main".into(),
            revision: "new".into(),
        };
        let factory = |latest: &str, state: &str, applied: &str, serving: &str, failed: Value| {
            json!({
                "repositories": [{"id": "repo", "watch": {"failed": null},
                    "branches": [{"name": "main", "latest": latest, "state": state}],
                    "instances": [{"branch": "main", "link": null, "detail": {"status": {
                        "appliedRevision": applied, "servingRevision": serving, "failed": failed
                    }}}]
                }]
            })
        };
        let failed = json!({"stage": "build", "message": "failed fixture"});
        let stale = factory("new", "pending", "old", "old", failed.clone());
        assert!(
            serving_revision(&stale, &push, &standalone)
                .unwrap()
                .is_none()
        );
        let newer = factory("newer", "served", "newer", "newer", Value::Null);
        assert!(
            serving_revision(&newer, &push, &standalone)
                .unwrap()
                .is_none()
        );
        let forbidden = factory("new", "no_run", "old", "old", Value::Null);
        assert!(
            serving_revision(&forbidden, &push, &standalone)
                .unwrap_err()
                .to_string()
                .contains("no_run")
        );
        let failed = factory("new", "pending", "new", "old", failed);
        assert!(
            serving_revision(&failed, &push, &standalone)
                .unwrap_err()
                .to_string()
                .contains("failed fixture")
        );
        let exact = factory("new", "served", "new", "new", Value::Null);
        assert_eq!(
            serving_revision(&exact, &push, &standalone)
                .unwrap()
                .unwrap()["servingRevision"],
            "new"
        );
    }

    #[test]
    fn runner_wait_requires_one_coherent_serving_pair() {
        let receipt = lore_client::PushReceipt {
            repository: "p".into(),
            branch: "review".into(),
            revision: "program".into(),
        };
        let runner = RunnerExpectation {
            link: Some(veoveo_hub_sdk::hub::LinkName::parse("second").unwrap()),
            linked_revision: Some("content".into()),
        };
        let instance = |link: &str, served: &str| {
            json!({"branch":"review","link":link,"detail":{"status":{
                "servingRevision":"program","runner":{"link":link,"linkedRevision":"content","servingLinkedRevision":served}
            }}})
        };
        let mut inventory = json!({"repositories":[{"id":"p","instances":[instance("first","content"), instance("second","old")]}]});
        let check = |v: &Value| serving_revision(v, &receipt, &runner);
        assert!(check(&inventory).unwrap().is_none());
        inventory["repositories"][0]["instances"][1] = instance("second", "content");
        assert!(check(&inventory).unwrap().is_some());
        assert!(
            serving_revision(&inventory, &receipt, &RunnerExpectation::default())
                .unwrap()
                .is_none()
        );
        inventory["repositories"][0]["instances"][1]["detail"]["status"]["servingRevision"] =
            Value::Null;
        assert!(check(&inventory).unwrap().is_none());
        inventory["repositories"][0]["instances"][0] = instance("second", "content");
        assert!(check(&inventory).is_err());
    }

    #[test]
    fn a_failed_link_does_not_decide_another_runners_wait() {
        let receipt = lore_client::PushReceipt {
            repository: "p".into(),
            branch: "review".into(),
            revision: "program".into(),
        };
        let runner = RunnerExpectation {
            link: Some(veoveo_hub_sdk::hub::LinkName::parse("second").unwrap()),
            linked_revision: Some("content".into()),
        };
        let mut inventory = json!({"repositories":[{"id":"p","branches":[{
            "name":"review","latest":"program","state":"links_failed",
            "linkFailures":[{"link":"first","revision":"program","message":"private detail"}]
        }],"instances":[]} ]});
        let check = |v: &Value| serving_revision(v, &receipt, &runner);
        assert!(check(&inventory).unwrap().is_none());
        assert!(serving_revision(&inventory, &receipt, &RunnerExpectation::default()).is_err());
        inventory["repositories"][0]["instances"] = json!([{
            "branch":"review","link":"second","detail":{"status":{
                "servingRevision":"program","runner":{"link":"second","servingLinkedRevision":"content"}
            }}
        }]);
        assert!(check(&inventory).unwrap().is_some());
        inventory["repositories"][0]["instances"] = json!([]);
        inventory["repositories"][0]["branches"][0]["linkFailures"] = Value::Null;
        assert!(check(&inventory).unwrap().is_none());
        inventory["repositories"][0]["branches"][0]["linkFailures"] =
            json!([{"link":"second","revision":"old","message":"private detail"}]);
        assert!(check(&inventory).unwrap().is_none());
        inventory["repositories"][0]["branches"][0]["linkFailures"][0]["revision"] =
            json!("program");
        let error = check(&inventory).unwrap_err().to_string();
        assert!(error.contains("second") && error.contains("program"));
        assert!(!error.contains("private detail"));
    }

    #[test]
    fn repository_selection_prefers_exact_id_and_rejects_ambiguous_names() {
        let repos: Repositories = serde_json::from_value(json!({"repositories": [
            {"id": "a", "name": "Shared"},
            {"id": "b", "name": "Shared"},
            {"id": "c", "name": "a", "access": "member"}
        ]}))
        .unwrap();

        assert_eq!(repos.resolve("a").unwrap().id, "a");
        assert!(
            repos
                .resolve("Shared")
                .unwrap_err()
                .to_string()
                .contains("more than one")
        );
        assert!(repos.resolve("missing").is_err());
        assert!(
            serde_json::from_str::<Repositories>("{}")
                .unwrap()
                .repositories
                .is_empty()
        );
    }
}
