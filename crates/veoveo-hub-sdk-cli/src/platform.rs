use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use veoveo_hub_sdk::{client::HubClient, hub::HubToolName};

use crate::{HubArgs, print_json};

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
        repository: String,
        branch: String,
        #[arg(long)]
        link: Option<String>,
        /// Seconds to wait for the revision to serve or fail.
        #[arg(long, value_parser = clap::value_parser!(u32).range(..=60))]
        wait: Option<u32>,
    },
    /// Read a branch instance's recent output.
    Logs {
        /// The Lore repository's ID.
        repository: String,
        branch: String,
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
        repository: String,
    },
    /// Select the branch that serves a tool provider. Omit it to restore the base branch.
    Select {
        server: String,
        branch: Option<String>,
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
        return serde_json::from_value(tool(&client, "repo__list_files", json!({})).await?)
            .context("read the Repo service's repository listing");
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
    let client = hub.access()?.client().await?;
    let (name, arguments) = match command {
        FactoryCommand::List { tenant } => (
            "console__factory",
            json!({"scope": if tenant { "tenant" } else { "own" }}),
        ),
        FactoryCommand::Status {
            repository,
            branch,
            link,
            wait,
        } => (
            "console__status",
            json!({"repository": repository, "branch": branch, "link": link, "wait": wait}),
        ),
        FactoryCommand::Logs {
            repository,
            branch,
            link,
            since,
            limit,
        } => (
            "console__logs",
            json!({"repository": repository, "branch": branch, "link": link, "since": since, "limit": limit}),
        ),
        FactoryCommand::Watch { repository } => {
            ("console__watch", json!({"repository": repository}))
        }
        FactoryCommand::Select { server, branch } => (
            "console__select",
            json!({"server": server, "branch": branch}),
        ),
    };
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
    if name != "console__select" {
        arguments.retain(|_, value| !value.is_null());
    }
    let result = client
        .call_tool(HubToolName::parse(name)?, arguments)
        .timeout(Duration::from_secs(90))
        .await?;
    if result.is_error == Some(true) || result.structured_content.is_none() {
        bail!(
            "{name} did not return a result: {}",
            veoveo_hub_sdk_cli::agent::result_value(&result)
        );
    }
    result
        .structured_content
        .context("the Hub tool returned no structured result")
}

#[cfg(test)]
mod tests {
    use super::*;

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
