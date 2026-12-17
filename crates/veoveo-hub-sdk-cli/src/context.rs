use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, ensure};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use url::Url;
use veoveo_hub_sdk::HubProfileId;

use crate::{HubArgs, lore_client, print_json};

#[derive(Subcommand)]
pub enum ContextCommand {
    /// List saved contexts and show the selected one.
    List,
    /// Show a context (defaults to the selected context).
    Show { name: Option<String> },
    /// Select a saved context for future commands.
    Use { name: String },
    /// Save or replace a context.
    Set {
        name: String,
        /// Use the global --hub, --profile and --lore-remote options to set the values.
        #[arg(long)]
        activate: bool,
    },
    /// Remove a saved context. The grants for its Hub remain available.
    Remove { name: String },
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Connection {
    pub hub: Url,
    pub profile: HubProfileId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lore_remote: Option<Url>,
}

impl Connection {
    fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.hub.scheme(), "http" | "https")
                && self.hub.has_host()
                && self.hub.username().is_empty()
                && self.hub.password().is_none()
                && self.hub.path() == "/"
                && self.hub.query().is_none()
                && self.hub.fragment().is_none(),
            "the context's Hub must be an HTTP or HTTPS origin without credentials or a path"
        );
        if let Some(remote) = &self.lore_remote {
            lore_client::validate_remote(remote, true)?;
        }
        Ok(())
    }

    fn show(&self, name: &str, json: bool) -> Result<()> {
        if json {
            return print_json(&serde_json::json!({"name": name, "connection": self}));
        }
        println!("{name}  {}  {}", self.hub, self.profile);
        if let Some(remote) = &self.lore_remote {
            println!("Lore  {remote}");
        }
        Ok(())
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Contexts {
    active: Option<String>,
    contexts: BTreeMap<String, Connection>,
}

pub struct ContextStore(PathBuf);

impl ContextStore {
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }

    fn read(&self) -> Result<Contexts> {
        let file = match fs::File::open(&self.0) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Contexts::default()),
            Err(error) => return Err(error).with_context(|| format!("read {}", self.0.display())),
        };
        let config: Contexts = serde_json::from_reader(io::BufReader::new(file)).map_err(|_| {
            anyhow::anyhow!(
                "{} contains an invalid context configuration",
                self.0.display()
            )
        })?;
        for (name, connection) in &config.contexts {
            check_name(name)?;
            connection.validate()?;
        }
        ensure!(
            config
                .active
                .as_ref()
                .is_none_or(|name| config.contexts.contains_key(name)),
            "the active context is missing from {}",
            self.0.display()
        );
        Ok(config)
    }

    pub fn selected(&self, name: Option<&str>) -> Result<Option<(String, Connection)>> {
        let config = self.read()?;
        name.or(config.active.as_deref())
            .map(|name| {
                config
                    .contexts
                    .get(name)
                    .cloned()
                    .map(|connection| (name.to_owned(), connection))
                    .with_context(|| format!("unknown context {name:?}; see `veoveo context list`"))
            })
            .transpose()
    }

    fn edit(&self, change: impl FnOnce(&mut Contexts) -> Result<()>) -> Result<()> {
        let directory = self
            .0
            .parent()
            .context("the context configuration has no directory")?;
        fs::create_dir_all(directory)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("contexts.lock"))?;
        lock.try_lock()
            .context("another process is editing Veoveo contexts; try again")?;
        let mut config = self.read()?;
        change(&mut config)?;
        save(&self.0, directory, &config)
    }
}

fn save(path: &Path, directory: &Path, config: &Contexts) -> Result<()> {
    let mut next = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer_pretty(next.as_file_mut(), config)?;
    next.write_all(b"\n")?;
    next.as_file().sync_all()?;
    next.persist(path)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_')),
        "context names use letters, digits, hyphens and underscores"
    );
    Ok(())
}

pub fn run(hub: &HubArgs, command: ContextCommand) -> Result<()> {
    let store = ContextStore::new(hub.context_path()?);
    match command {
        ContextCommand::List => {
            let config = store.read()?;
            if hub.json {
                return print_json(&config);
            }
            for (name, connection) in config.contexts {
                let active = if config.active.as_ref() == Some(&name) {
                    "*"
                } else {
                    " "
                };
                println!(
                    "{active} {name}  {}  {}",
                    connection.hub, connection.profile
                );
            }
            Ok(())
        }
        ContextCommand::Show { name } => {
            let (name, connection) = store
                .selected(name.as_deref().or(hub.context.as_deref()))?
                .context("no context is selected; use `veoveo context use <name>`")?;
            connection.show(&name, hub.json)
        }
        ContextCommand::Use { name } => {
            store.edit(|config| {
                ensure!(
                    config.contexts.contains_key(&name),
                    "unknown context {name:?}"
                );
                config.active = Some(name.clone());
                Ok(())
            })?;
            report(hub.json, "selected", &name)
        }
        ContextCommand::Set { name, activate } => {
            check_name(&name)?;
            let connection = Connection {
                hub: hub.hub.clone().context("set a context's Hub with --hub")?,
                profile: hub.profile_id()?,
                lore_remote: hub.lore_remote.clone(),
            };
            connection.validate()?;
            store.edit(|config| {
                config.contexts.insert(name.clone(), connection.clone());
                if activate {
                    config.active = Some(name.clone());
                }
                Ok(())
            })?;
            connection.show(&name, hub.json)
        }
        ContextCommand::Remove { name } => {
            store.edit(|config| {
                ensure!(
                    config.contexts.remove(&name).is_some(),
                    "unknown context {name:?}"
                );
                if config.active.as_ref() == Some(&name) {
                    config.active = None;
                }
                Ok(())
            })?;
            report(hub.json, "removed", &name)
        }
    }
}

fn report(json: bool, action: &str, name: &str) -> Result<()> {
    if json {
        print_json(&serde_json::json!({"action": action, "name": name}))
    } else {
        println!("Context {name} {action}");
        Ok(())
    }
}
