//! Authored providers declare extension resources. Only Hub supplies their native identity.
use crate::registration::RepositoryId;
use rmcp::model::{MetaObject, Resource};
use serde::{Deserialize, Serialize};
use veoveo_types::{DeploymentId, ServerSlug};

/// In an upstream descriptor this is a request for provenance. In Hub's projection
/// it is the serving binding. It is never accepted from an upstream as a binding.
pub const SOURCE: &str = "ai.veoveo/source";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServingSource {
    pub repository: RepositoryId,
    pub server: ServerSlug,
    pub deployment: DeploymentId,
    pub branch: String,
    pub revision: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Okf,
    Scenarios,
}

impl Profile {
    pub(crate) fn extension(self) -> &'static str {
        match self {
            Self::Okf => crate::ontology::EXTENSION_ID,
            Self::Scenarios => crate::rhai::EXTENSION_ID,
        }
    }
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Okf => "okf",
            Self::Scenarios => "simulation-scenarios",
        }
    }
    /// Decode only this extension's declarations. An unrelated or incomplete
    /// descriptor cannot confer access to a repository.
    pub fn source(self, resource: &Resource) -> Option<(ServingSource, String)> {
        let meta = resource.meta.as_ref()?;
        let declaration: Directory =
            serde_json::from_value(meta.0.get(self.extension())?.clone()).ok()?;
        if declaration.revision != 1
            || declaration.profile != self.name()
            || !valid_path(&declaration.root)
        {
            return None;
        }
        let serving = serde_json::from_value(meta.0.get(SOURCE)?.clone()).ok()?;
        Some((serving, declaration.root))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Directory {
    revision: u8,
    profile: String,
    pub(crate) root: String,
}

fn valid_path(root: &str) -> bool {
    !root.is_empty()
        && root.len() <= 512
        && root.split('/').all(|s| {
            !matches!(s, "" | "." | "..")
                && s.len() <= 128
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        })
}

impl Directory {
    pub(crate) fn new(profile: Profile, root: String) -> Self {
        assert!(
            valid_path(&root),
            "expected a repository-relative directory"
        );
        Self {
            revision: 1,
            profile: profile.name().to_owned(),
            root,
        }
    }
    pub(crate) fn metadata(&self, profile: Profile) -> MetaObject {
        let mut meta = MetaObject::new();
        meta.insert(profile.extension().into(), serde_json::json!(self));
        meta.insert(SOURCE.into(), serde_json::Value::Bool(true));
        meta
    }
}

pub struct Okf(pub(crate) String);
impl Okf {
    pub fn from_directory(root: impl Into<String>) -> Self {
        Self(root.into())
    }
}
pub struct Scenarios(pub(crate) String);
impl Scenarios {
    pub fn from_directory(root: impl Into<String>) -> Self {
        Self(root.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn directories_are_explicit_and_local() {
        for bad in [
            "",
            "/abs",
            "a/",
            "../a",
            "a/./b",
            "a//b",
            "%2e%2e",
            "a\\b",
            "ref?token",
        ] {
            assert!(!valid_path(bad));
        }
        assert!(valid_path("robotics/v2.1/definitions"));
    }
}
