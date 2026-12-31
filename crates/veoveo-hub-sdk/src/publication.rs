//! Authored providers declare extension resources. Only Hub supplies their native identity.
use crate::registration::RepositoryId;
use serde::de::DeserializeOwned;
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

/// A domain-owned fixed JSON resource. The owner validates its wire format
/// (including the schema revision) during deserialization. All path segments
/// are escaped by the SDK in the publisher's own resource scheme.
pub trait Publication: Serialize + DeserializeOwned {
    const EXTENSION: &'static str;
    const AUTHORITY: &'static str;
    const DEFINITIONS: bool = false;
    fn path(&self) -> &str;
}

#[derive(Debug, thiserror::Error)]
#[error("invalid or unsupported publication or serving identity")]
pub struct InvalidPublication;

/// Unrelated resources are absent. A recognized declaration without a valid
/// body or trusted Hub binding is incomplete and must never establish absence.
#[cfg(feature = "client")]
pub fn source<P: Publication>(
    resource: &rmcp::model::Resource,
) -> Result<Option<(ServingSource, P)>, InvalidPublication> {
    let Some(meta) = &resource.meta else {
        return Ok(None);
    };
    let Some(value) = meta.0.get(P::EXTENSION) else {
        return Ok(None);
    };
    let declaration = serde_json::from_value::<P>(value.clone()).map_err(|_| InvalidPublication)?;
    let binding = meta.0.get(SOURCE).ok_or(InvalidPublication)?;
    let source: ServingSource =
        serde_json::from_value(binding.clone()).map_err(|_| InvalidPublication)?;
    if source.branch.is_empty()
        || source.branch.len() > 1000
        || source.branch.chars().any(char::is_control)
        || source.revision.len() != 64
        || !source
            .revision
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(InvalidPublication);
    }
    Ok(Some((source, declaration)))
}
