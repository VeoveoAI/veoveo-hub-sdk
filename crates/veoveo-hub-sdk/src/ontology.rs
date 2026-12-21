//! Runtime-independent contract for native record descriptions and metric tool discovery.
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use veoveo_types::{ResourceTemplateUri, ResourceUri};

use crate::{hub::HubToolName, registration::authorization_template::AuthorizationTemplate};

mod shape;
mod traversal;
pub use shape::*;
pub use traversal::*;

pub const EXTENSION_ID: &str = "ai.veoveo/ontology";
pub const REVISION: u32 = 1;
pub const MIME_TYPE: &str = "application/ld+json";
pub const REFERENCED_BY: &str = "http://purl.org/dc/terms/isReferencedBy";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OntologyError {
    #[error("unsupported ontology revision or role")]
    Unsupported,
    #[error("invalid ontology metric runtime or tool binding")]
    InvalidMetric,
    #[error("ontology templates require distinct, uniquely bound whole path variables")]
    InvalidPair,
    #[error("resource URI does not match its ontology template")]
    AddressMismatch,
    #[error(
        "ontology vocabulary terms must be absolute HTTP(S) IRIs without credentials or queries"
    )]
    InvalidVocabulary,
    #[error("ontology identifiers must be native resource URIs without queries or fragments")]
    InvalidIdentifier,
    #[error("ontology nodes require at least one type")]
    MissingType,
    #[error("ontology relationship has no related nodes")]
    EmptyRelationship,
    #[error("ontology subject does not name its paired record")]
    SubjectMismatch,
    #[error("invalid ontology shape")]
    InvalidShape,
    #[error("ontology description differs from the declared shape")]
    ShapeMismatch,
    #[error("invalid ontology query or result")]
    InvalidResult,
    #[error("invalid ontology action or tool binding")]
    InvalidAction,
}

fn deserialize_revision<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let revision = u32::deserialize(deserializer)?;
    if revision != REVISION {
        return Err(serde::de::Error::custom(OntologyError::Unsupported));
    }
    Ok(revision)
}

/// Check whether an ontology record or description template can overlap another
/// native resource template, including reserved tails and optional query expansion.
/// An unsupported template fails admission.
pub fn templates_overlap(
    pair: &ResourceTemplateUri,
    other: &ResourceTemplateUri,
) -> Result<bool, OntologyError> {
    let source = AuthorizationTemplate::parse(pair).ok_or(OntologyError::InvalidPair)?;
    source
        .pair_variables(pair)
        .ok_or(OntologyError::InvalidPair)?;
    let other = AuthorizationTemplate::parse(other).ok_or(OntologyError::InvalidPair)?;
    Ok(source.pair_overlaps(&other))
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub enum OntologyRole {
    Definitions,
    Description,
    Metric,
    Concept,
    Relationships,
    Actions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OntologyCapability {
    #[serde(deserialize_with = "deserialize_revision")]
    #[schemars(range(min = 1, max = 1))]
    pub revision: u32,
    #[serde(deserialize_with = "deserialize_roles")]
    #[schemars(length(min = 1, max = 6), extend("uniqueItems" = true))]
    pub roles: Vec<OntologyRole>,
}
fn deserialize_roles<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<OntologyRole>, D::Error> {
    let roles = Vec::<OntologyRole>::deserialize(deserializer)?;
    if !valid_roles(&roles) {
        return Err(serde::de::Error::custom(OntologyError::Unsupported));
    }
    Ok(roles)
}
fn valid_roles(roles: &[OntologyRole]) -> bool {
    !roles.is_empty()
        && roles.len() <= 6
        && roles
            .iter()
            .enumerate()
            .all(|(index, role)| !roles[..index].contains(role))
}
impl OntologyCapability {
    pub fn new(roles: Vec<OntologyRole>) -> Result<Self, OntologyError> {
        let capability = Self {
            revision: REVISION,
            roles,
        };
        capability.validate()?;
        Ok(capability)
    }

    pub fn description() -> Self {
        Self {
            revision: REVISION,
            roles: vec![OntologyRole::Description],
        }
    }

    pub fn validate(&self) -> Result<(), OntologyError> {
        if self.revision == REVISION && valid_roles(&self.roles) {
            Ok(())
        } else {
            Err(OntologyError::Unsupported)
        }
    }
}

/// Discriminant of a revision 1 metric tool marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum OntologyMetricRole {
    Metric,
}

/// One typed metric capability, whose names are provider-local or projected
/// through the same Hub runner. Discovery does not confer access to records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OntologyMetricLink {
    #[serde(deserialize_with = "deserialize_revision")]
    #[schemars(range(min = 1, max = 1))]
    pub revision: u32,
    pub role: OntologyMetricRole,
    #[serde(deserialize_with = "deserialize_runtime")]
    #[schemars(length(min = 1, max = 128), regex(pattern = "^[A-Za-z0-9._-]+$"))]
    pub runtime: String,
    pub definition_tool: HubToolName,
    pub evidence_tool: HubToolName,
}

fn valid_runtime(runtime: &str) -> bool {
    !runtime.is_empty()
        && runtime.len() <= 128
        && runtime
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn deserialize_runtime<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let runtime = String::deserialize(deserializer)?;
    if !valid_runtime(&runtime) {
        return Err(serde::de::Error::custom(OntologyError::InvalidMetric));
    }
    Ok(runtime)
}

impl OntologyMetricLink {
    pub fn new(
        runtime: impl Into<String>,
        definition_tool: HubToolName,
        evidence_tool: HubToolName,
    ) -> Result<Self, OntologyError> {
        let runtime = runtime.into();
        if !valid_runtime(&runtime) || definition_tool == evidence_tool {
            return Err(OntologyError::InvalidMetric);
        }
        Ok(Self {
            revision: REVISION,
            role: OntologyMetricRole::Metric,
            runtime,
            definition_tool,
            evidence_tool,
        })
    }

    /// Check all three names, including the tool carrying this marker.
    /// The caller additionally verifies that they belong to the same admitted provider.
    pub fn validate(&self, computation_tool: &HubToolName) -> Result<(), OntologyError> {
        if self.revision != REVISION {
            return Err(OntologyError::Unsupported);
        }
        if !valid_runtime(&self.runtime)
            || self.definition_tool == self.evidence_tool
            || computation_tool == &self.definition_tool
            || computation_tool == &self.evidence_tool
        {
            return Err(OntologyError::InvalidMetric);
        }
        Ok(())
    }
}

/// Marks only the ordinary record template. A consumer checks the marker
/// against that record template before resolving concrete descriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OntologyMarker {
    #[serde(deserialize_with = "deserialize_revision")]
    #[schemars(range(min = 1, max = 1))]
    pub revision: u32,
    pub description_template: ResourceTemplateUri,
    pub bindings: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<OntologyShape>,
}
impl OntologyMarker {
    pub fn new(
        record: &ResourceTemplateUri,
        description_template: ResourceTemplateUri,
    ) -> Result<Self, OntologyError> {
        let source = AuthorizationTemplate::parse(record).ok_or(OntologyError::InvalidPair)?;
        let description = AuthorizationTemplate::parse(&description_template)
            .ok_or(OntologyError::InvalidPair)?;
        let variables = source
            .pair_variables(record)
            .ok_or(OntologyError::InvalidPair)?;
        let description_variables = description
            .pair_variables(&description_template)
            .ok_or(OntologyError::InvalidPair)?;
        if !native_scheme(source.scheme())
            || source.scheme() != description.scheme()
            || variables != description_variables
            || source.pair_overlaps(&description)
            || description.pair_overlaps(&source)
        {
            return Err(OntologyError::InvalidPair);
        }
        let bindings = variables
            .keys()
            .map(|name| ((*name).to_owned(), (*name).to_owned()))
            .collect();
        Ok(Self {
            revision: REVISION,
            description_template,
            bindings,
            shape: None,
        })
    }

    pub fn with_shape(mut self, shape: OntologyShape) -> Self {
        self.shape = Some(shape);
        self
    }

    pub fn check_description(
        &self,
        description: &OntologyDescription,
        expected: &ResourceUri,
    ) -> Result<(), OntologyError> {
        description.check_subject(expected)?;
        if let Some(shape) = &self.shape {
            shape.check_description(description)?;
        }
        Ok(())
    }

    pub fn validate(&self, record: &ResourceTemplateUri) -> Result<(), OntologyError> {
        if self.revision != REVISION {
            return Err(OntologyError::Unsupported);
        }
        let expected = Self::new(record, self.description_template.clone())?;
        if let Some(shape) = &self.shape {
            veoveo_types::Check::check(shape.get())?;
        }
        if self.bindings == expected.bindings {
            Ok(())
        } else {
            Err(OntologyError::InvalidPair)
        }
    }

    pub fn description_uri(
        &self,
        record: &ResourceTemplateUri,
        record_uri: &ResourceUri,
    ) -> Result<ResourceUri, OntologyError> {
        self.validate(record)?;
        let variables = AuthorizationTemplate::parse(record)
            .and_then(|source| source.pair_values(record, record_uri))
            .ok_or(OntologyError::AddressMismatch)?;
        let expanded = self
            .description_template
            .expand_scalars(&variables)
            .map_err(|_| OntologyError::AddressMismatch)?;
        if AuthorizationTemplate::parse(&self.description_template)
            .and_then(|target| target.pair_values(&self.description_template, &expanded))
            .as_ref()
            != Some(&variables)
        {
            return Err(OntologyError::AddressMismatch);
        }
        Ok(expanded)
    }

    pub fn record_uri(
        &self,
        record: &ResourceTemplateUri,
        description_uri: &ResourceUri,
    ) -> Result<ResourceUri, OntologyError> {
        self.validate(record)?;
        let variables = AuthorizationTemplate::parse(&self.description_template)
            .and_then(|description| {
                description.pair_values(&self.description_template, description_uri)
            })
            .ok_or(OntologyError::AddressMismatch)?;
        let expanded = record
            .expand_scalars(&variables)
            .map_err(|_| OntologyError::AddressMismatch)?;
        if AuthorizationTemplate::parse(record)
            .and_then(|source| source.pair_values(record, &expanded))
            .as_ref()
            != Some(&variables)
        {
            return Err(OntologyError::AddressMismatch);
        }
        Ok(expanded)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OntologyReadMarker {
    #[serde(deserialize_with = "deserialize_revision")]
    #[schemars(range(min = 1, max = 1))]
    pub revision: u32,
}
impl OntologyReadMarker {
    pub const fn new() -> Self {
        Self { revision: REVISION }
    }
}
impl Default for OntologyReadMarker {
    fn default() -> Self {
        Self::new()
    }
}

/// A complete, canonical vocabulary IRI. No context-prefix expansion is
/// implicit in the wire profile.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
pub struct VocabularyIri(String);
impl VocabularyIri {
    pub fn new(value: impl Into<String>) -> Result<Self, OntologyError> {
        let value = value.into();
        let url = url::Url::parse(&value).map_err(|_| OntologyError::InvalidVocabulary)?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.as_str() != value
        {
            return Err(OntologyError::InvalidVocabulary);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for VocabularyIri {
    type Error = OntologyError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}
impl From<VocabularyIri> for String {
    fn from(value: VocabularyIri) -> Self {
        value.0
    }
}

pub(crate) fn native_scheme(scheme: &str) -> bool {
    !matches!(
        scheme,
        "http" | "https" | "ui" | "skill" | "file" | "ftp" | "ws" | "wss"
    )
}

fn check_identifier(id: &ResourceUri) -> Result<(), OntologyError> {
    let parts = id
        .components()
        .map_err(|_| OntologyError::InvalidIdentifier)?;
    if !native_scheme(parts.scheme()) || parts.has_query() {
        return Err(OntologyError::InvalidIdentifier);
    }
    Ok(())
}

fn deserialize_native_id<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<ResourceUri, D::Error> {
    let id = ResourceUri::deserialize(deserializer)?;
    check_identifier(&id).map_err(serde::de::Error::custom)?;
    Ok(id)
}

fn deserialize_types<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<VocabularyIri>, D::Error> {
    let types = Vec::<VocabularyIri>::deserialize(deserializer)?;
    if types.is_empty() {
        return Err(serde::de::Error::custom(OntologyError::MissingType));
    }
    Ok(types)
}

fn check_node(id: &ResourceUri, types: &[VocabularyIri]) -> Result<(), OntologyError> {
    check_identifier(id)?;
    if types.is_empty() {
        return Err(OntologyError::MissingType);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeReference {
    #[serde(rename = "@id", deserialize_with = "deserialize_native_id")]
    pub id: ResourceUri,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelatedNode {
    #[serde(rename = "@id", deserialize_with = "deserialize_native_id")]
    pub id: ResourceUri,
    #[serde(rename = "@type", deserialize_with = "deserialize_types")]
    #[schemars(length(min = 1))]
    pub types: Vec<VocabularyIri>,
    #[serde(
        rename = "http://purl.org/dc/terms/isReferencedBy",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub referenced_by: Vec<NodeReference>,
}

pub type Relationships = BTreeMap<VocabularyIri, Vec<RelatedNode>>;

/// One expanded JSON-LD node. Both relation maps accept only complete
/// predicate IRIs and typed related nodes, never arbitrary metadata values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, crate::SingleOutput)]
pub struct OntologyDescription {
    #[serde(rename = "@id", deserialize_with = "deserialize_native_id")]
    pub id: ResourceUri,
    #[serde(rename = "@type", deserialize_with = "deserialize_types")]
    #[schemars(length(min = 1))]
    pub types: Vec<VocabularyIri>,
    #[serde(flatten)]
    pub direct: Relationships,
    #[serde(
        rename = "@reverse",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub reverse: Relationships,
}
impl OntologyDescription {
    /// Check the admitted shape and native identifiers before publishing or
    /// using a decoded description. The owner establishes actual access.
    pub fn validate(&self) -> Result<(), OntologyError> {
        check_node(&self.id, &self.types)?;
        for nodes in self.direct.values().chain(self.reverse.values()) {
            if nodes.is_empty() {
                return Err(OntologyError::EmptyRelationship);
            }
            for node in nodes {
                check_node(&node.id, &node.types)?;
                for evidence in &node.referenced_by {
                    check_identifier(&evidence.id)?;
                }
            }
        }
        Ok(())
    }

    pub fn check_subject(&self, expected: &ResourceUri) -> Result<(), OntologyError> {
        self.validate()?;
        if self.id == *expected {
            Ok(())
        } else {
            Err(OntologyError::SubjectMismatch)
        }
    }
}
