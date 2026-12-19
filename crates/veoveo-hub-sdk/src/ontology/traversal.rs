//! Typed semantic read roles and their projection-ready result layouts.
use super::*;
use crate::{definition::NoFilters, hub::HubCallSelection};
use std::collections::BTreeSet;
use veoveo_types::{Collection, LiveKeyset, Page, PageSize};

pub type OntologyPageSize = PageSize<100>;
const MAX_CHOICES: usize = 100;

fn label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
}
fn terms(values: &[VocabularyIri]) -> bool {
    !values.is_empty()
        && values.len() <= 16
        && values
            .iter()
            .enumerate()
            .all(|(index, value)| !values[..index].contains(value))
}

/// A native source revision or history-point identifier. Its owner confirms
/// immutability and access. The SDK admits only bounded opaque spelling.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NativeRevision(String);
impl NativeRevision {
    pub fn new(value: impl Into<String>) -> Result<Self, OntologyError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 512
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(OntologyError::InvalidResult);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for NativeRevision {
    type Error = OntologyError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}
impl From<NativeRevision> for String {
    fn from(value: NativeRevision) -> Self {
        value.0
    }
}
impl JsonSchema for NativeRevision {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "NativeRevision".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type":"string","minLength":1,"maxLength":512})
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Domain {
    pub domain: VocabularyIri,
    pub scope: VocabularyIri,
    pub label: String,
    #[serde(deserialize_with = "deserialize_native_id")]
    pub owner: ResourceUri,
}
impl Domain {
    pub fn validate(&self) -> Result<(), OntologyError> {
        check_identifier(&self.owner)?;
        if !label(&self.label) {
            return Err(OntologyError::InvalidResult);
        }
        Ok(())
    }
}

pub struct OntologyDomains;
impl Collection for OntologyDomains {
    type Item = Domain;
    type Key = (VocabularyIri, VocabularyIri);
    type Filters = NoFilters;
    type Limit = OntologyPageSize;
    type Policy = LiveKeyset;
    const NAME: &'static str = "ontology.domains";
    fn key(item: &Domain) -> Self::Key {
        (item.domain.clone(), item.scope.clone())
    }
}
pub type DomainPage = Page<OntologyDomains>;
pub fn check_domain_page(page: &DomainPage, limit: OntologyPageSize) -> Result<(), OntologyError> {
    let mut seen = BTreeSet::new();
    if page.limit() != limit {
        return Err(OntologyError::InvalidResult);
    }
    for domain in page.items() {
        domain.validate()?;
        if !seen.insert(OntologyDomains::key(domain)) {
            return Err(OntologyError::InvalidResult);
        }
    }
    if page.items().is_empty() && page.next_cursor().is_some() {
        return Err(OntologyError::InvalidResult);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConceptSelector {
    Term { term: VocabularyIri },
    Label { label: String },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConceptQuery {
    pub selector: ConceptSelector,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<VocabularyIri>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<VocabularyIri>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<NativeRevision>,
}
impl ConceptQuery {
    pub fn validate(&self) -> Result<(), OntologyError> {
        if matches!(&self.selector,ConceptSelector::Label{label:value} if !label(value)) {
            Err(OntologyError::InvalidResult)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Concept {
    pub domain: VocabularyIri,
    pub scope: VocabularyIri,
    pub term: VocabularyIri,
    pub label: String,
    #[serde(deserialize_with = "deserialize_native_id")]
    pub resource: ResourceUri,
    pub revision: NativeRevision,
    pub types: Vec<VocabularyIri>,
}
impl Concept {
    pub fn validate(&self) -> Result<(), OntologyError> {
        check_identifier(&self.resource)?;
        if !label(&self.label) || !terms(&self.types) {
            return Err(OntologyError::InvalidResult);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, crate::SingleOutput)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConceptResolution {
    Missing,
    Exact {
        concept: Concept,
    },
    Ambiguous {
        #[schemars(length(min = 2, max = 100))]
        choices: Vec<Concept>,
    },
}
impl ConceptResolution {
    pub fn choices(&self) -> &[Concept] {
        match self {
            Self::Missing => &[],
            Self::Exact { concept } => std::slice::from_ref(concept),
            Self::Ambiguous { choices } => choices,
        }
    }
    fn choices_mut(&mut self) -> &mut [Concept] {
        match self {
            Self::Missing => &mut [],
            Self::Exact { concept } => std::slice::from_mut(concept),
            Self::Ambiguous { choices } => choices,
        }
    }
    pub fn validate(&self) -> Result<(), OntologyError> {
        if matches!(self,Self::Ambiguous{choices} if !(2..=MAX_CHOICES).contains(&choices.len())) {
            return Err(OntologyError::InvalidResult);
        }
        let mut seen = BTreeSet::new();
        for concept in self.choices() {
            concept.validate()?;
            if !seen.insert((
                &concept.domain,
                &concept.scope,
                &concept.term,
                &concept.revision,
            )) {
                return Err(OntologyError::InvalidResult);
            }
        }
        Ok(())
    }
    pub fn check(&self, query: &ConceptQuery) -> Result<(), OntologyError> {
        query.validate()?;
        self.validate()?;
        for concept in self.choices() {
            let matches = match &query.selector {
                ConceptSelector::Term { term } => term == &concept.term,
                ConceptSelector::Label { label } => label == &concept.label,
            };
            if !matches
                || query
                    .domain
                    .as_ref()
                    .is_some_and(|domain| domain != &concept.domain)
                || query
                    .scope
                    .as_ref()
                    .is_some_and(|scope| scope != &concept.scope)
                || query
                    .revision
                    .as_ref()
                    .is_some_and(|revision| revision != &concept.revision)
            {
                return Err(OntologyError::InvalidResult);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outgoing,
    Incoming,
    Both,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelationshipFilters {
    #[serde(deserialize_with = "deserialize_native_id")]
    pub subject: ResourceUri,
    pub direction: Direction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicate: Option<VocabularyIri>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Statement {
    pub subject: RelatedNode,
    pub predicate: VocabularyIri,
    pub object: RelatedNode,
    pub citations: Vec<NodeReference>,
}
fn check_related(node: &RelatedNode) -> Result<(), OntologyError> {
    check_node(&node.id, &node.types)?;
    if !terms(&node.types) {
        return Err(OntologyError::InvalidResult);
    }
    for citation in &node.referenced_by {
        check_identifier(&citation.id)?;
    }
    Ok(())
}
impl Statement {
    pub fn validate(&self) -> Result<(), OntologyError> {
        check_related(&self.subject)?;
        check_related(&self.object)?;
        for citation in &self.citations {
            check_identifier(&citation.id)?;
        }
        Ok(())
    }
    pub fn check(&self, filters: &RelationshipFilters) -> Result<(), OntologyError> {
        self.validate()?;
        let matches = match filters.direction {
            Direction::Outgoing => self.subject.id == filters.subject,
            Direction::Incoming => self.object.id == filters.subject,
            Direction::Both => {
                self.subject.id == filters.subject || self.object.id == filters.subject
            }
        };
        if !matches
            || filters
                .predicate
                .as_ref()
                .is_some_and(|predicate| predicate != &self.predicate)
        {
            return Err(OntologyError::InvalidResult);
        }
        Ok(())
    }
}
pub struct OntologyRelationships;
impl Collection for OntologyRelationships {
    type Item = Statement;
    type Key = (ResourceUri, VocabularyIri, ResourceUri);
    type Filters = RelationshipFilters;
    type Limit = OntologyPageSize;
    type Policy = LiveKeyset;
    const NAME: &'static str = "ontology.relationships";
    fn key(item: &Statement) -> Self::Key {
        (
            item.subject.id.clone(),
            item.predicate.clone(),
            item.object.id.clone(),
        )
    }
}
pub type RelationshipPage = Page<OntologyRelationships>;
pub fn check_relationship_page(
    page: &RelationshipPage,
    limit: OntologyPageSize,
    filters: &RelationshipFilters,
) -> Result<(), OntologyError> {
    check_identifier(&filters.subject)?;
    if page.limit() != limit || page.items().is_empty() && page.next_cursor().is_some() {
        return Err(OntologyError::InvalidResult);
    }
    let mut seen = BTreeSet::new();
    for statement in page.items() {
        statement.check(filters)?;
        if !seen.insert(OntologyRelationships::key(statement)) {
            return Err(OntologyError::InvalidResult);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionSelection {
    #[serde(deserialize_with = "deserialize_native_id")]
    pub subject: ResourceUri,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<NativeRevision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<NativeRevision>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SelectionField {
    Subject,
    Revision,
    Point,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArgumentBinding {
    pub field: String,
    pub value: SelectionField,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionBinding {
    pub action: VocabularyIri,
    pub target_tool: HubToolName,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 16))]
    pub arguments: Vec<ArgumentBinding>,
}
impl ActionBinding {
    /// Declare once and reuse the same binding in the typed action reader.
    pub fn for_tool<T: crate::calls::ToolCall>(
        action: VocabularyIri,
        arguments: Vec<ArgumentBinding>,
    ) -> Result<Self, OntologyError> {
        crate::identity::LocalToolName::parse(T::TOOL).map_err(|_| OntologyError::InvalidAction)?;
        Ok(Self {
            action,
            target_tool: HubToolName::parse(T::TOOL).map_err(|_| OntologyError::InvalidAction)?,
            arguments,
        })
    }
    pub fn validate(&self, reader: &HubToolName) -> Result<(), OntologyError> {
        if &self.target_tool == reader || self.arguments.len() > 16 {
            return Err(OntologyError::InvalidAction);
        }
        let mut fields = BTreeSet::new();
        for argument in &self.arguments {
            if argument.field.is_empty()
                || argument.field.len() > 128
                || argument.field.chars().any(char::is_control)
                || !fields.insert(&argument.field)
            {
                return Err(OntologyError::InvalidAction);
            }
        }
        Ok(())
    }
    pub fn check_selection(&self, selection: &ActionSelection) -> Result<(), OntologyError> {
        check_identifier(&selection.subject)?;
        if self.arguments.iter().any(|binding| {
            matches!(binding.value, SelectionField::Revision) && selection.revision.is_none()
                || matches!(binding.value, SelectionField::Point) && selection.point.is_none()
        }) {
            return Err(OntologyError::InvalidAction);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionChoice {
    pub binding: ActionBinding,
    pub selection: ActionSelection,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, crate::SingleOutput)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionResults {
    #[schemars(length(max = 100))]
    pub choices: Vec<ActionChoice>,
}
impl ActionResults {
    pub fn validate(&self, reader: &HubToolName) -> Result<(), OntologyError> {
        if self.choices.len() > MAX_CHOICES {
            return Err(OntologyError::InvalidAction);
        }
        let mut seen = BTreeSet::new();
        for choice in &self.choices {
            choice.binding.validate(reader)?;
            choice.binding.check_selection(&choice.selection)?;
            if !seen.insert(&choice.binding.action) {
                return Err(OntologyError::InvalidAction);
            }
        }
        Ok(())
    }
    pub fn check(
        &self,
        reader: &HubToolName,
        selection: &ActionSelection,
    ) -> Result<(), OntologyError> {
        self.validate(reader)?;
        if self
            .choices
            .iter()
            .any(|choice| &choice.selection != selection)
        {
            return Err(OntologyError::InvalidAction);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OntologyConceptRole {
    Concept,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OntologyConceptLink {
    #[serde(deserialize_with = "deserialize_revision")]
    #[schemars(range(min = 1, max = 1))]
    pub revision: u32,
    pub role: OntologyConceptRole,
    pub domain_tool: HubToolName,
}
impl OntologyConceptLink {
    pub fn new(domain_tool: HubToolName) -> Self {
        Self {
            revision: REVISION,
            role: OntologyConceptRole::Concept,
            domain_tool,
        }
    }
    pub fn validate(&self, resolver: &HubToolName) -> Result<(), OntologyError> {
        if self.revision != REVISION || &self.domain_tool == resolver {
            Err(OntologyError::InvalidResult)
        } else {
            Ok(())
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OntologyRelationshipsRole {
    Relationships,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OntologyRelationshipsLink {
    #[serde(deserialize_with = "deserialize_revision")]
    #[schemars(range(min = 1, max = 1))]
    pub revision: u32,
    pub role: OntologyRelationshipsRole,
}
impl Default for OntologyRelationshipsLink {
    fn default() -> Self {
        Self {
            revision: REVISION,
            role: OntologyRelationshipsRole::Relationships,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OntologyActionsRole {
    Actions,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OntologyActionsLink {
    #[serde(deserialize_with = "deserialize_revision")]
    #[schemars(range(min = 1, max = 1))]
    pub revision: u32,
    pub role: OntologyActionsRole,
    #[schemars(length(min = 1, max = 100))]
    pub bindings: Vec<ActionBinding>,
}
impl OntologyActionsLink {
    pub fn new(bindings: Vec<ActionBinding>) -> Self {
        Self {
            revision: REVISION,
            role: OntologyActionsRole::Actions,
            bindings,
        }
    }
    pub fn validate(&self, reader: &HubToolName) -> Result<(), OntologyError> {
        if self.revision != REVISION
            || self.bindings.is_empty()
            || self.bindings.len() > MAX_CHOICES
        {
            return Err(OntologyError::InvalidAction);
        }
        let mut seen = BTreeSet::new();
        for binding in &self.bindings {
            binding.validate(reader)?;
            if !seen.insert(&binding.action) {
                return Err(OntologyError::InvalidAction);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OntologyResultLayout {
    Domains,
    Concept,
    Relationships,
    Actions,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OntologyResultMarker {
    #[serde(deserialize_with = "deserialize_revision")]
    #[schemars(range(min = 1, max = 1))]
    pub revision: u32,
    pub layout: OntologyResultLayout,
}
impl OntologyResultMarker {
    pub fn new(layout: OntologyResultLayout) -> Self {
        Self {
            revision: REVISION,
            layout,
        }
    }
}

/// SDK input normalization for a caller's selected provider. The Hub supplies
/// the selected link separately. No authority is inferred from either value.
pub fn native_subject(
    subject: &ResourceUri,
    scheme: &str,
    selection: Option<&HubCallSelection>,
) -> Result<ResourceUri, OntologyError> {
    check_identifier(subject)?;
    let prefix = format!("{scheme}://");
    let rest = subject
        .as_str()
        .strip_prefix(&prefix)
        .ok_or(OntologyError::AddressMismatch)?;
    let result = if let Some(selection) = selection {
        let rest = rest
            .strip_prefix(&format!("{}/", selection.link))
            .ok_or(OntologyError::AddressMismatch)?;
        ResourceUri::new(format!("{prefix}{rest}")).map_err(|_| OntologyError::InvalidIdentifier)?
    } else {
        subject.clone()
    };
    check_identifier(&result)?;
    Ok(result)
}

fn projected_page<C: Collection>(
    page: &Page<C>,
    items: Vec<C::Item>,
) -> Result<serde_json::Value, OntologyError>
where
    C::Item: Serialize,
{
    let mut value = serde_json::to_value(page).map_err(|_| OntologyError::InvalidResult)?;
    value
        .as_object_mut()
        .ok_or(OntologyError::InvalidResult)?
        .insert(
            "items".to_owned(),
            serde_json::to_value(items).map_err(|_| OntologyError::InvalidResult)?,
        );
    Ok(value)
}

/// Decode and project only the declared result layout. The Hub supplies its
/// selected-provider URI mapping and the visibility checked native tool mapping.
/// Missing mapped action targets remove the entire choice. Unmarked tool
/// results never enter this function.
pub fn project_result(
    marker: OntologyResultMarker,
    value: serde_json::Value,
    reader: &HubToolName,
    mut uri: impl FnMut(&ResourceUri) -> Result<ResourceUri, OntologyError>,
    mut tool: impl FnMut(&HubToolName) -> Option<HubToolName>,
) -> Result<serde_json::Value, OntologyError> {
    if marker.revision != REVISION {
        return Err(OntologyError::Unsupported);
    }
    let fail = |_| OntologyError::InvalidResult;
    let mut project = |value: &mut ResourceUri| -> Result<(), OntologyError> {
        let mapped = uri(value)?;
        check_identifier(&mapped)?;
        *value = mapped;
        Ok(())
    };
    match marker.layout {
        OntologyResultLayout::Domains => {
            let page: DomainPage = serde_json::from_value(value).map_err(fail)?;
            check_domain_page(&page, page.limit())?;
            let mut items = page.items().to_vec();
            for domain in &mut items {
                project(&mut domain.owner)?;
            }
            projected_page(&page, items)
        }
        OntologyResultLayout::Concept => {
            let mut resolution: ConceptResolution = serde_json::from_value(value).map_err(fail)?;
            resolution.validate()?;
            for concept in resolution.choices_mut() {
                project(&mut concept.resource)?;
            }
            serde_json::to_value(resolution).map_err(|_| OntologyError::InvalidResult)
        }
        OntologyResultLayout::Relationships => {
            let page: RelationshipPage = serde_json::from_value(value).map_err(fail)?;
            if page.items().is_empty() && page.next_cursor().is_some() {
                return Err(OntologyError::InvalidResult);
            }
            let mut items = page.items().to_vec();
            let mut seen = BTreeSet::new();
            for statement in &mut items {
                statement.validate()?;
                if !seen.insert(OntologyRelationships::key(statement)) {
                    return Err(OntologyError::InvalidResult);
                }
                for node in [&mut statement.subject, &mut statement.object] {
                    project(&mut node.id)?;
                    for citation in &mut node.referenced_by {
                        project(&mut citation.id)?;
                    }
                }
                for citation in &mut statement.citations {
                    project(&mut citation.id)?;
                }
            }
            projected_page(&page, items)
        }
        OntologyResultLayout::Actions => {
            let mut result: ActionResults = serde_json::from_value(value).map_err(fail)?;
            result.validate(reader)?;
            let mut choices = Vec::new();
            for mut choice in result.choices {
                if let Some(target) = tool(&choice.binding.target_tool) {
                    project(&mut choice.selection.subject)?;
                    choice.binding.target_tool = target;
                    choices.push(choice);
                }
            }
            result.choices = choices;
            serde_json::to_value(result).map_err(|_| OntologyError::InvalidResult)
        }
    }
}
