//! Registration and runtime checks for the typed ontology reader roles.
use super::*;
use crate::{
    definition::NoFilters,
    hub::{HUB_META_KEY, HubCallSelection, HubToolName},
    identity::LocalToolName,
    ontology::*,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub(super) enum Binding {
    Metric(OntologyMetricLink),
    Domains(OntologyPageSize),
    Concept(OntologyConceptLink),
    Relationships(OntologyPageSize),
    Actions(Vec<ActionBinding>),
}
impl Binding {
    pub(super) fn role(&self) -> Option<OntologyRole> {
        match self {
            Self::Metric(_) => Some(OntologyRole::Metric),
            Self::Domains(_) => None,
            Self::Concept(_) => Some(OntologyRole::Concept),
            Self::Relationships(_) => Some(OntologyRole::Relationships),
            Self::Actions(_) => Some(OntologyRole::Actions),
        }
    }
}

fn name(value: &str) -> HubToolName {
    LocalToolName::parse(value).expect("local ontology tool name");
    HubToolName::parse(value).expect("valid ontology tool name")
}
fn read_route<D>(route: &ToolRoute<D>, request: TypeId) {
    assert_eq!(
        route.request_type,
        Some(request),
        "ontology tools must match their registered contracts"
    );
    assert!(
        !route.task
            && !matches!(&route.policy,RoutePolicy::Permission(permission) if permission.access!=crate::registration::Access::Read),
        "ontology readers must be synchronous read tools"
    );
}
fn reserve<D>(route: &mut ToolRoute<D>, binding: Binding) {
    assert!(
        route.ontology.replace(binding).is_none(),
        "a tool has one ontology role"
    );
}

fn string_input(route: &Tool, field: &str) -> bool {
    let root = Value::Object((*route.input_schema).clone());
    let Some(mut property) = root.get("properties").and_then(|value| value.get(field)) else {
        return false;
    };
    let mut seen = BTreeSet::new();
    while let Some(reference) = property.get("$ref").and_then(Value::as_str) {
        if !reference.starts_with("#/") || !seen.insert(reference.to_owned()) {
            return false;
        }
        let Some(resolved) = root.pointer(&reference[1..]) else {
            return false;
        };
        property = resolved;
    }
    property.get("type") == Some(&json!("string"))
}
impl<D: DomainServer> RoutesBuilder<D> {
    pub fn ontology_concept<R, L>(mut self) -> Self
    where
        R: ToolCall<
                Provider = <D::Contract as McpServerContract>::Provider,
                Output = ConceptResolution,
            >,
        L: CollectionTool<
                Provider = <D::Contract as McpServerContract>::Provider,
                Collection = OntologyDomains,
            >,
    {
        let marker = OntologyConceptLink::new(name(L::TOOL));
        marker
            .validate(&name(R::TOOL))
            .expect("distinct domain and resolver tools");
        let resolver = self
            .tools
            .get_mut(R::TOOL)
            .expect("registered concept resolver");
        read_route(resolver, TypeId::of::<R>());
        assert!(
            input_matches::<ConceptQuery>(&resolver.descriptor),
            "concept resolver requires the shared query"
        );
        reserve(resolver, Binding::Concept(marker));
        let domain = self.tools.get_mut(L::TOOL).expect("registered domain list");
        read_route(domain, TypeId::of::<List<L>>());
        reserve(domain, Binding::Domains(L::default_limit()));
        self
    }
    pub fn ontology_relationships<R>(mut self) -> Self
    where
        R: CollectionTool<
                Provider = <D::Contract as McpServerContract>::Provider,
                Collection = OntologyRelationships,
            >,
    {
        let route = self
            .tools
            .get_mut(R::TOOL)
            .expect("registered relationship reader");
        read_route(route, TypeId::of::<List<R>>());
        reserve(route, Binding::Relationships(R::default_limit()));
        self
    }
    pub fn ontology_actions<R>(mut self) -> Self
    where
        R: ToolCall<
                Provider = <D::Contract as McpServerContract>::Provider,
                Output = ActionResults,
            >,
    {
        let route = self
            .tools
            .get_mut(R::TOOL)
            .expect("registered action reader");
        read_route(route, TypeId::of::<R>());
        assert!(
            input_matches::<ActionSelection>(&route.descriptor),
            "action reader requires the shared selection"
        );
        reserve(route, Binding::Actions(Vec::new()));
        self
    }
    pub fn ontology_action<R, T>(mut self, binding: ActionBinding) -> Self
    where
        R: ToolCall<
                Provider = <D::Contract as McpServerContract>::Provider,
                Output = ActionResults,
            >,
        T: ToolCall<Provider = <D::Contract as McpServerContract>::Provider>,
    {
        assert_eq!(
            binding.target_tool,
            name(T::TOOL),
            "action binding names the typed native target"
        );
        binding
            .validate(&name(R::TOOL))
            .expect("valid distinct action binding");
        let target = self
            .tools
            .get(T::TOOL)
            .expect("registered native action target");
        assert_eq!(
            target.request_type,
            Some(TypeId::of::<T>()),
            "action target must match its registered contract"
        );
        assert!(
            binding
                .arguments
                .iter()
                .all(|argument| string_input(&target.descriptor, &argument.field)),
            "action bindings require explicitly declared string input fields"
        );
        let route = self
            .tools
            .get_mut(R::TOOL)
            .expect("registered action reader");
        read_route(route, TypeId::of::<R>());
        let Some(Binding::Actions(bindings)) = &mut route.ontology else {
            panic!("register the action reader before its bindings")
        };
        assert!(
            bindings.iter().all(|prior| prior.action != binding.action),
            "duplicate ontology action"
        );
        bindings.push(binding);
        OntologyActionsLink::new(bindings.clone())
            .validate(&name(R::TOOL))
            .expect("bounded unique action bindings");
        self
    }

    pub(super) fn check_ontology_actions(&self) {
        for route in self.tools.values() {
            if let Some(Binding::Actions(bindings)) = &route.ontology {
                OntologyActionsLink::new(bindings.clone())
                    .validate(&name(&route.descriptor.name))
                    .expect("an action reader has a native action binding");
            }
        }
    }
    fn visible_tool(&self, name: &HubToolName, context: &RequestContext<RoleServer>) -> bool {
        self.tools
            .get(name.as_str())
            .is_some_and(|route| route.policy.check(context).is_ok())
    }
    pub(super) fn ontology_marker(
        &self,
        route: &ToolRoute<D>,
        context: &RequestContext<RoleServer>,
    ) -> Option<Value> {
        match route.ontology.as_ref()? {
            Binding::Metric(marker)
                if [&marker.definition_tool, &marker.evidence_tool]
                    .into_iter()
                    .all(|target| self.visible_tool(target, context)) =>
            {
                Some(json!(marker))
            }
            Binding::Concept(marker) if self.visible_tool(&marker.domain_tool, context) => {
                Some(json!(marker))
            }
            Binding::Relationships(_) => Some(json!(OntologyRelationshipsLink::default())),
            Binding::Actions(bindings) => {
                let visible = bindings
                    .iter()
                    .filter(|binding| self.visible_tool(&binding.target_tool, context))
                    .cloned()
                    .collect::<Vec<_>>();
                (!visible.is_empty()).then(|| json!(OntologyActionsLink::new(visible)))
            }
            _ => None,
        }
    }
    fn authorize_subject(
        &self,
        domain: &D,
        subject: &veoveo_types::ResourceUri,
        context: &RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        // Use the same first typed route predicate as resources/read. Constructing
        // and dropping the matching future does not call the read handler.
        let resource = self
            .resources
            .iter()
            .find(|route| {
                (route.invoke)(domain.clone(), subject.clone(), context.clone()).is_some()
            })
            .ok_or_else(|| ErrorData::invalid_params("unknown ontology subject", None))?;
        resource.policy.check(context)
    }
    pub(super) fn ontology_selection(
        &self,
        route: &ToolRoute<D>,
        domain: &D,
        request: &mut CallToolRequestParams,
        context: &mut RequestContext<RoleServer>,
    ) -> Result<Option<Selection>, ErrorData> {
        let Some(binding) = &route.ontology else {
            return Ok(None);
        };
        if matches!(binding, Binding::Metric(_)) {
            return Ok(None);
        }
        let identity = hub_identity(context)?;
        let wire = request
            .meta
            .as_ref()
            .and_then(|meta| meta.get(HUB_META_KEY));
        let incoming = context.meta.get(HUB_META_KEY);
        let linked = selected_link(wire, incoming, identity.repository_grant().is_some())?;
        if let Some(selection) = &linked {
            context.extensions.insert(selection.clone());
        }
        let mut arguments = request.arguments.clone().unwrap_or_default();
        let selection = match binding {
            Binding::Domains(default_limit) => {
                let input: PageInput<NoFilters> = decode(arguments.clone())?;
                Selection::Domains {
                    limit: input.limit.unwrap_or(*default_limit),
                    cursor: input.cursor,
                }
            }
            Binding::Concept(marker) => {
                if !self.visible_tool(&marker.domain_tool, context) {
                    return Err(ErrorData::invalid_request(
                        "ontology domain reader unavailable",
                        None,
                    ));
                }
                let query: ConceptQuery = decode(arguments.clone())?;
                query.validate().map_err(|_| invalid())?;
                Selection::Concept(query)
            }
            Binding::Relationships(default_limit) => {
                let input: PageInput<RelationshipFilters> = decode(arguments.clone())?;
                let mut filters = input.filters.ok_or_else(invalid)?;
                filters.subject = native_subject(
                    &filters.subject,
                    D::Contract::scheme().as_str(),
                    linked.as_ref(),
                )
                .map_err(|_| invalid())?;
                self.authorize_subject(domain, &filters.subject, context)?;
                arguments.insert("filters".to_owned(), json!(filters));
                Selection::Relationships {
                    filters,
                    limit: input.limit.unwrap_or(*default_limit),
                    cursor: input.cursor,
                }
            }
            Binding::Actions(_) => {
                let mut selection: ActionSelection = decode(arguments.clone())?;
                selection.subject = native_subject(
                    &selection.subject,
                    D::Contract::scheme().as_str(),
                    linked.as_ref(),
                )
                .map_err(|_| invalid())?;
                self.authorize_subject(domain, &selection.subject, context)?;
                arguments = serde_json::to_value(&selection)
                    .expect("typed action selection")
                    .as_object()
                    .expect("typed selection object")
                    .clone();
                Selection::Actions(selection)
            }
            Binding::Metric(_) => unreachable!(),
        };
        request.arguments = Some(arguments);
        Ok(Some(selection))
    }
    pub(super) fn ontology_answer(
        &self,
        route: &ToolRoute<D>,
        selection: Selection,
        context: &RequestContext<RoleServer>,
        mut result: CallToolResult,
    ) -> Result<CallToolResult, ErrorData> {
        if result.is_error == Some(true) {
            return Ok(result);
        }
        let value = result.structured_content.clone().ok_or_else(bad_result)?;
        let layout = match selection {
            Selection::Domains { limit, cursor } => {
                let page: DomainPage = serde_json::from_value(value).map_err(|_| bad_result())?;
                check_domain_page(&page, limit).map_err(|_| bad_result())?;
                if page
                    .next_cursor()
                    .is_some_and(|next| cursor.as_deref() == Some(next.as_str()))
                {
                    return Err(bad_result());
                }
                OntologyResultLayout::Domains
            }
            Selection::Concept(query) => {
                let resolution: ConceptResolution =
                    serde_json::from_value(value).map_err(|_| bad_result())?;
                resolution.check(&query).map_err(|_| bad_result())?;
                OntologyResultLayout::Concept
            }
            Selection::Relationships {
                filters,
                limit,
                cursor,
            } => {
                let page: RelationshipPage =
                    serde_json::from_value(value).map_err(|_| bad_result())?;
                check_relationship_page(&page, limit, &filters).map_err(|_| bad_result())?;
                if page
                    .next_cursor()
                    .is_some_and(|next| cursor.as_deref() == Some(next.as_str()))
                {
                    return Err(bad_result());
                }
                OntologyResultLayout::Relationships
            }
            Selection::Actions(selection) => {
                let mut choices: ActionResults =
                    serde_json::from_value(value).map_err(|_| bad_result())?;
                choices
                    .check(&name(&route.descriptor.name), &selection)
                    .map_err(|_| bad_result())?;
                let Some(Binding::Actions(registered)) = &route.ontology else {
                    return Err(bad_result());
                };
                if choices
                    .choices
                    .iter()
                    .any(|choice| !registered.contains(&choice.binding))
                {
                    return Err(bad_result());
                }
                choices
                    .choices
                    .retain(|choice| self.visible_tool(&choice.binding.target_tool, context));
                let previous_meta = result.meta.take();
                result = CallToolResult::structured(
                    serde_json::to_value(choices).map_err(|_| bad_result())?,
                );
                result.meta = previous_meta;
                OntologyResultLayout::Actions
            }
        };
        result.meta.get_or_insert_with(MetaObject::new).insert(
            EXTENSION_ID.to_owned(),
            json!(OntologyResultMarker::new(layout)),
        );
        Ok(result)
    }
}

fn selected_link(
    wire: Option<&Value>,
    incoming: Option<&Value>,
    granted: bool,
) -> Result<Option<HubCallSelection>, ErrorData> {
    if wire
        .zip(incoming)
        .is_some_and(|(first, second)| first != second)
    {
        return Err(invalid());
    }
    let linked = wire
        .or(incoming)
        .map(|value| serde_json::from_value::<HubCallSelection>(value.clone()))
        .transpose()
        .map_err(|_| invalid())?;
    if linked.is_some() != granted {
        return Err(invalid());
    }
    Ok(linked)
}
fn invalid() -> ErrorData {
    ErrorData::invalid_params("invalid ontology selection", None)
}
fn bad_result() -> ErrorData {
    ErrorData::internal_error("invalid typed ontology result", None)
}
fn decode<T: DeserializeOwned>(arguments: serde_json::Map<String, Value>) -> Result<T, ErrorData> {
    serde_json::from_value(Value::Object(arguments)).map_err(|_| invalid())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageInput<T> {
    filters: Option<T>,
    limit: Option<OntologyPageSize>,
    cursor: Option<String>,
}
pub(super) enum Selection {
    Domains {
        limit: OntologyPageSize,
        cursor: Option<String>,
    },
    Concept(ConceptQuery),
    Relationships {
        filters: RelationshipFilters,
        limit: OntologyPageSize,
        cursor: Option<String>,
    },
    Actions(ActionSelection),
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn forwarded_link_hint_is_consistent_with_context_and_signed_grant() {
        let a = json!({"link":"a"});
        let b = json!({"link":"b"});
        assert!(selected_link(Some(&a), Some(&b), true).is_err());
        assert!(selected_link(Some(&a), None, false).is_err());
        assert!(selected_link(None, None, true).is_err());
        assert!(selected_link(Some(&json!({"link":"a","extra":true})), None, true).is_err());
        assert_eq!(
            selected_link(Some(&a), Some(&a), true)
                .unwrap()
                .unwrap()
                .link
                .as_str(),
            "a"
        );
        assert!(selected_link(None, None, false).unwrap().is_none());
    }
}
