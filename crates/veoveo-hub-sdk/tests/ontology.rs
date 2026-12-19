//! Ontology description pairs through the real hosted MCP contract.
use std::sync::LazyLock;

use rmcp::{
    ErrorData,
    model::{Implementation, ServerConfig},
};
use serde_json::{Value, json};
use veoveo_hub_sdk::{
    calls::ProviderContract,
    docs::ServerDocs,
    hosting::{
        DomainServer, Hosted, ReadCache, ResourceBuilder, RoutePolicy, Routes, RoutesBuilder,
        ToolError,
        testing::{self, TestHub},
    },
    knowledge::{
        KnowledgeCollection, KnowledgeHit, KnowledgeQuery, KnowledgeSearch, SearchContext,
    },
    ontology::{
        EXTENSION_ID, MIME_TYPE, OntologyCapability, OntologyDescription, OntologyMarker,
        OntologyMetricLink, OntologyReadMarker, OntologyRole, REFERENCED_BY, VocabularyIri,
        templates_overlap,
    },
    registration::{Access, PermissionDefinition},
    server_contract::{McpServerContract, McpServerSetup},
};
use veoveo_types::{
    PermissionName, ResourceAddress, ResourceScheme, ResourceTemplateUri, ResourceUri, ServerSlug,
};

const RECORD: &str = "museum://objects/{id}";
const DESCRIPTION: &str = "museum://descriptions/{id}";

fn uri(value: &str) -> ResourceUri {
    ResourceUri::new(value).unwrap()
}
fn template(value: &str) -> ResourceTemplateUri {
    ResourceTemplateUri::new(value).unwrap()
}

#[test]
fn a_scalar_template_detects_native_route_overlap() {
    let description = template("museum://objects/{id}/description");
    for other in [
        "museum://objects/{name}/description",
        "museum://objects/item/{suffix}",
        "museum://objects/{id}/description{?view}",
        "museum://objects/{+rest}",
    ] {
        assert!(
            templates_overlap(&description, &template(other)).unwrap(),
            "{other}"
        );
    }
    for other in [
        "museum://objects/{id}",
        "museum://objects/{id}/grants",
        "museum://descriptions/{id}",
        "foreign://objects/{id}/description",
    ] {
        assert!(
            !templates_overlap(&description, &template(other)).unwrap(),
            "{other}"
        );
    }
    assert!(
        templates_overlap(
            &description,
            &template("museum://objects/prefix-{name}/description")
        )
        .is_err()
    );
}

#[test]
fn the_same_unique_scalar_variables_expand_in_both_directions() {
    let record = template("museum://objects/{collection}/{id}");
    let description = template("museum://descriptions/{id}/{collection}");
    let marker = OntologyMarker::new(&record, description.clone()).unwrap();
    assert_eq!(
        json!(marker),
        json!({
            "revision":1,
            "descriptionTemplate":description,
            "bindings":{"collection":"collection","id":"id"}
        })
    );
    let object = uri("museum://objects/paintings/white%20rose");
    let semantic = uri("museum://descriptions/white%20rose/paintings");
    assert_eq!(marker.description_uri(&record, &object).unwrap(), semantic);
    assert_eq!(marker.record_uri(&record, &semantic).unwrap(), object);
    for invalid in [
        "museum://objects/paintings/white%20rose?view=other",
        "museum://objects/paintings",
        "another://objects/paintings/white%20rose",
    ] {
        assert!(marker.description_uri(&record, &uri(invalid)).is_err());
    }
    for incompatible in [
        "foreign://descriptions/{id}/{collection}",
        "museum://descriptions/{id}",
        "museum://descriptions/{id}/{id}",
        "museum://descriptions/{collection}/{+id}",
        "museum://descriptions/{collection}{?id}",
        "museum://descriptions/{collection}/prefix-{id}",
        "museum://objects/{id}/{collection}",
        "museum://objects/{collection}/{id}",
    ] {
        assert!(
            OntologyMarker::new(&record, template(incompatible)).is_err(),
            "{incompatible}"
        );
    }
    let mut forged = marker;
    forged.bindings.insert("id".into(), "collection".into());
    assert!(forged.validate(&record).is_err());
    assert!(forged.description_uri(&record, &object).is_err());
    assert!(
        serde_json::from_value::<OntologyMarker>(json!({
            "revision":2, "descriptionTemplate":description,
            "bindings":{"collection":"collection","id":"id"}
        }))
        .is_err()
    );
    for invalid in [
        json!({"revision":2,"roles":["description"]}),
        json!({"revision":1,"roles":["other"]}),
        json!({"revision":1,"roles":[]}),
        json!({"revision":1,"roles":["description","description"]}),
    ] {
        assert!(serde_json::from_value::<OntologyCapability>(invalid).is_err());
    }
    assert!(serde_json::from_value::<OntologyReadMarker>(json!({"revision":2})).is_err());
}

fn document(id: &str) -> Value {
    json!({
        "@id": format!("museum://objects/{id}"),
        "@type": ["https://schema.org/CreativeWork"],
        "http://www.w3.org/ns/prov#wasDerivedFrom": [{
            "@id":"archive://objects/original",
            "@type":["https://schema.org/CreativeWork"]
        }],
        "@reverse": {
            "https://schema.org/hasPart":[{
                "@id":"museum://objects/collection",
                "@type":["https://schema.org/CreativeWork"],
                (REFERENCED_BY):[{"@id":"museum://objects/evidence"}]
            }]
        }
    })
}

#[test]
fn wire_shape_is_expanded_json_ld_with_native_ids_and_no_arbitrary_metadata() {
    let value = document("one");
    let description: OntologyDescription = serde_json::from_value(value.clone()).unwrap();
    description
        .check_subject(&uri("museum://objects/one"))
        .unwrap();
    assert!(
        description
            .check_subject(&uri("museum://objects/two"))
            .is_err()
    );
    assert_eq!(json!(description), value);
    let schema = json!(schemars::schema_for!(OntologyDescription));
    let checker = jsonschema::validator_for(&schema).unwrap();
    assert!(checker.is_valid(&value), "{schema}");
    let mut invalid = Vec::new();
    for bad in [
        "https://transfer.example/file?signature=secret",
        "ui://museum/view",
        "skill://museum/guide",
        "museum://objects/one#part",
        "museum://objects/one?secret=1",
    ] {
        let mut wrong = value.clone();
        wrong["@id"] = json!(bad);
        invalid.push(wrong);
    }
    let mut missing_types = value.clone();
    missing_types["@type"] = json!([]);
    assert!(!checker.is_valid(&missing_types));
    invalid.push(missing_types);
    let mut context = value.clone();
    context["@context"] = json!("https://example.invalid/context");
    invalid.push(context);
    let mut compact = value.clone();
    compact["prov:wasDerivedFrom"] = json!([]);
    invalid.push(compact);
    let mut arbitrary = value.clone();
    arbitrary["metadata"] = json!({"secret": true});
    invalid.push(arbitrary);
    let mut evidence = value.clone();
    evidence["@reverse"]["https://schema.org/hasPart"][0][REFERENCED_BY][0]["@id"] =
        json!("https://transfer.example/file?signature=secret");
    invalid.push(evidence);
    for bad in invalid {
        assert!(serde_json::from_value::<OntologyDescription>(bad).is_err());
    }
    for bad in [
        "relative",
        "schema:Thing",
        "http://user@example.test/Thing",
        "https://example.test/Type?signature=secret",
    ] {
        assert!(VocabularyIri::new(bad).is_err());
    }
}

struct Museum;
impl ProviderContract for Museum {
    fn slug() -> ServerSlug {
        ServerSlug::parse("museum").unwrap()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
#[vocabulary(scope)]
enum Scope {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
enum Permission {
    #[vocabulary(rename = "museum.objects.read")]
    Read,
    #[vocabulary(rename = "museum.definitions.read")]
    Definition,
    #[vocabulary(rename = "museum.evidence.read")]
    Evidence,
    #[vocabulary(rename = "museum.objects.write")]
    Write,
}
impl PermissionDefinition for Permission {
    fn resource(self) -> &'static str {
        match self {
            Self::Read | Self::Write => "museum.object",
            Self::Definition => "museum.definition",
            Self::Evidence => "museum.evidence",
        }
    }
    fn access(self) -> Access {
        if self == Self::Write {
            Access::Write
        } else {
            Access::Read
        }
    }
}
fn policy() -> RoutePolicy {
    RoutePolicy::permission(Permission::Read).unwrap()
}
fn grant() -> PermissionName {
    PermissionName::parse(Permission::Read.as_str()).unwrap()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Address {
    Object(String),
    Description(String),
}
impl ResourceAddress for Address {
    type Error = veoveo_types::IdentifierError;
    fn parse(uri: &ResourceUri) -> Result<Self, Self::Error> {
        let invalid = || Self::Error::new(uri.as_str(), "invalid fixture address");
        let parts = uri.components().map_err(|_| invalid())?;
        let mut segments = parts.path_segments();
        let id = segments.next().ok_or_else(invalid)?.into_owned();
        if parts.scheme() != "museum"
            || parts.has_query()
            || segments.next().is_some()
            || id.is_empty()
            || !id.bytes().all(|byte| byte.is_ascii_lowercase())
        {
            return Err(invalid());
        }
        match parts.authority() {
            "objects" => Ok(Self::Object(id)),
            "descriptions" => Ok(Self::Description(id)),
            _ => Err(invalid()),
        }
    }
    fn to_uri(&self) -> Result<ResourceUri, Self::Error> {
        let (authority, id) = match self {
            Self::Object(id) => ("objects", id),
            Self::Description(id) => ("descriptions", id),
        };
        ResourceUri::new(format!("museum://{authority}/{id}"))
            .map_err(|_| Self::Error::new(id, "invalid fixture address"))
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, schemars::JsonSchema, veoveo_hub_sdk::SingleOutput,
)]
struct Object {
    name: String,
}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Museum, output = Object, name = "compute")]
struct Compute {
    id: String,
}
// The fixture can register this same contract as an ordinary read or as a
// Task; only the ordinary typed route may carry a metric role.
impl veoveo_hub_sdk::calls::TaskToolCall for Compute {}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Museum, output = Object, name = "resolve")]
struct Resolve {
    id: String,
}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Museum, output = Object, name = "resolve")]
struct OtherResolve {
    id: String,
}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Museum, output = Object, name = "evidence")]
struct Evidence {
    id: String,
}

const RUNTIME: &str = "fixture-measure-v1";

fn metric_tools<D: DomainServer>(
    routes: RoutesBuilder<D>,
    task: bool,
    evidence_policy: RoutePolicy,
) -> RoutesBuilder<D>
where
    D::Contract: McpServerContract<Provider = Museum>,
{
    let routes = if task {
        routes.task::<Compute, _, _>("Compute fixture", policy(), |_: D, request, _| async move {
            Ok(Object { name: request.id })
        })
    } else {
        routes.tool::<Compute, _, _>("Compute fixture", policy(), |_: D, request, _| async move {
            Ok(Object { name: request.id })
        })
    };
    routes
        .tool::<Resolve, _, _>(
            "Resolve fixture definition",
            RoutePolicy::permission(Permission::Definition).unwrap(),
            |_: D, request, _| async move { Ok(Object { name: request.id }) },
        )
        .tool::<Evidence, _, _>(
            "Read fixture evidence",
            evidence_policy,
            |_: D, request, _| async move { Ok(Object { name: request.id }) },
        )
}

fn evidence_policy() -> RoutePolicy {
    RoutePolicy::permission(Permission::Evidence).unwrap()
}

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider=Museum,address_type=Address,content=Object,
    address=Address::Object(self.id.clone()),template="museum://objects/{id}",
    parse=|address|match address {Address::Object(id)=>Some(Self{id:id.clone()}),_=>None})]
struct ReadObject {
    id: String,
}

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider=Museum,address_type=Address,content=Object,
    address=Address::Object(self.id.clone()),template="museum://objects/{id}",
    parse=|address|match address {Address::Object(id)=>Some(Self{id:id.clone()}),_=>None})]
struct OtherReadObject {
    id: String,
}

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider=Museum,address_type=Address,content=OntologyDescription,
    address=Address::Description(self.id.clone()),template="museum://descriptions/{id}",
    parse=|address|match address {Address::Description(id)=>Some(Self{id:id.clone()}),_=>None})]
struct ReadDescription {
    id: String,
}

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider=Museum,address_type=Address,content=Object,
    address=Address::Description(self.id.clone()),template="museum://descriptions/{key}",
    parse=|address|match address {Address::Description(id)=>Some(Self{id:id.clone()}),_=>None})]
struct ShadowDescription {
    id: String,
}

fn visible(id: &str) -> Result<(), ErrorData> {
    if id == "hidden" {
        Err(ErrorData::invalid_params(
            "fixture record unavailable",
            None,
        ))
    } else {
        Ok(())
    }
}

fn record_routes<D: DomainServer>(knowledge: bool) -> RoutesBuilder<D>
where
    D::Contract: McpServerContract<Provider = Museum>,
{
    let record = ResourceBuilder::new("Object")
        .reader(|_: D, read: ReadObject, _| async move {
            visible(&read.id)?;
            Ok(Object { name: read.id })
        })
        .policy(policy())
        .cache(ReadCache::Private);
    let record = if knowledge {
        record.knowledge(KnowledgeCollection::parse("museum.objects").unwrap())
    } else {
        record
    };
    Routes::builder(RoutePolicy::Authenticated).template(record)
}

fn with_description<D, R>(
    routes: RoutesBuilder<D>,
    policy: RoutePolicy,
    cache: ReadCache,
) -> RoutesBuilder<D>
where
    D: DomainServer,
    D::Contract: McpServerContract<Provider = Museum>,
    R: veoveo_hub_sdk::definition::TemplateRead<Provider = Museum>,
{
    routes.ontology::<R, ReadDescription, _, _>(
        ResourceBuilder::new("Object description")
            .reader(|_: D, read: ReadDescription, _| async move {
                visible(&read.id)?;
                let id = if read.id == "wrong" {
                    "other"
                } else {
                    &read.id
                };
                let mut result: OntologyDescription = serde_json::from_value(document(id)).unwrap();
                if read.id == "invalid" {
                    result.types.clear();
                }
                Ok(result)
            })
            .policy(policy)
            .cache(cache),
    )
}

struct Search;
impl<D: DomainServer> KnowledgeSearch<D> for Search {
    async fn search(
        &self,
        _: SearchContext<D>,
        _: KnowledgeQuery,
    ) -> Result<Vec<KnowledgeHit>, ToolError> {
        Ok(vec![])
    }
}

static DOCS: LazyLock<ServerDocs> = LazyLock::new(|| {
    ServerDocs::new(Museum::slug())
        .with_doc("agents", "Agents", "# Agents")
        .with_doc("design", "Design", "# Design")
});

macro_rules! fixture {
    ($module:ident, $routes:expr) => {
        mod $module {
            use super::*;
            pub(super) struct Contract;
            #[derive(Clone)]
            pub(super) struct Domain;
            static SETUP: LazyLock<McpServerSetup<Contract>> =
                LazyLock::new(|| McpServerSetup::new().unwrap());
            static ROUTES: LazyLock<Routes<Domain>> = LazyLock::new($routes);
            impl McpServerContract for Contract {
                type Server = Domain;
                type Provider = Museum;
                type Scope = Scope;
                fn scheme() -> ResourceScheme {
                    ResourceScheme::parse("museum").unwrap()
                }
                fn scopes() -> &'static [Scope] {
                    Scope::ALL
                }
                fn documents() -> &'static ServerDocs {
                    &DOCS
                }
                fn server_config() -> ServerConfig {
                    let mut config = ServerConfig::default();
                    config.server_info = Implementation::new("museum", "1");
                    config
                        .capabilities
                        .extensions
                        .get_or_insert_default()
                        .insert(EXTENSION_ID.to_owned(), rmcp::model::JsonObject::new());
                    config
                }
            }
            impl DomainServer for Domain {
                type Contract = Contract;
                fn setup() -> &'static McpServerSetup<Contract> {
                    &SETUP
                }
                fn routes() -> &'static Routes<Self> {
                    &ROUTES
                }
            }
            pub(super) fn hub() -> TestHub {
                TestHub::new(
                    testing::for_domain::<Domain>()
                        .handler(|| Hosted::new(Domain))
                        .build(),
                )
                .granting([grant()])
            }
        }
    };
}
fixture!(plain, || record_routes::<Domain>(false).build());
fixture!(paired, || with_description::<Domain, ReadObject>(
    record_routes::<Domain>(false),
    policy(),
    ReadCache::NoStore
)
.build());
fixture!(both, || with_description::<Domain, ReadObject>(
    record_routes::<Domain>(true),
    policy(),
    ReadCache::NoStore
)
.knowledge(policy(), Search)
.build());

fixture!(metric_only, || metric_tools::<Domain>(
    Routes::builder(RoutePolicy::Authenticated).singleton(
        ReadObject { id: "guide".into() },
        ResourceBuilder::new("Fixture guide")
            .reader(|_: Domain, read: ReadObject, _| async move { Ok(Object { name: read.id }) })
            .policy(policy())
            .cache(ReadCache::Private),
    ),
    false,
    evidence_policy()
)
.tool_resource_meta::<Compute, ReadObject>("example.org/guide", ReadObject { id: "guide".into() })
.ontology_metric::<Compute, Resolve, Evidence>(RUNTIME)
.build());
fixture!(description_and_metric, || metric_tools::<Domain>(
    with_description::<Domain, ReadObject>(
        record_routes::<Domain>(false),
        policy(),
        ReadCache::NoStore
    ),
    false,
    evidence_policy(),
)
.ontology_metric::<Compute, Resolve, Evidence>(RUNTIME)
.build());

fn permission_name(permission: Permission) -> PermissionName {
    PermissionName::parse(permission.as_str()).unwrap()
}

fn metric_grants() -> [PermissionName; 3] {
    [
        grant(),
        permission_name(Permission::Definition),
        permission_name(Permission::Evidence),
    ]
}

#[test]
fn revision_one_capabilities_and_metric_marker_have_strict_wire_types() {
    use veoveo_hub_sdk::hub::HubToolName;
    let capability_schema =
        jsonschema::validator_for(&json!(schemars::schema_for!(OntologyCapability))).unwrap();
    for roles in [
        json!(["description"]),
        json!(["metric"]),
        json!(["description", "metric"]),
        json!(["metric", "description"]),
    ] {
        let value = json!({"revision":1, "roles":roles});
        let capability: OntologyCapability = serde_json::from_value(value.clone()).unwrap();
        capability.validate().unwrap();
        assert!(capability_schema.is_valid(&value));
    }
    for roles in [
        json!([]),
        json!(["metric", "metric"]),
        json!(["metric", "other"]),
    ] {
        let value = json!({"revision":1,"roles":roles});
        assert!(serde_json::from_value::<OntologyCapability>(value.clone()).is_err());
        assert!(!capability_schema.is_valid(&value));
    }
    let tool = |name| HubToolName::parse(name).unwrap();
    let marker = OntologyMetricLink::new(RUNTIME, tool("resolve"), tool("evidence")).unwrap();
    marker.validate(&tool("compute")).unwrap();
    assert_eq!(
        json!(marker),
        json!({"revision":1,"role":"metric","runtime":RUNTIME,"definitionTool":"resolve","evidenceTool":"evidence"})
    );
    let schema =
        jsonschema::validator_for(&json!(schemars::schema_for!(OntologyMetricLink))).unwrap();
    assert!(schema.is_valid(&json!(marker)));
    for (field, replacement) in [
        ("revision", json!(2)),
        ("role", json!("description")),
        ("runtime", json!("")),
        ("runtime", json!("with space")),
        ("evidenceTool", json!("not a name")),
    ] {
        let mut invalid = json!(marker);
        invalid[field] = replacement;
        assert!(serde_json::from_value::<OntologyMetricLink>(invalid).is_err());
    }
    let projected = OntologyMetricLink::new(
        RUNTIME,
        tool("museum__linked__resolve"),
        tool("museum__linked__evidence"),
    )
    .unwrap();
    projected
        .validate(&tool("museum__linked__compute"))
        .unwrap();
    assert!(
        projected
            .validate(&tool("museum__linked__resolve"))
            .is_err()
    );
    assert!(OntologyMetricLink::new(RUNTIME, tool("resolve"), tool("resolve")).is_err());
    assert_eq!(
        OntologyCapability::new(vec![OntologyRole::Metric])
            .unwrap()
            .roles,
        vec![OntologyRole::Metric]
    );
}

#[tokio::test]
async fn metric_discovery_follows_actual_tools_and_all_current_grants() {
    let caller = metric_only::hub().granting(metric_grants());
    let discovery = caller.rpc("server/discover", json!({})).await;
    assert_eq!(
        discovery["result"]["capabilities"]["extensions"][EXTENSION_ID],
        json!({"revision":1,"roles":["metric"]})
    );
    let marker = veoveo_hub_sdk::testing::ontology_metric(&caller, "compute", RUNTIME).await;
    for name in [
        marker.definition_tool.as_str(),
        marker.evidence_tool.as_str(),
        "compute",
    ] {
        let response = caller
            .rpc("tools/call", json!({"name":name,"arguments":{"id":"one"}}))
            .await;
        assert_eq!(
            response["result"]["structuredContent"],
            json!({"name":"one"})
        );
    }
    for missing in [
        permission_name(Permission::Definition),
        permission_name(Permission::Evidence),
    ] {
        let caller = metric_only::hub().granting(
            metric_grants()
                .into_iter()
                .filter(|permission| permission != &missing),
        );
        let listed = caller.rpc("tools/list", json!({})).await;
        let tools = listed["result"]["tools"].as_array().unwrap();
        let computation = tools.iter().find(|tool| tool["name"] == "compute").unwrap();
        assert!(computation["_meta"][EXTENSION_ID].is_null());
        assert_eq!(
            computation["_meta"]["example.org/guide"],
            json!({"resourceUri":"museum://objects/guide"})
        );
        assert_eq!(
            computation["_meta"]["ai.veoveo/tool-resource-links"],
            json!({"extensions":["example.org/guide"]})
        );
        // The allowed native computation remains an ordinary tool.
        let response = caller
            .rpc(
                "tools/call",
                json!({"name":"compute","arguments":{"id":"one"}}),
            )
            .await;
        assert_eq!(
            response["result"]["structuredContent"],
            json!({"name":"one"})
        );
    }
    let no_computation = metric_only::hub()
        .granting([
            permission_name(Permission::Definition),
            permission_name(Permission::Evidence),
        ])
        .rpc("tools/list", json!({}))
        .await;
    assert!(
        !no_computation["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "compute")
    );
    let both = description_and_metric::hub().granting(metric_grants());
    let discovery = both.rpc("server/discover", json!({})).await;
    assert_eq!(
        discovery["result"]["capabilities"]["extensions"][EXTENSION_ID],
        json!({"revision":1,"roles":["description","metric"]})
    );
    veoveo_hub_sdk::testing::ontology_metric(&both, "compute", RUNTIME).await;
    assert_eq!(
        json!(veoveo_hub_sdk::testing::ontology(&both, RECORD, &uri("museum://objects/one")).await),
        document("one")
    );
}

#[test]
#[should_panic(expected = "metric tools must be registered")]
fn missing_metric_tools_are_refused() {
    let _ = Routes::<metric_only::Domain>::builder(RoutePolicy::Authenticated)
        .ontology_metric::<Compute, Resolve, Evidence>(RUNTIME);
}

#[test]
#[should_panic(expected = "invalid ontology metric binding")]
fn self_linked_metric_tools_are_refused() {
    let _ = metric_tools::<metric_only::Domain>(
        Routes::builder(RoutePolicy::Authenticated),
        false,
        evidence_policy(),
    )
    .ontology_metric::<Compute, Compute, Evidence>(RUNTIME);
}

#[test]
#[should_panic(expected = "metric tools must match their registered contracts")]
fn a_metric_binding_cannot_substitute_an_unregistered_type() {
    let _ = metric_tools::<metric_only::Domain>(
        Routes::builder(RoutePolicy::Authenticated),
        false,
        evidence_policy(),
    )
    .ontology_metric::<Compute, OtherResolve, Evidence>(RUNTIME);
}

#[test]
#[should_panic(expected = "metric tools must be synchronous read tools")]
fn a_task_cannot_be_registered_as_a_metric_tool() {
    let _ = metric_tools::<metric_only::Domain>(
        Routes::builder(RoutePolicy::Authenticated),
        true,
        evidence_policy(),
    )
    .ontology_metric::<Compute, Resolve, Evidence>(RUNTIME);
}

#[test]
#[should_panic(expected = "metric tools must be synchronous read tools")]
fn a_write_tool_cannot_be_registered_as_metric_evidence() {
    let _ = metric_tools::<metric_only::Domain>(
        Routes::builder(RoutePolicy::Authenticated),
        false,
        RoutePolicy::permission(Permission::Write).unwrap(),
    )
    .ontology_metric::<Compute, Resolve, Evidence>(RUNTIME);
}

#[test]
#[should_panic(expected = "a computation has one metric binding")]
fn a_repeated_metric_registration_is_refused() {
    let _ = metric_tools::<metric_only::Domain>(
        Routes::builder(RoutePolicy::Authenticated),
        false,
        evidence_policy(),
    )
    .ontology_metric::<Compute, Resolve, Evidence>(RUNTIME)
    .ontology_metric::<Compute, Resolve, Evidence>(RUNTIME);
}

#[test]
#[should_panic(expected = "the ontology extension requires typed ontology registration")]
fn an_untyped_ontology_resource_link_is_refused() {
    let _ = metric_tools::<metric_only::Domain>(
        Routes::builder(RoutePolicy::Authenticated),
        false,
        evidence_policy(),
    )
    .tool_resource_meta::<Compute, ReadObject>(EXTENSION_ID, ReadObject { id: "one".into() });
}

#[tokio::test]
async fn the_ontology_pair_is_discoverable_independently_of_knowledge_search() {
    let hub = paired::hub();
    let description =
        veoveo_hub_sdk::testing::ontology(&hub, RECORD, &uri("museum://objects/one")).await;
    assert_eq!(json!(description), document("one"));
    let plain = plain::hub();
    let discover = plain.rpc("server/discover", json!({})).await;
    assert!(discover["result"]["capabilities"]["extensions"][EXTENSION_ID].is_null());
    let both = both::hub();
    let listed = both.rpc("resources/templates/list", json!({})).await;
    let templates = listed["result"]["resourceTemplates"].as_array().unwrap();
    let ordinary = templates
        .iter()
        .find(|template| template["uriTemplate"] == RECORD)
        .unwrap();
    assert_eq!(
        ordinary["_meta"]["ai.veoveo/knowledge"],
        json!({"collection":"museum.objects"})
    );
    let semantic = templates
        .iter()
        .find(|template| template["uriTemplate"] == DESCRIPTION)
        .unwrap();
    assert_eq!(semantic["mimeType"], MIME_TYPE);
    assert!(semantic["_meta"][EXTENSION_ID].is_null());
    assert_eq!(
        json!(veoveo_hub_sdk::testing::ontology(&both, RECORD, &uri("museum://objects/one")).await),
        document("one")
    );
}

#[tokio::test]
async fn ontology_reads_keep_current_policy_and_refuse_wrong_subjects_or_invalid_output() {
    let caller = paired::hub();
    for id in ["wrong", "invalid", "hidden"] {
        let refused = caller
            .rpc(
                "resources/read",
                json!({"uri":format!("museum://descriptions/{id}")}),
            )
            .await;
        assert!(refused["error"].is_object(), "{refused}");
        assert!(refused["result"].is_null());
    }
    let denied = caller.granting([]);
    let listed = denied.rpc("resources/templates/list", json!({})).await;
    let templates = listed["result"]["resourceTemplates"].as_array().unwrap();
    assert!(!templates.iter().any(|template| {
        template["uriTemplate"] == RECORD || template["uriTemplate"] == DESCRIPTION
    }));
    for address in ["museum://objects/one", "museum://descriptions/one"] {
        let refused = denied.rpc("resources/read", json!({"uri":address})).await;
        assert!(refused["error"].is_object(), "{refused}");
    }
}

#[test]
#[should_panic(expected = "ontology requires a registered ordinary record template")]
fn a_missing_record_route_is_refused() {
    let _ = with_description::<paired::Domain, ReadObject>(
        Routes::builder(RoutePolicy::Authenticated),
        policy(),
        ReadCache::NoStore,
    );
}

#[test]
#[should_panic(expected = "ontology requires the registered ordinary record type")]
fn a_different_record_type_cannot_claim_a_registered_template() {
    let _ = with_description::<paired::Domain, OtherReadObject>(
        record_routes(false),
        policy(),
        ReadCache::NoStore,
    );
}

#[test]
#[should_panic(expected = "ontology description and record require the same policy")]
fn a_description_cannot_use_a_different_access_policy() {
    let _ = with_description::<paired::Domain, ReadObject>(
        record_routes(false),
        RoutePolicy::Authenticated,
        ReadCache::NoStore,
    );
}

#[test]
#[should_panic(expected = "ontology descriptions require no-store")]
fn a_description_cannot_be_cached() {
    let _ = with_description::<paired::Domain, ReadObject>(
        record_routes(false),
        policy(),
        ReadCache::Private,
    );
}

#[test]
#[should_panic(expected = "a record has one ontology description pair")]
fn duplicate_pair_is_refused() {
    let routes = with_description::<paired::Domain, ReadObject>(
        record_routes(false),
        policy(),
        ReadCache::NoStore,
    );
    let _ = with_description::<paired::Domain, ReadObject>(routes, policy(), ReadCache::NoStore);
}

fn shadow<D: DomainServer>(routes: RoutesBuilder<D>) -> RoutesBuilder<D>
where
    D::Contract: McpServerContract<Provider = Museum>,
{
    routes.template(
        ResourceBuilder::new("Shadow")
            .reader(|_: D, read: ShadowDescription, _| async move { Ok(Object { name: read.id }) })
            .policy(policy())
            .cache(ReadCache::Private),
    )
}

#[test]
#[should_panic(expected = "ontology description route overlaps another resource")]
fn an_existing_wildcard_cannot_shadow_the_description() {
    let _ = with_description::<paired::Domain, ReadObject>(
        shadow(record_routes(false)),
        policy(),
        ReadCache::NoStore,
    );
}

#[test]
#[should_panic(expected = "ontology description route overlaps another resource")]
fn a_later_wildcard_cannot_shadow_the_description() {
    let routes = with_description::<paired::Domain, ReadObject>(
        record_routes(false),
        policy(),
        ReadCache::NoStore,
    );
    let _ = shadow(routes);
}
