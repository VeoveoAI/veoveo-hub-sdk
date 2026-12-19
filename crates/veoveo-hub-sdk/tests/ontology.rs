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
        OntologyMetricLink, OntologyReadMarker, OntologyRole, OntologyShape, REFERENCED_BY,
        ShapePath, ShapeProperty, VocabularyIri, ontology_shape, templates_overlap,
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

const SHAPE: &str = include_str!("data/description-shape.jsonld");
const SH_TYPE: &str = "https://schema.org/CreativeWork";
const SH_DIRECT: &str = "http://www.w3.org/ns/prov#wasDerivedFrom";
const SH_REVERSE: &str = "https://schema.org/hasPart";
const SH_TARGET: &str = "http://www.w3.org/ns/shacl#targetClass";
const SH_PROPERTY: &str = "http://www.w3.org/ns/shacl#property";
const SH_PATH: &str = "http://www.w3.org/ns/shacl#path";
const SH_CLASS: &str = "http://www.w3.org/ns/shacl#class";
const SH_INVERSE: &str = "http://www.w3.org/ns/shacl#inversePath";

fn shape_term(value: &str) -> VocabularyIri {
    VocabularyIri::new(value).unwrap()
}
fn reference_shape() -> OntologyShape {
    ontology_shape(
        shape_term(SH_TYPE),
        vec![
            ShapeProperty::new(
                ShapePath::inverse(shape_term(SH_REVERSE)),
                shape_term(SH_TYPE),
            ),
            ShapeProperty::new(
                ShapePath::direct(shape_term(SH_DIRECT)),
                shape_term(SH_TYPE),
            ),
        ],
    )
    .unwrap()
}

#[test]
fn shacl_shape_has_stable_expanded_class_and_directed_paths() {
    let fixture: Value = serde_json::from_str(SHAPE).unwrap();
    let shape = reference_shape();
    assert_eq!(json!(shape), fixture);
    assert_eq!(
        serde_json::from_value::<OntologyShape>(fixture.clone()).unwrap(),
        shape
    );
    assert_eq!(shape.target_class().as_str(), SH_TYPE);
    assert_eq!(shape.properties()[0].path().predicate().as_str(), SH_DIRECT);
    assert!(!shape.properties()[0].path().is_inverse());
    assert!(shape.properties()[1].path().is_inverse());
    assert_eq!(shape.properties()[1].related_class().as_str(), SH_TYPE);
    let schema = json!(schemars::schema_for!(OntologyShape));
    assert!(
        jsonschema::validator_for(&schema)
            .unwrap()
            .is_valid(&fixture)
    );
    let record = template(RECORD);
    let marker = OntologyMarker::new(&record, template(DESCRIPTION))
        .unwrap()
        .with_shape(shape.clone());
    let decoded: OntologyMarker = serde_json::from_value(json!(marker)).unwrap();
    decoded.validate(&record).unwrap();
    assert_eq!(decoded.shape, Some(shape));
    let same = ontology_shape(
        shape_term(SH_TYPE),
        vec![
            ShapeProperty::new(
                ShapePath::inverse(shape_term(SH_DIRECT)),
                shape_term(SH_TYPE),
            ),
            ShapeProperty::new(
                ShapePath::direct(shape_term(SH_DIRECT)),
                shape_term(SH_TYPE),
            ),
        ],
    )
    .unwrap();
    assert!(!same.properties()[0].path().is_inverse());
    assert!(same.properties()[1].path().is_inverse());
}

#[test]
fn shacl_shape_refuses_unsupported_constructs_and_bounds() {
    let fixture: Value = serde_json::from_str(SHAPE).unwrap();
    let mutate = |edit: fn(&mut Value)| {
        let mut value = fixture.clone();
        edit(&mut value);
        value
    };
    for invalid in [
        mutate(|v| v["@context"] = json!("https://example.invalid/context")),
        mutate(|v| v["@id"] = json!("museum://objects/one")),
        mutate(|v| v["@type"] = json!([])),
        mutate(|v| {
            v["@type"] = json!([
                "http://www.w3.org/ns/shacl#NodeShape",
                "https://schema.org/Thing"
            ])
        }),
        mutate(|v| v[SH_TARGET] = json!([])),
        mutate(|v| v[SH_TARGET][0]["@id"] = json!("museum://objects/one")),
        mutate(|v| v[SH_TARGET][0]["@type"] = json!([SH_TYPE])),
        mutate(|v| v[SH_PROPERTY][0][SH_CLASS] = json!([{"@id":SH_TYPE},{"@id":SH_TYPE}])),
        mutate(|v| {
            v[SH_PROPERTY][0]["http://www.w3.org/ns/shacl#minCount"] = json!([{"@value":1}])
        }),
        mutate(|v| v[SH_PROPERTY][1][SH_PATH][0][SH_INVERSE] = json!([])),
        mutate(|v| v[SH_PROPERTY][1][SH_PATH][0]["@id"] = json!(SH_DIRECT)),
        mutate(|v| v[SH_PROPERTY][0][SH_PATH] = json!([{"@list":[{"@id":SH_DIRECT}]}])),
        mutate(|v| {
            v[SH_PROPERTY][1] = v[SH_PROPERTY][0].clone();
        }),
        mutate(|v| v[SH_PROPERTY] = json!(vec![v[SH_PROPERTY][0].clone(); 17])),
        mutate(|v| {
            v[SH_TARGET][0]["@id"] = json!(format!("https://example.test/{}", "a".repeat(8192)))
        }),
    ] {
        assert!(
            serde_json::from_value::<OntologyShape>(invalid.clone()).is_err(),
            "{invalid}"
        );
        let mut marker =
            json!(OntologyMarker::new(&template(RECORD), template(DESCRIPTION)).unwrap());
        marker["shape"] = invalid;
        assert!(serde_json::from_value::<OntologyMarker>(marker).is_err());
    }
    let duplicate = ShapeProperty::new(
        ShapePath::direct(shape_term(SH_DIRECT)),
        shape_term(SH_TYPE),
    );
    assert!(ontology_shape(shape_term(SH_TYPE), vec![duplicate.clone(), duplicate]).is_err());
    let paths = (0..17)
        .map(|index| {
            ShapeProperty::new(
                ShapePath::direct(shape_term(&format!("https://example.test/p{index}"))),
                shape_term(SH_TYPE),
            )
        })
        .collect();
    assert!(ontology_shape(shape_term(SH_TYPE), paths).is_err());
}

#[test]
fn shacl_description_checks_each_present_path_but_not_its_presence() {
    let marker = OntologyMarker::new(&template(RECORD), template(DESCRIPTION))
        .unwrap()
        .with_shape(reference_shape());
    let id = uri("museum://objects/one");
    let check = |doc: Value| marker.check_description(&serde_json::from_value(doc).unwrap(), &id);
    check(document("one")).unwrap();
    check(json!({"@id":id,"@type":[SH_TYPE]})).unwrap();
    let mut extra = document("one");
    extra["https://schema.org/author"] =
        json!([{"@id":"museum://objects/author","@type":["https://schema.org/Person"]}]);
    check(extra).unwrap();
    let mut wrong = document("one");
    wrong["@type"] = json!(["https://schema.org/Person"]);
    assert!(check(wrong).is_err());
    let mut wrong = document("one");
    wrong[SH_DIRECT][0]["@type"] = json!(["https://schema.org/Person"]);
    assert!(check(wrong).is_err());
    let mut wrong = document("one");
    wrong["@reverse"][SH_REVERSE][0]["@type"] = json!(["https://schema.org/Person"]);
    assert!(check(wrong).is_err());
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
fixture!(shaped, || record_routes::<Domain>(false)
    .ontology_shaped::<ReadObject, ReadDescription, _, _>(
        reference_shape(),
        ResourceBuilder::new("Object description")
            .reader(|_: Domain, read: ReadDescription, _| async move {
                visible(&read.id)?;
                let mut value = document(&read.id);
                match read.id.as_str() {
                    "empty" => {
                        value =
                            json!({"@id":format!("museum://objects/{}",read.id),"@type":[SH_TYPE]});
                    }
                    "wrongdirect" => {
                        value[SH_DIRECT][0]["@type"] = json!(["https://schema.org/Person"]);
                    }
                    "wrongreverse" => {
                        value["@reverse"][SH_REVERSE][0]["@type"] =
                            json!(["https://schema.org/Person"]);
                    }
                    _ => (),
                }
                Ok(serde_json::from_value(value).unwrap())
            })
            .policy(policy())
            .cache(ReadCache::NoStore)
    )
    .build());

#[tokio::test]
async fn a_shaped_pair_advertises_the_shape_and_checks_every_read() {
    let hub = shaped::hub();
    let templates = hub.rpc("resources/templates/list", json!({})).await;
    let record = templates["result"]["resourceTemplates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["uriTemplate"] == RECORD)
        .unwrap();
    assert_eq!(
        record["_meta"][EXTENSION_ID]["shape"],
        json!(reference_shape())
    );
    for name in ["one", "empty"] {
        veoveo_hub_sdk::testing::ontology(&hub, RECORD, &uri(&format!("museum://objects/{name}")))
            .await;
    }
    for name in ["wrongdirect", "wrongreverse", "hidden"] {
        let response = hub
            .rpc(
                "resources/read",
                json!({"uri":format!("museum://descriptions/{name}")}),
            )
            .await;
        assert!(response["error"].is_object(), "{response}");
        assert!(response["result"]["_meta"][EXTENSION_ID].is_null());
    }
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
        json!([
            "description",
            "metric",
            "concept",
            "relationships",
            "actions"
        ]),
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
#[should_panic(expected = "a computation has one ontology binding")]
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

// Synthetic definitions and statements served through the actual SDK MCP
// routes. The fixture deliberately emits invalid data for negative checks.
use veoveo_hub_sdk::{
    definition::{CollectionTool, List},
    hub::{HubCallSelection, HubToolName},
    ontology::{
        ActionBinding, ActionChoice, ActionResults, ActionSelection, ArgumentBinding, Concept,
        ConceptQuery, ConceptResolution, ConceptSelector, Direction, Domain as SemanticDomain,
        NativeRevision, NodeReference, OntologyDomains, OntologyRelationships,
        OntologyResultLayout, OntologyResultMarker, RelatedNode, SelectionField, Statement,
        project_result,
    },
};
use veoveo_types::{Collection, LiveKeyset, Pager};

struct Domains;
impl CollectionTool for Domains {
    type Provider = Museum;
    type Collection = OntologyDomains;
    const TOOL: &'static str = "domains";
}
struct Relationships;
impl CollectionTool for Relationships {
    type Provider = Museum;
    type Collection = OntologyRelationships;
    const TOOL: &'static str = "relationships";
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(transparent)]
#[veoveo_hub_sdk::tool(provider=Museum,output=ConceptResolution,name="resolve_concept")]
struct ResolveConcept(ConceptQuery);
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(transparent)]
#[veoveo_hub_sdk::tool(provider=Museum,output=ActionResults,name="eligible_actions")]
struct EligibleActions(ActionSelection);
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider=Museum,output=Object,name="native_action")]
struct NativeAction {
    subject: String,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider=Museum,output=Object,name="another_action")]
struct AnotherAction {
    subject: String,
}

fn term(value: &str) -> VocabularyIri {
    VocabularyIri::new(format!("https://example.test/vocab/{value}")).unwrap()
}
fn binding<T: veoveo_hub_sdk::calls::ToolCall>(action: &str) -> ActionBinding {
    ActionBinding::for_tool::<T>(
        term(action),
        vec![ArgumentBinding {
            field: "subject".into(),
            value: SelectionField::Subject,
        }],
    )
    .unwrap()
}
fn cursor_scope(
    context: &rmcp::service::RequestContext<rmcp::RoleServer>,
) -> Result<String, ErrorData> {
    let identity = veoveo_hub_sdk::hosting::hub_identity(context)?;
    let link = context
        .extensions
        .get::<HubCallSelection>()
        .map(|selection| selection.link.as_str())
        .unwrap_or("direct");
    Ok(format!(
        "{}/{}/{link}",
        identity.actor.id, identity.deployment
    ))
}
fn page_error(_: impl std::fmt::Display) -> ErrorData {
    ErrorData::invalid_params("invalid fixture page", None)
}
fn semantic_routes<D: DomainServer>() -> RoutesBuilder<D>
where
    D::Contract: McpServerContract<Provider = Museum>,
{
    record_routes::<D>(false)
        .collection::<Domains, _, _>(
            "List domains",
            evidence_policy(),
            |_: D, request: List<Domains>, context| async move {
                let scope = cursor_scope(&context)?;
                let pager = Pager::<OntologyDomains>::new(
                    scope,
                    *request.selection().filters(),
                    request.selection().limit(),
                    LiveKeyset,
                    request.selection().cursor(),
                )
                .map_err(page_error)?;
                pager
                    .select([SemanticDomain {
                        domain: term("domain"),
                        scope: term("scope"),
                        label: "Objects".into(),
                        owner: uri("museum://objects/collection"),
                    }])
                    .map_err(page_error)
            },
        )
        .tool::<ResolveConcept, _, _>(
            "Resolve concept",
            policy(),
            |_: D, request: ResolveConcept, _| async move {
                let query = request.0;
                let concept = Concept {
                    domain: term("domain"),
                    scope: term("scope"),
                    term: term("object"),
                    label: "Object".into(),
                    resource: uri("museum://objects/one"),
                    revision: NativeRevision::new("rev-one").unwrap(),
                    types: vec![term("class")],
                };
                if let ConceptSelector::Label { label } = &query.selector
                    && label == "invalid"
                {
                    return Ok(ConceptResolution::Exact { concept });
                }
                if query
                    .revision
                    .as_ref()
                    .is_some_and(|revision| revision != &concept.revision)
                {
                    return Ok(ConceptResolution::Missing);
                }
                Ok(ConceptResolution::Exact { concept })
            },
        )
        .ontology_concept::<ResolveConcept, Domains>()
        .collection::<Relationships, _, _>(
            "Read relationships",
            policy(),
            |_: D, request: List<Relationships>, context| async move {
                let filters = request.selection().filters().clone();
                let parts = filters.subject.components().unwrap();
                visible(&parts.path_segments().next().unwrap())?;
                let selected = RelatedNode {
                    id: filters.subject.clone(),
                    types: vec![term("class")],
                    referenced_by: vec![],
                };
                let related = |id| RelatedNode {
                    id: uri(id),
                    types: vec![term("class")],
                    referenced_by: vec![NodeReference {
                        id: uri("museum://objects/evidence"),
                    }],
                };
                let mut statements = vec![
                    Statement {
                        subject: related("museum://objects/two"),
                        predicate: term("rel"),
                        object: selected.clone(),
                        citations: vec![NodeReference {
                            id: uri("foreign://records/source"),
                        }],
                    },
                    Statement {
                        subject: related("museum://objects/three"),
                        predicate: term("rel"),
                        object: selected,
                        citations: vec![],
                    },
                ];
                if filters.direction == Direction::Outgoing {
                    for statement in &mut statements {
                        std::mem::swap(&mut statement.subject, &mut statement.object);
                    }
                }
                if filters.subject == uri("museum://objects/invalid") {
                    statements[0].object = related("museum://objects/other");
                }
                statements.sort_by_key(OntologyRelationships::key);
                let pager = Pager::<OntologyRelationships>::new(
                    cursor_scope(&context)?,
                    filters,
                    request.selection().limit(),
                    LiveKeyset,
                    request.selection().cursor(),
                )
                .map_err(page_error)?;
                pager.select(statements).map_err(page_error)
            },
        )
        .ontology_relationships::<Relationships>()
        .tool::<NativeAction, _, _>("Native action", policy(), |_: D, _request, _| async move {
            panic!("the reader must never invoke the target")
        })
        .tool::<AnotherAction, _, _>(
            "Another native action",
            RoutePolicy::permission(Permission::Write).unwrap(),
            |_: D, _request, _| async move { panic!("the reader must never invoke the target") },
        )
        .tool::<EligibleActions, _, _>(
            "Eligible actions",
            policy(),
            |_: D, request: EligibleActions, _| async move {
                let selection = request.0;
                let parts = selection.subject.components().unwrap();
                visible(&parts.path_segments().next().unwrap())?;
                let mut bindings = vec![
                    binding::<NativeAction>("act"),
                    binding::<AnotherAction>("other"),
                ];
                if selection.subject == uri("museum://objects/invalid") {
                    bindings[0].target_tool = HubToolName::parse("unregistered").unwrap();
                }
                Ok(ActionResults {
                    choices: bindings
                        .into_iter()
                        .map(|binding| ActionChoice {
                            binding,
                            selection: selection.clone(),
                        })
                        .collect(),
                })
            },
        )
        .ontology_actions::<EligibleActions>()
        .ontology_action::<EligibleActions, NativeAction>(binding::<NativeAction>("act"))
        .ontology_action::<EligibleActions, AnotherAction>(binding::<AnotherAction>("other"))
}
fixture!(semantic, || semantic_routes::<Domain>().build());

#[tokio::test]
async fn semantic_roles_check_current_companions_subjects_and_native_actions() {
    let caller = semantic::hub().granting([grant(), permission_name(Permission::Evidence)]);
    let discovery = caller.rpc("server/discover", json!({})).await;
    assert_eq!(
        discovery["result"]["capabilities"]["extensions"][EXTENSION_ID],
        json!({"revision":1,"roles":["concept","relationships","actions"]})
    );
    let list = caller.rpc("tools/list", json!({})).await;
    let tools = list["result"]["tools"].as_array().unwrap();
    let marker = |name: &str| {
        tools.iter().find(|tool| tool["name"] == name).unwrap()["_meta"][EXTENSION_ID].clone()
    };
    assert_eq!(marker("resolve_concept")["domainTool"], "domains");
    assert_eq!(marker("relationships")["role"], "relationships");
    let actions = marker("eligible_actions");
    assert_eq!(actions["bindings"].as_array().unwrap().len(), 1);
    assert_eq!(actions["bindings"][0]["targetTool"], "native_action");
    let domain = caller
        .rpc(
            "tools/call",
            json!({"name":"domains","arguments":{"limit":1}}),
        )
        .await;
    assert_eq!(
        domain["result"]["_meta"][EXTENSION_ID],
        json!({"revision":1,"layout":"domains"})
    );
    assert_eq!(
        domain["result"]["structuredContent"]["items"][0]["owner"],
        "museum://objects/collection"
    );
    let query =
        |label: &str| json!({"selector":{"kind":"label","label":label},"revision":"rev-one"});
    let result = caller
        .rpc(
            "tools/call",
            json!({"name":"resolve_concept","arguments":query("Object")}),
        )
        .await;
    assert_eq!(result["result"]["structuredContent"]["status"], "exact");
    assert_eq!(result["result"]["_meta"][EXTENSION_ID]["layout"], "concept");
    let missing=caller.rpc("tools/call",json!({"name":"resolve_concept","arguments":{"selector":{"kind":"label","label":"Object"},"revision":"rev-other"}})).await;
    assert_eq!(missing["result"]["structuredContent"]["status"], "missing");
    let bad = caller
        .rpc(
            "tools/call",
            json!({"name":"resolve_concept","arguments":query("invalid")}),
        )
        .await;
    assert_eq!(bad["error"]["code"], -32603);
    let no_domain = semantic::hub();
    let list = no_domain.rpc("tools/list", json!({})).await;
    let resolver = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "resolve_concept")
        .unwrap();
    assert!(resolver["_meta"][EXTENSION_ID].is_null());
    assert!(
        no_domain
            .rpc(
                "tools/call",
                json!({"name":"resolve_concept","arguments":query("Object")})
            )
            .await["error"]
            .is_object()
    );
    let select = |subject: &str| json!({"subject":subject});
    let allowed = caller
        .rpc(
            "tools/call",
            json!({"name":"eligible_actions","arguments":select("museum://objects/one")}),
        )
        .await;
    assert_eq!(
        allowed["result"]["structuredContent"]["choices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        allowed["result"]["structuredContent"]["choices"][0]["binding"]["targetTool"],
        "native_action"
    );
    let marker = OntologyResultMarker::new(OntologyResultLayout::Actions);
    let projected = project_result(
        marker,
        allowed["result"]["structuredContent"].clone(),
        &HubToolName::parse("eligible_actions").unwrap(),
        |_| Ok(uri("museum://team/objects/one")),
        |target| {
            (target.as_str() == "native_action")
                .then(|| HubToolName::parse("museum__team__native_action").unwrap())
        },
    )
    .unwrap();
    assert_eq!(
        projected["choices"][0]["binding"]["targetTool"],
        "museum__team__native_action"
    );
    assert_eq!(
        projected["choices"][0]["selection"]["subject"],
        "museum://team/objects/one"
    );
    let dropped = project_result(
        marker,
        allowed["result"]["structuredContent"].clone(),
        &HubToolName::parse("eligible_actions").unwrap(),
        |id| Ok(id.clone()),
        |_| None,
    )
    .unwrap();
    assert_eq!(dropped["choices"], json!([]));
    let bad_statement=caller.rpc("tools/call",json!({"name":"relationships","arguments":{"filters":{"subject":"museum://objects/invalid","direction":"incoming"}}})).await;
    assert_eq!(bad_statement["error"]["code"], -32603);
    for subject in [
        "museum://objects/invalid",
        "museum://objects/hidden",
        "foreign://objects/one",
    ] {
        assert!(
            caller
                .rpc(
                    "tools/call",
                    json!({"name":"eligible_actions","arguments":select(subject)})
                )
                .await["error"]
                .is_object(),
            "{subject}"
        );
    }
}

#[tokio::test]
async fn linked_reader_normalizes_actual_mcp_metadata_and_fences_cursors() {
    use veoveo_hub_sdk::registration::{RepositoryGrant, RepositoryId};
    let caller = semantic::hub().linked_repository(RepositoryGrant {
        repository: RepositoryId::parse("0123456789abcdef0123456789abcdef").unwrap(),
        actions: Default::default(),
    });
    let request = |subject: &str, link: &str, cursor: Option<&Value>| {
        let mut arguments = json!({"filters":{"subject":subject,"direction":"incoming","predicate":"https://example.test/vocab/rel"},"limit":1});
        if let Some(cursor) = cursor {
            arguments["cursor"] = cursor.clone();
        }
        json!({"name":"relationships","arguments":arguments,"_meta":{"ai.veoveo/hub":{"link":link}}})
    };
    let response = caller
        .rpc(
            "tools/call",
            request("museum://team/objects/one", "team", None),
        )
        .await;
    let result = &response["result"];
    assert!(
        response["error"].is_null() && result["structuredContent"]["items"].is_array(),
        "{response}"
    );
    assert_eq!(
        result["structuredContent"]["items"][0]["object"]["@id"],
        "museum://objects/one"
    );
    let cursor = &result["structuredContent"]["nextCursor"];
    assert!(cursor.is_string(), "{response}");
    let next = caller
        .rpc(
            "tools/call",
            request("museum://team/objects/one", "team", Some(cursor)),
        )
        .await;
    assert!(
        next["error"].is_null() && next["result"]["structuredContent"]["items"].is_array(),
        "{next}"
    );
    assert_eq!(
        next["result"]["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(next["result"]["structuredContent"]["nextCursor"].is_null());
    for wrong in [
        request("museum://other/objects/one", "team", None),
        request("museum://team/objects/other", "team", Some(cursor)),
        request("museum://other/objects/one", "other", Some(cursor)),
    ] {
        assert!(caller.rpc("tools/call", wrong).await["error"].is_object());
    }
    let mut missing = request("museum://team/objects/one", "team", None);
    missing.as_object_mut().unwrap().remove("_meta");
    assert!(caller.rpc("tools/call", missing).await["error"].is_object());
    assert!(
        semantic::hub()
            .rpc(
                "tools/call",
                request("museum://team/objects/one", "team", None)
            )
            .await["error"]
            .is_object()
    );
    let marker: OntologyResultMarker =
        serde_json::from_value(result["_meta"][EXTENSION_ID].clone()).unwrap();
    assert_eq!(marker.layout, OntologyResultLayout::Relationships);
    let projected = project_result(
        marker,
        result["structuredContent"].clone(),
        &HubToolName::parse("relationships").unwrap(),
        |id| {
            Ok(if let Some(rest) = id.as_str().strip_prefix("museum://") {
                uri(&format!("museum://team/{rest}"))
            } else {
                id.clone()
            })
        },
        |_| None,
    )
    .unwrap();
    assert_eq!(
        projected["items"][0]["object"]["@id"],
        "museum://team/objects/one"
    );
    assert_eq!(
        projected["items"][0]["predicate"],
        "https://example.test/vocab/rel"
    );
    assert_eq!(projected["nextCursor"], *cursor);
    let projected_next = project_result(
        marker,
        next["result"]["structuredContent"].clone(),
        &HubToolName::parse("relationships").unwrap(),
        |id| {
            Ok(if let Some(rest) = id.as_str().strip_prefix("museum://") {
                uri(&format!("museum://team/{rest}"))
            } else {
                id.clone()
            })
        },
        |_| None,
    )
    .unwrap();
    assert_eq!(
        projected_next["nextCursor"],
        next["result"]["structuredContent"]["nextCursor"]
    );
    assert_eq!(
        projected_next["items"][0]["citations"][0]["@id"],
        "foreign://records/source"
    );
    assert_eq!(
        projected_next["items"][0]["subject"][REFERENCED_BY][0]["@id"],
        "museum://team/objects/evidence"
    );
}

#[test]
#[should_panic(expected = "duplicate ontology action")]
fn action_setup_rejects_duplicate_semantic_binding() {
    semantic_routes::<semantic::Domain>()
        .ontology_action::<EligibleActions, NativeAction>(binding::<NativeAction>("act"));
}
#[test]
#[should_panic(expected = "action bindings require explicitly declared string input fields")]
fn action_setup_rejects_unbound_argument_field() {
    let invalid = ActionBinding::for_tool::<NativeAction>(
        term("invalid"),
        vec![ArgumentBinding {
            field: "nested.subject".into(),
            value: SelectionField::Subject,
        }],
    )
    .unwrap();
    semantic_routes::<semantic::Domain>().ontology_action::<EligibleActions, NativeAction>(invalid);
}

#[test]
fn reserved_tail_pairs_preserve_segment_boundaries_and_refuse_mode_changes() {
    let record = template("museum://models/{collection}/{+path}");
    let description = template("museum://model-descriptions/{collection}/{+path}");
    let marker = OntologyMarker::new(&record, description.clone()).unwrap();
    let member = uri("museum://models/collection/vendor/white%20rose");
    let meaning = uri("museum://model-descriptions/collection/vendor/white%20rose");
    assert_eq!(marker.description_uri(&record, &member).unwrap(), meaning);
    assert_eq!(marker.record_uri(&record, &meaning).unwrap(), member);
    for bad in [
        "museum://models/collection",
        "museum://models/collection/",
        "museum://models/collection/vendor//item",
        "museum://models/collection/vendor/../item",
        "museum://models/collection/vendor%2Fitem",
        "museum://models/collection/vendor%5Citem",
        "museum://models/collection/vendor/item?view=other",
        "museum://models/collection/vendor/item#fragment",
    ] {
        assert!(marker.description_uri(&record, &uri(bad)).is_err(), "{bad}");
    }
    for incompatible in [
        "museum://model-descriptions/{+collection}",
        "museum://model-descriptions/{path}/{+collection}",
        "museum://model-descriptions/{collection}/{path}",
        "museum://models/{collection}/vendor/{+path}",
    ] {
        assert!(
            OntologyMarker::new(&record, template(incompatible)).is_err(),
            "{incompatible}"
        );
    }
    for overlap in [
        "museum://models/{name}/{+other}",
        "museum://models/collection/vendor/{item}",
        "museum://models/{name}/{+other}{?view}",
    ] {
        assert!(
            templates_overlap(&record, &template(overlap)).unwrap(),
            "{overlap}"
        );
    }
    assert!(
        templates_overlap(
            &template("museum://models/collection/{vendor}/{item}"),
            &record
        )
        .unwrap()
    );
    assert!(
        !templates_overlap(
            &template("museum://models/one/{+path}"),
            &template("museum://models/two/{+path}")
        )
        .unwrap()
    );
    assert!(!templates_overlap(&record, &description).unwrap());
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TailAddress {
    Record(Vec<String>),
    Description(Vec<String>),
}
impl ResourceAddress for TailAddress {
    type Error = veoveo_types::IdentifierError;
    fn parse(uri: &ResourceUri) -> Result<Self, Self::Error> {
        let invalid = || Self::Error::new(uri.as_str(), "invalid fixture tail");
        let parts = uri.components().map_err(|_| invalid())?;
        if parts.scheme() != "museum" || parts.has_query() {
            return Err(invalid());
        }
        let segments = parts
            .path_segments()
            .map(|segment| segment.into_owned())
            .collect::<Vec<_>>();
        if segments.is_empty()
            || segments.iter().any(|segment| {
                segment.is_empty()
                    || segment.contains(['/', '\\'])
                    || matches!(segment.as_str(), "." | "..")
            })
        {
            return Err(invalid());
        }
        match parts.authority() {
            "tails" => Ok(Self::Record(segments)),
            "tail-descriptions" => Ok(Self::Description(segments)),
            _ => Err(invalid()),
        }
    }
    fn to_uri(&self) -> Result<ResourceUri, Self::Error> {
        let (root, segments) = match self {
            Self::Record(path) => ("museum://tails", path),
            Self::Description(path) => ("museum://tail-descriptions", path),
        };
        let invalid = || Self::Error::new(root, "invalid fixture tail");
        let mut builder = veoveo_types::ResourceUriBuilder::new(root).map_err(|_| invalid())?;
        for segment in segments {
            builder =
                builder.segment(veoveo_types::UriSegment::new(segment).map_err(|_| invalid())?);
        }
        builder.build().map_err(|_| invalid())
    }
}
#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider=Museum,address_type=TailAddress,content=Object,address=TailAddress::Record(self.path.clone()),template="museum://tails/{+path}",parse=|address|match address{TailAddress::Record(path)=>Some(Self{path:path.clone()}),_=>None})]
struct ReadTail {
    path: Vec<String>,
}
#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider=Museum,address_type=TailAddress,content=OntologyDescription,address=TailAddress::Description(self.path.clone()),template="museum://tail-descriptions/{+path}",parse=|address|match address{TailAddress::Description(path)=>Some(Self{path:path.clone()}),_=>None})]
struct DescribeTail {
    path: Vec<String>,
}
fixture!(tail_pair, || Routes::builder(RoutePolicy::Authenticated)
    .template::<ReadTail, _, _>(
        ResourceBuilder::new("Tail record")
            .reader(|_: Domain, read: ReadTail, _| async move {
                Ok(Object {
                    name: read.path.join("/"),
                })
            })
            .policy(policy())
            .cache(ReadCache::Private)
    )
    .ontology::<ReadTail, DescribeTail, _, _>(
        ResourceBuilder::new("Tail description")
            .reader(|_: Domain, read: DescribeTail, _| async move {
                let id = TailAddress::Record(read.path)
                    .to_uri()
                    .map_err(|_| ErrorData::invalid_params("invalid fixture tail", None))?;
                Ok(OntologyDescription {
                    id,
                    types: vec![term("class")],
                    direct: Default::default(),
                    reverse: Default::default(),
                })
            })
            .policy(policy())
            .cache(ReadCache::NoStore)
    )
    .build());

#[tokio::test]
async fn hosted_terminal_tail_description_uses_the_native_typed_route() {
    let caller = tail_pair::hub();
    let record = uri("museum://tails/vendor/model/white%20rose");
    let description =
        veoveo_hub_sdk::testing::ontology(&caller, "museum://tails/{+path}", &record).await;
    assert_eq!(description.id, record);
    let denied = tail_pair::hub()
        .granting([])
        .rpc(
            "resources/read",
            json!({"uri":"museum://tail-descriptions/vendor/model/white%20rose"}),
        )
        .await;
    assert!(denied["error"].is_object());
}
