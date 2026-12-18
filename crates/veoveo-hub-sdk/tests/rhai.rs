//! The Rhai contract through ordinary hosted MCP discovery and typed routes.
//! This fixture supplies synthetic binding metadata and validation results.
use std::{num::NonZeroU32, sync::LazyLock};

use rmcp::{
    ServerHandler,
    model::{Implementation, ServerConfig},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use veoveo_hub_sdk::{
    calls::ProviderContract,
    docs::ServerDocs,
    hosting::{
        DomainServer, Hosted, ReadCache, ResourceBuilder, RoutePolicy, Routes, RoutesBuilder,
        testing::{self, TestHub},
    },
    registration::{Access, PermissionDefinition},
    rhai::{
        Diagnostic, DiagnosticPhase, EXTENSION_ID, Effect, EntryPoint, ModuleImports, RhaiContext,
        RhaiConvention, RhaiToolLink, ScriptSource, ScriptValidation,
    },
    server_contract::{McpServerContract, McpServerSetup},
    tool_resource_links::TOOL_RESOURCE_LINKS_META,
};
use veoveo_types::{
    PermissionName, ResourceProfile, ResourceProfileSpec, ResourceRouteError, ResourceScheme,
    ServerSlug,
};

const CONTEXT: &str = "editor://rhai/edit";

struct Editor;
impl ProviderContract for Editor {
    fn slug() -> ServerSlug {
        ServerSlug::parse("editor").unwrap()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
#[vocabulary(scope)]
enum Scope {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
enum Permission {
    #[vocabulary(rename = "editor.scripts.run")]
    Run,
    #[vocabulary(rename = "editor.scripts.read")]
    Read,
    #[vocabulary(rename = "editor.scripts.validate")]
    Validate,
}
impl PermissionDefinition for Permission {
    fn resource(self) -> &'static str {
        "editor.script"
    }
    fn access(self) -> Access {
        match self {
            Self::Run => Access::Write,
            Self::Read | Self::Validate => Access::Read,
        }
    }
}
fn policy(permission: Permission) -> RoutePolicy {
    RoutePolicy::permission(permission).unwrap()
}
fn grant(permission: Permission) -> PermissionName {
    PermissionName::parse(permission.as_str()).unwrap()
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Editor, output = ScriptValidation, name = "edit")]
struct Edit {
    script: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Editor, output = ScriptValidation, name = "validate")]
struct Validate {
    script: String,
}

// An unregistered request type can name a registered route. It must not be
// accepted as the proof of that route's contract.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Editor, output = ScriptValidation, name = "validate")]
struct OtherValidate {
    script: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Editor, output = ScriptValidation, name = "bad_validate")]
struct BadValidate {
    script: String,
    extra: bool,
}

#[veoveo_types::resource_address(routes(ContextAddresses), schema = derived, wire, parse = borrowed, display)]
enum ContextAddress {
    #[resource(template = "editor://rhai/edit")]
    Context,
}
struct ContextAddresses;
impl ResourceProfile for ContextAddresses {
    type Error = ResourceRouteError;
    const PROFILE: ResourceProfileSpec<Self::Error> = ResourceProfileSpec {
        route_error: |_, error| error,
    };
}

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider = Editor, address_type = ContextAddress,
    content = RhaiContext, address = ContextAddress::Context)]
struct ReadContext;

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider = Editor, address_type = ContextAddress,
    content = RhaiContext, address = ContextAddress::Context)]
struct OtherReadContext;

fn context() -> RhaiContext {
    RhaiContext {
        convention: RhaiConvention::Rhai,
        context: "editor.edit".to_owned(),
        entry_points: vec![
            EntryPoint {
                name: "main".to_owned(),
                parameters: vec![],
                result: "Dynamic".to_owned(),
                optional: false,
            },
            EntryPoint {
                name: "hook".to_owned(),
                parameters: vec![],
                result: "()".to_owned(),
                optional: true,
            },
        ],
        module_imports: ModuleImports::Disabled,
        max_source_bytes: NonZeroU32::new(1024).unwrap(),
        effects: vec![Effect {
            phase: "edit".to_owned(),
            operation: "replace".to_owned(),
            description: "Replace a fixture value".to_owned(),
        }],
        bindings: json!({"functions": []}),
    }
}

fn valid() -> ScriptValidation {
    ScriptValidation {
        valid: true,
        diagnostics: vec![],
    }
}

fn validation(source: &str) -> ScriptValidation {
    if source == "fixture" {
        valid()
    } else {
        ScriptValidation {
            valid: false,
            diagnostics: vec![Diagnostic {
                phase: DiagnosticPhase::EntryPoint,
                message: "fixture diagnostic".to_owned(),
                line: Some(1),
                column: Some(2),
            }],
        }
    }
}

static DOCS: LazyLock<ServerDocs> = LazyLock::new(|| {
    ServerDocs::new(Editor::slug())
        .with_doc("agents", "Agents", "# Agents")
        .with_doc("design", "Design", "# Design")
});

fn edit<D: DomainServer>() -> RoutesBuilder<D>
where
    D::Contract: McpServerContract<Provider = Editor>,
{
    Routes::builder(RoutePolicy::Authenticated).tool::<Edit, _, _>(
        "Edit",
        policy(Permission::Run),
        |_, _, _| async { Ok(valid()) },
    )
}

fn routes<D: DomainServer>() -> RoutesBuilder<D>
where
    D::Contract: McpServerContract<Provider = Editor>,
{
    edit::<D>()
        .tool::<Validate, _, _>(
            "Validate",
            policy(Permission::Validate),
            |_, request, _| async move { Ok(validation(&request.script)) },
        )
        .singleton(
            ReadContext,
            ResourceBuilder::new("Context")
                .reader(|_: D, _, _| async { Ok(context()) })
                .policy(policy(Permission::Read))
                .cache(ReadCache::Private),
        )
}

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
                type Provider = Editor;
                type Scope = Scope;
                fn scheme() -> ResourceScheme {
                    ResourceScheme::parse("editor").unwrap()
                }
                fn scopes() -> &'static [Scope] {
                    Scope::ALL
                }
                fn documents() -> &'static ServerDocs {
                    &DOCS
                }
                fn server_config() -> ServerConfig {
                    let mut config = ServerConfig::default();
                    config.server_info = Implementation::new("editor", "1");
                    // Explicit configuration cannot advertise an unsupported extension.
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
        }
    };
}

fixture!(linked, || {
    routes::<Domain>()
        .rhai::<Edit, _, Validate>(ReadContext)
        .tool_resource_meta::<Edit, _>("org.example/context", ReadContext)
        .build()
});
fixture!(unlinked, || routes::<Domain>().build());

fn hub() -> TestHub {
    TestHub::new(
        testing::for_domain::<linked::Domain>()
            .handler(|| Hosted::new(linked::Domain))
            .build(),
    )
}

fn tool<'a>(response: &'a Value, name: &str) -> Option<&'a Value> {
    response["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
}

#[test]
fn setup_advertises_only_the_typed_links() {
    let setup = linked::Domain::setup();
    assert_eq!(
        setup
            .server_config()
            .capabilities
            .extensions
            .as_ref()
            .unwrap()[EXTENSION_ID],
        rmcp::model::JsonObject::new()
    );
    assert!(
        unlinked::Domain::setup()
            .server_config()
            .capabilities
            .extensions
            .as_ref()
            .is_none_or(|extensions| !extensions.contains_key(EXTENSION_ID))
    );
}

#[tokio::test]
async fn discovered_context_and_validator_are_the_ordinary_typed_routes() {
    let hub = hub().granting([
        grant(Permission::Run),
        grant(Permission::Read),
        grant(Permission::Validate),
    ]);
    assert_eq!(
        veoveo_hub_sdk::testing::rhai(&hub, "edit", "fixture", "wrong").await,
        context()
    );
    let discovered = hub.rpc("tools/list", json!({})).await;
    let metadata = &tool(&discovered, "edit").unwrap()["_meta"];
    let link: RhaiToolLink = serde_json::from_value(metadata[EXTENSION_ID].clone()).unwrap();
    assert_eq!(link.resource_uri.as_str(), CONTEXT);
    assert_eq!(link.validation_tool.as_str(), "validate");
    assert_eq!(
        metadata["org.example/context"],
        json!({"resourceUri": CONTEXT})
    );
    assert_eq!(
        metadata[TOOL_RESOURCE_LINKS_META],
        json!({"extensions": [EXTENSION_ID, "org.example/context"]})
    );
    assert!(tool(&discovered, "validate").is_some());
    // Internal lookup carries no caller-specific metadata.
    assert!(
        Hosted::new(linked::Domain)
            .get_tool("edit")
            .unwrap()
            .meta
            .is_none()
    );
}

#[tokio::test]
async fn every_link_target_requires_current_grants() {
    for (grants, context_readable, validator_callable) in [
        (
            vec![grant(Permission::Run), grant(Permission::Read)],
            true,
            false,
        ),
        (
            vec![grant(Permission::Run), grant(Permission::Validate)],
            false,
            true,
        ),
    ] {
        let hub = hub().granting(grants);
        let tools = hub.rpc("tools/list", json!({})).await;
        let edit = tool(&tools, "edit").unwrap();
        assert!(edit["_meta"][EXTENSION_ID].is_null());
        assert_eq!(tool(&tools, "validate").is_some(), validator_callable);
        assert_eq!(
            edit["_meta"]["org.example/context"]["resourceUri"] == CONTEXT,
            context_readable
        );
        let read = hub.rpc("resources/read", json!({"uri": CONTEXT})).await;
        assert_eq!(read["error"].is_null(), context_readable);
        let result = hub
            .rpc(
                "tools/call",
                json!({"name":"validate","arguments":{"script":"fixture"}}),
            )
            .await;
        assert_eq!(
            result["result"]["structuredContent"] == json!(valid()),
            validator_callable
        );
    }
    let tools = hub()
        .granting([grant(Permission::Read), grant(Permission::Validate)])
        .rpc("tools/list", json!({}))
        .await;
    assert!(tool(&tools, "edit").is_none());
    let plain = TestHub::new(
        testing::for_domain::<unlinked::Domain>()
            .handler(|| Hosted::new(unlinked::Domain))
            .build(),
    )
    .granting([
        grant(Permission::Run),
        grant(Permission::Read),
        grant(Permission::Validate),
    ]);
    let discovery = plain.rpc("server/discover", json!({})).await;
    assert!(discovery["result"]["capabilities"].is_object());
    assert!(discovery["result"]["capabilities"]["extensions"][EXTENSION_ID].is_null());
    let tools = plain.rpc("tools/list", json!({})).await;
    assert!(tool(&tools, "edit").unwrap()["_meta"][EXTENSION_ID].is_null());
}

#[test]
fn shared_wire_schemas_require_optional_and_closed_source() {
    let document = json!(context());
    let schema = serde_json::to_value(schemars::schema_for!(RhaiContext)).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&document));
    for wrong_value in [None, Some(json!("true")), Some(json!(null))] {
        let mut malformed = document.clone();
        let entry = malformed["entryPoints"][0].as_object_mut().unwrap();
        match wrong_value {
            Some(value) => {
                entry.insert("optional".to_owned(), value);
            }
            None => {
                entry.remove("optional");
            }
        }
        assert!(!validator.is_valid(&malformed));
        assert!(serde_json::from_value::<RhaiContext>(malformed).is_err());
    }
    let mut unknown = document.clone();
    unknown["entryPoints"][0]["unknownOptional"] = json!(true);
    assert!(!validator.is_valid(&unknown));
    assert!(serde_json::from_value::<RhaiContext>(unknown).is_err());
    let mut wrong_convention = document.clone();
    wrong_convention["convention"] = json!("org.example/rhai");
    assert!(!validator.is_valid(&wrong_convention));
    assert!(serde_json::from_value::<RhaiContext>(wrong_convention).is_err());
    let mut wrong_resolver = document;
    wrong_resolver["moduleImports"] = json!("anything");
    assert!(!validator.is_valid(&wrong_resolver));
    assert!(serde_json::from_value::<RhaiContext>(wrong_resolver).is_err());
    let source = serde_json::to_value(schemars::schema_for!(ScriptSource)).unwrap();
    let validator = jsonschema::validator_for(&source).unwrap();
    assert!(validator.is_valid(&json!({"script": ""})));
    for invalid in [
        json!({}),
        json!({"script":true}),
        json!({"script":"a","extra":false}),
    ] {
        assert!(!validator.is_valid(&invalid));
        assert!(serde_json::from_value::<ScriptSource>(invalid).is_err());
    }
}

#[test]
#[should_panic(expected = "the Rhai extension requires typed Rhai registration")]
fn the_pilot_generic_link_is_refused() {
    let _ = routes::<linked::Domain>().tool_resource_meta::<Edit, _>(EXTENSION_ID, ReadContext);
}

#[test]
#[should_panic(expected = "tool metadata links require a declared fixed resource")]
fn a_dangling_context_is_refused() {
    let _ = edit::<linked::Domain>().rhai::<Edit, _, Validate>(ReadContext);
}

#[test]
#[should_panic(expected = "the Rhai validator must be registered")]
fn a_dangling_validator_is_refused() {
    let _ = edit::<linked::Domain>()
        .singleton(
            ReadContext,
            ResourceBuilder::new("Context")
                .reader(|_: linked::Domain, _, _| async { Ok(context()) })
                .policy(policy(Permission::Read))
                .cache(ReadCache::Private),
        )
        .rhai::<Edit, _, Validate>(ReadContext);
}

#[test]
#[should_panic(expected = "the Rhai context must match the registered singleton contract")]
fn a_different_context_contract_with_the_same_address_is_refused() {
    let _ = routes::<linked::Domain>().rhai::<Edit, _, Validate>(OtherReadContext);
}

#[test]
#[should_panic(expected = "the Rhai validator must match the registered tool contract")]
fn a_different_validator_contract_with_the_same_name_is_refused() {
    let _ = routes::<linked::Domain>().rhai::<Edit, _, OtherValidate>(ReadContext);
}

#[test]
#[should_panic(expected = "the Rhai validator requires one script string argument")]
fn an_incompatible_validator_input_schema_is_refused() {
    let _ = routes::<linked::Domain>()
        .tool::<BadValidate, _, _>(
            "Bad validator",
            policy(Permission::Validate),
            |_, _, _| async { Ok(valid()) },
        )
        .rhai::<Edit, _, BadValidate>(ReadContext);
}

#[test]
#[should_panic(expected = "the Rhai validator must be a synchronous read tool")]
fn a_write_validator_is_refused() {
    let _ = edit::<linked::Domain>()
        .tool::<Validate, _, _>("Validator", policy(Permission::Run), |_, _, _| async {
            Ok(valid())
        })
        .singleton(
            ReadContext,
            ResourceBuilder::new("Context")
                .reader(|_: linked::Domain, _, _| async { Ok(context()) })
                .policy(policy(Permission::Read))
                .cache(ReadCache::Private),
        )
        .rhai::<Edit, _, Validate>(ReadContext);
}

#[test]
#[should_panic(expected = "a tool links one Rhai context")]
fn duplicated_typed_link_is_refused() {
    let _ = routes::<linked::Domain>()
        .rhai::<Edit, _, Validate>(ReadContext)
        .rhai::<Edit, _, Validate>(ReadContext);
}
