#![cfg(feature = "testing")]

use rmcp::model::{Implementation, ServerConfig, SkillResources};
use serde_json::json;
use std::sync::{
    Arc, LazyLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use veoveo_hub_sdk::{
    calls::ProviderContract,
    docs::ServerDocs,
    hosting::{DomainServer, Hosted, RoutePolicy, Routes, testing},
    registration::{Access, PermissionDefinition, RequirementTarget, RouteAccess},
    server_contract::{McpServerContract, McpServerSetup},
    skills::{ScopedSkill, ServerSkills, SkillPackageId},
};
use veoveo_skills::{EmbeddedFile, EmbeddedSkill};
use veoveo_types::{PermissionName, ResourceScheme, ResourceUri, ServerSlug};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
#[vocabulary(scope)]
enum TestScope {
    #[vocabulary(rename = "catalog:read")]
    Read,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
enum TestPermission {
    #[vocabulary(rename = "catalog.skills.read")]
    Read,
}
impl PermissionDefinition for TestPermission {
    fn resource(self) -> &'static str {
        "catalog.skills"
    }

    fn access(self) -> Access {
        Access::Read
    }
}

struct Provider;
impl ProviderContract for Provider {
    fn slug() -> ServerSlug {
        ServerSlug::parse("catalog").unwrap()
    }
}

#[derive(Clone)]
struct Domain {
    allowed_at_source: Arc<AtomicBool>,
    loads: Arc<AtomicUsize>,
}

fn current(domain: &Domain, name: &str) -> Option<ScopedSkill> {
    domain.loads.fetch_add(1, Ordering::Relaxed);
    if name != "private-skill" || !domain.allowed_at_source.load(Ordering::Relaxed) {
        return None;
    }
    Some(
        ScopedSkill::from_files(
            SkillPackageId::parse("models-1").unwrap(),
            name,
            [
                (
                    "SKILL.md".to_owned(),
                    b"---\nname: private-skill\ndescription: Authorized package.\n---\n".to_vec(),
                ),
                ("references/steps.md".to_owned(), b"# Steps\n".to_vec()),
            ],
        )
        .unwrap(),
    )
}

static FIXED_FILES: [EmbeddedFile; 1] = [EmbeddedFile {
    path: "SKILL.md",
    bytes: b"---\nname: fixed\ndescription: Fixed skill.\n---\n",
    digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    size: 44,
}];
static FIXED: [EmbeddedSkill; 1] = [EmbeddedSkill {
    name: "fixed",
    frontmatter: r#"{"name":"fixed","description":"Fixed skill."}"#,
    files: &FIXED_FILES,
}];

struct Contract;
impl McpServerContract for Contract {
    type Server = Domain;
    type Provider = Provider;
    type Scope = TestScope;

    fn scheme() -> ResourceScheme {
        ResourceScheme::parse("catalog").unwrap()
    }

    fn scopes() -> &'static [TestScope] {
        &[TestScope::Read]
    }

    fn documents() -> &'static ServerDocs {
        static DOCS: LazyLock<ServerDocs> = LazyLock::new(|| {
            ServerDocs::new(Provider::slug())
                .with_doc("agents", "Agents", "# Agents")
                .with_doc("design", "Design", "# Design")
        });
        &DOCS
    }

    fn skills() -> &'static ServerSkills {
        static SKILLS: LazyLock<ServerSkills> =
            LazyLock::new(|| ServerSkills::embedded(Provider::slug(), &FIXED).unwrap());
        &SKILLS
    }

    fn server_config() -> ServerConfig {
        let mut config = ServerConfig::default();
        config.server_info = Implementation::new("catalog", "1");
        config
    }
}

impl DomainServer for Domain {
    type Contract = Contract;

    fn setup() -> &'static McpServerSetup<Contract> {
        static SETUP: LazyLock<McpServerSetup<Contract>> =
            LazyLock::new(|| McpServerSetup::new().unwrap());
        &SETUP
    }

    fn routes() -> &'static Routes<Self> {
        static ROUTES: LazyLock<Routes<Domain>> = LazyLock::new(|| {
            Routes::builder(RoutePolicy::Authenticated)
                .scoped_skills(
                    RoutePolicy::permission(TestPermission::Read).unwrap(),
                    |domain, _| async move {
                        Ok(current(&domain, "private-skill")
                            .iter()
                            .map(ScopedSkill::manifest)
                            .collect())
                    },
                    |domain, address, _| async move { Ok(current(&domain, address.name())) },
                )
                .build()
        });
        &ROUTES
    }
}

#[tokio::test]
async fn manifests_and_files_follow_current_source_authority() {
    let allowed_at_source = Arc::new(AtomicBool::new(true));
    let loads = Arc::new(AtomicUsize::new(0));
    let domain = Domain {
        allowed_at_source: allowed_at_source.clone(),
        loads: loads.clone(),
    };
    let hub = testing::TestHub::new(
        testing::for_domain::<Domain>()
            .handler(move || Hosted::new(domain.clone()))
            .build(),
    )
    .granting([PermissionName::parse("catalog.skills.read").unwrap()]);
    let address = "skill://catalog/~package/models-1/private-skill/SKILL.md";
    let attachment = "skill://catalog/~package/models-1/private-skill/references/steps.md";

    let listed = hub.rpc("skills/list", json!({})).await;
    assert_eq!(listed["result"]["cacheScope"], "private", "{listed}");
    assert_eq!(listed["result"]["ttlMs"], 0);
    let visible = listed["result"]["skills"].as_array().unwrap();
    assert_eq!(visible.len(), 2);
    assert_eq!(visible[0]["uri"], "skill://catalog/fixed/SKILL.md");
    assert_eq!(visible[1]["uri"], address);

    let result = hub.rpc("skills/get", json!({"uri": address})).await;
    assert_eq!(result["result"]["skill"], visible[1], "{result}");
    let manifest: rmcp::model::Skill = serde_json::from_value(visible[1].clone()).unwrap();
    let SkillResources::Files(files) = manifest.resources else {
        panic!("expected a complete manifest");
    };
    let result = hub.rpc("resources/read", json!({"uri": attachment})).await;
    assert_eq!(result["result"]["ttlMs"], 0, "{result}");
    let file = files.iter().find(|entry| entry.uri == attachment).unwrap();
    file.verify(
        result["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .as_bytes(),
    )
    .unwrap();

    let calls = loads.load(Ordering::Relaxed);
    let denied = hub.token_granting([]);
    let (_, list) = hub.rpc_with("skills/list", json!({}), Some(&denied)).await;
    assert_eq!(list["result"]["skills"].as_array().unwrap().len(), 1);
    for (method, uri) in [("skills/get", address), ("resources/read", attachment)] {
        let (_, refused) = hub
            .rpc_with(method, json!({"uri": uri}), Some(&denied))
            .await;
        assert!(refused.get("error").is_some(), "{refused}");
    }
    assert_eq!(loads.load(Ordering::Relaxed), calls);

    allowed_at_source.store(false, Ordering::Relaxed);
    let revoked = hub.rpc("skills/list", json!({})).await;
    assert_eq!(revoked["result"]["skills"].as_array().unwrap().len(), 1);
    for (method, uri) in [("skills/get", address), ("resources/read", attachment)] {
        let result = hub.rpc(method, json!({"uri": uri})).await;
        assert!(result.get("error").is_some(), "{result}");
    }
    let foreign = hub
        .rpc(
            "resources/read",
            json!({"uri": "skill://foreign/private-skill/SKILL.md"}),
        )
        .await;
    assert!(foreign.get("error").is_some(), "{foreign}");
}

#[test]
fn scoped_skill_authorization_covers_nested_files_and_refuses_foreign_templates() {
    let mut declaration = Domain::routes().authorization();
    let owner = Provider::slug();
    let scheme = Contract::scheme();
    declaration.check(&owner, &scheme).unwrap();
    let uri =
        ResourceUri::new("skill://catalog/~package/models-1/private-skill/references/testing.md")
            .unwrap();
    assert_eq!(
        declaration.access(RequirementTarget::Resource(&uri)),
        Some(&RouteAccess::Permission(
            PermissionName::parse("catalog.skills.read").unwrap()
        ))
    );
    let foreign = ServerSlug::parse("foreign").unwrap();
    declaration.requirements.resource_templates.insert(
        veoveo_hub_sdk::skills::scoped_template(&foreign),
        RouteAccess::Authenticated,
    );
    assert!(declaration.check(&owner, &scheme).is_err());
}
