#![cfg(feature = "native-lore")]

//! The CLI as a Computer runs it: the Computer template's environment names the Hub,
//! the `computer` profile and the variable holding the owner's credential placeholder,
//! which the sandbox's proxy replaces. A local server records every request it gets.

use std::sync::{Arc, Mutex};

use axum::{
    Router,
    extract::{Request, State},
    http::{StatusCode, header},
};
use rmcp::{
    ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ErrorData, ListSkillsResult,
        MetaObject, PaginatedRequestParams, ServerCapabilities, ServerConfig, Skill,
        SkillFrontmatter, SkillResource, SkillResources,
    },
    service::{RequestContext, RoleServer},
    transport::streamable_http_server::StreamableHttpService,
};
use serde_json::{Value, json};
use veoveo_hub_sdk::hub::{
    HUB_META_KEY, HubDiscovery, HubDiscoveryFailure, HubDiscoveryFailureCode, HubDiscoverySurface,
    HubMeta,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    path: String,
    authorization: Option<String>,
}

type Ledger = Arc<Mutex<Vec<Seen>>>;

async fn record(State(ledger): State<Ledger>, request: Request) -> StatusCode {
    ledger.lock().unwrap().push(Seen {
        path: request.uri().path().to_owned(),
        authorization: request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    });
    StatusCode::FORBIDDEN
}

async fn hub() -> (String, Ledger) {
    let ledger = Ledger::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(record).with_state(ledger.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (origin, ledger)
}

/// The CLI with the Computer template's environment and nothing else of the caller's.
fn in_a_computer(origin: &str, arguments: &[&str]) -> tokio::process::Command {
    let home = std::env::temp_dir().join(format!(
        "veoveo-cli-computer-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_veoveo"));
    command
        .args(arguments)
        .env_remove("VEOVEO_CLI_KEY_DIRECTORY")
        .env_remove("VEOVEO_CLI_GRANT_DIRECTORY")
        .env_remove("VEOVEO_CLI_CONNECT")
        .env_remove("XDG_CONFIG_HOME")
        .env("HOME", home)
        .env("VEOVEO_CLI_HUB", origin)
        .env("VEOVEO_CLI_PROFILE", "computer")
        .env("VEOVEO_CLI_BEARER_ENV", "COMPUTER_HUB_REFERENCE")
        .env(
            "COMPUTER_HUB_REFERENCE",
            "openshell:resolve:env:COMPUTER_HUB_REFERENCE",
        )
        .env("HF_TOKEN", "hf-token");
    command
}

#[tokio::test]
async fn hub_commands_use_the_computer_profile_with_the_placeholder_as_bearer() {
    let (origin, ledger) = hub().await;
    let output = in_a_computer(&origin, &["tools"]).output().await.unwrap();
    // The recording server refuses every request, so the listing fails after its attempt.
    assert!(!output.status.success());
    let seen = ledger.lock().unwrap().clone();
    assert!(!seen.is_empty(), "the CLI sent no request");
    for request in &seen {
        assert_eq!(request.path, "/mcp/computer", "{request:?}");
        assert_eq!(
            request.authorization.as_deref(),
            Some("Bearer openshell:resolve:env:COMPUTER_HUB_REFERENCE"),
            "{request:?}"
        );
    }
}

#[tokio::test]
async fn logout_and_ask_say_they_do_not_apply_and_contact_nothing() {
    let (origin, ledger) = hub().await;
    for arguments in [&["logout"][..], &["ask", "What time is it in Tokyo?"]] {
        let output = in_a_computer(&origin, arguments).output().await.unwrap();
        assert!(!output.status.success(), "{arguments:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.contains(&format!("`{}` does not apply here", arguments[0]))
                && error.contains("COMPUTER_HUB_REFERENCE"),
            "{error}"
        );
    }
    assert_eq!(*ledger.lock().unwrap(), Vec::<Seen>::new());
}

#[derive(Clone)]
struct SkillsCatalog {
    provider_unavailable: bool,
}

fn visible_skill(name: &str) -> Skill {
    let uri = format!("skill://guides/{name}/SKILL.md");
    Skill::new(
        &uri,
        SkillFrontmatter::new(name, "A caller-visible guide."),
        SkillResources::Files(vec![SkillResource::from_bytes(&uri, b"guide")]),
    )
}

impl ServerHandler for SkillsCatalog {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_resources()
                .enable_skills()
                .build(),
        )
    }

    async fn list_skills(
        &self,
        request: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListSkillsResult, ErrorData> {
        Ok(match request.and_then(|params| params.cursor).as_deref() {
            None => {
                let mut page = ListSkillsResult::with_all_items(vec![visible_skill("intro")]);
                page.next_cursor = Some("filtered".into());
                page
            }
            Some("filtered") => {
                // This page has no caller-visible skill. A grant-based omission is silent.
                let mut page = ListSkillsResult::with_all_items(Vec::new());
                page.next_cursor = Some("last".into());
                if self.provider_unavailable {
                    let mut meta = MetaObject::new();
                    let failure = HubDiscoveryFailure {
                        server: "library".parse().unwrap(),
                        surface: HubDiscoverySurface::Skills,
                        code: HubDiscoveryFailureCode::UpstreamUnavailable,
                    };
                    meta.0.insert(
                        HUB_META_KEY.into(),
                        serde_json::to_value(HubMeta {
                            discovery: HubDiscovery::new([failure]),
                        })
                        .unwrap(),
                    );
                    page.meta = Some(meta);
                }
                page
            }
            Some("last") => ListSkillsResult::with_all_items(vec![visible_skill("reference")]),
            Some(_) => return Err(ErrorData::invalid_params("unexpected Skills cursor", None)),
        })
    }
}

#[tokio::test]
async fn skills_reports_a_later_page_failure_and_keeps_grant_omissions_silent() {
    for provider_unavailable in [true, false] {
        let service = StreamableHttpService::new(
            move || {
                Ok(SkillsCatalog {
                    provider_unavailable,
                })
            },
            veoveo_hub_sdk::stateless_session_manager(),
            veoveo_hub_sdk::canonical_streamable_http_server_config(),
        );
        let app = Router::new().nest_service("/mcp/computer", service);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let output = in_a_computer(&origin, &["--json", "skills"])
            .output()
            .await
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        let skills: Vec<Skill> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(skills, [visible_skill("intro"), visible_skill("reference")]);
        let warning = if provider_unavailable {
            "the Hub could not list the Skills of `library`: UpstreamUnavailable\n"
        } else {
            ""
        };
        assert_eq!(stderr, warning);
    }
}

#[derive(Clone)]
struct RepositoryAndFactory {
    factory: Value,
}

impl ServerHandler for RepositoryAndFactory {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let arguments = request.arguments.unwrap_or_default();
        let result = match request.name.as_ref() {
            "repo__list_files" if arguments.is_empty() => json!({
                "repositories": [
                    {"id": "0123456789abcdef0123456789abcdef", "name": "Fixture models"}
                ]
            }),
            "console__factory" if arguments.get("scope") == Some(&json!("own")) => {
                self.factory.clone()
            }
            _ => {
                return Err(ErrorData::invalid_params(
                    "unexpected tool or arguments",
                    None,
                ));
            }
        };
        Ok(CallToolResponse::Complete(CallToolResult::structured(
            result,
        )))
    }
}

#[tokio::test]
async fn repositories_and_factory_keep_the_computer_bearer_on_the_mcp_endpoint() {
    let factory = json!({
        "repositories": [{
            "id": "0123456789abcdef0123456789abcdef",
            "title": "Fixture models",
            "server": "sim",
            "instances": [{
                "branch": "main",
                "link": null,
                "health": "healthy",
                "detail": null
            }]
        }],
        "people": [{"name": "fixture-private-person"}]
    });
    let served = RepositoryAndFactory {
        factory: factory.clone(),
    };
    let service = StreamableHttpService::new(
        move || Ok(served.clone()),
        veoveo_hub_sdk::stateless_session_manager(),
        veoveo_hub_sdk::canonical_streamable_http_server_config(),
    );
    let app =
        Router::new()
            .nest_service("/mcp/computer", service)
            .layer(axum::middleware::from_fn(
                |request: Request, next: axum::middleware::Next| async move {
                    let uri = request
                        .extensions()
                        .get::<axum::extract::OriginalUri>()
                        .map_or_else(|| request.uri(), |original| &original.0);
                    assert_eq!(uri.path(), "/mcp/computer");
                    assert_eq!(
                        request.headers().get(header::AUTHORIZATION).unwrap(),
                        "Bearer openshell:resolve:env:COMPUTER_HUB_REFERENCE"
                    );
                    next.run(request).await
                },
            ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let login = in_a_computer(&origin, &["--json", "--non-interactive", "login"])
        .output()
        .await
        .unwrap();
    assert!(
        login.status.success(),
        "{}",
        String::from_utf8_lossy(&login.stderr)
    );
    let session: Value = serde_json::from_slice(&login.stdout).unwrap();
    assert_eq!(session["managed"], true);
    assert_eq!(session["profile"], "computer");
    assert!(!String::from_utf8_lossy(&login.stdout).contains("COMPUTER_HUB_REFERENCE"));

    let catalog = in_a_computer(&origin, &["--json", "lore", "repositories"])
        .env(
            "LORE_ACCESS_TOKEN",
            "openshell:resolve:env:LORE_ACCESS_TOKEN",
        )
        .output()
        .await
        .unwrap();
    assert!(
        catalog.status.success(),
        "{}",
        String::from_utf8_lossy(&catalog.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&catalog.stdout).unwrap(),
        json!({"repositories": [
            {"id": "0123456789abcdef0123456789abcdef", "name": "Fixture models"}
        ]})
    );

    let json = in_a_computer(&origin, &["--json", "factory", "list"])
        .output()
        .await
        .unwrap();
    assert!(
        json.status.success(),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&json.stdout).unwrap(),
        factory
    );

    let human = in_a_computer(&origin, &["factory", "list"])
        .output()
        .await
        .unwrap();
    assert!(
        human.status.success(),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    let summary = String::from_utf8(human.stdout).unwrap();
    assert!(summary.contains("Fixture models") && summary.contains("main  healthy  sim"));
    assert!(!summary.contains("fixture-private-person"));
}
