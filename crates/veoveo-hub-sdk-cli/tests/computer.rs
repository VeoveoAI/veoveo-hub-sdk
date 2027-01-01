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
        .env_remove("VEOVEO_CLI_CONTEXT")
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
    factory: Arc<dyn Fn() -> Value + Send + Sync>,
}

impl ServerHandler for RepositoryAndFactory {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, ErrorData> {
        let schema = json!({"type": "object"}).as_object().unwrap().clone();
        Ok(rmcp::model::ListToolsResult::with_all_items(vec![
            rmcp::model::Tool::new("console__factory", "Read Factory inventory", schema.clone()),
            rmcp::model::Tool::new("repo__activity", "Read pushed changes", schema),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let arguments = request.arguments.unwrap_or_default();
        let result = match request.name.as_ref() {
            "repo__list_files" if arguments.is_empty() => json!({"nextCursor":"another-page"}),
            "repo__list_files" if arguments.get("cursor") == Some(&json!("another-page")) => {
                json!({
                    "repositories": [
                        {"id": "0123456789abcdef0123456789abcdef", "name": "Fixture models"}
                    ]
                })
            }
            "console__factory" if arguments.get("scope") == Some(&json!("own")) => (self.factory)(),
            "console__computer" if arguments.is_empty() => {
                json!({"computer": "fixture", "sandbox": "ready", "updated": {"from": "v1", "to": "v2"}})
            }
            "console__computer" if arguments.get("restart") == Some(&json!(true)) => {
                json!({"computer": "fixture", "sandbox": "restarting"})
            }
            "repo__activity" if arguments.get("limit") == Some(&json!(3)) => {
                json!({"pushes": [], "nextCursor": "fixture-cursor"})
            }
            "console__repository_access"
                if arguments.get("repository")
                    == Some(&json!("0123456789abcdef0123456789abcdef")) =>
            {
                json!({"repository": "0123456789abcdef0123456789abcdef", "access": []})
            }
            "console__status" if arguments.get("branch") == Some(&json!("main")) => {
                json!({"appliedRevision": "fixture-revision", "repository": arguments["repository"]})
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

async fn serve_factory(factory: impl Fn() -> Value + Send + Sync + 'static) -> String {
    let served = RepositoryAndFactory {
        factory: Arc::new(factory),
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

    origin
}

#[tokio::test]
async fn factory_wait_checks_the_selected_runner_near_the_deadline() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    let repository = "0123456789abcdef0123456789abcdef";
    let program = "ab".repeat(32);
    let linked = "cd".repeat(32);
    let origin = serve_factory({
        let program = program.clone();
        let linked = linked.clone();
        move || {
            let stale = count.fetch_add(1, Ordering::Relaxed) < 2;
            let content = if stale { "ef".repeat(32) } else { linked.clone() };
            json!({"repositories":[{"id":repository,"instances":[{
                "branch":"main","link":"second","detail":{"status":{
                    "appliedRevision":program,"servingRevision":program,
                    "runner":{"link":"second","linkedRevision":linked,"servingLinkedRevision":content}
                }}
            }]}]})
        }
    }).await;
    let command = |revision: &str, seconds: &str| {
        in_a_computer(
            &origin,
            &[
                "--json",
                "factory",
                "wait",
                repository,
                "main",
                "--revision",
                &program,
                "--link",
                "second",
                "--linked-revision",
                revision,
                "--seconds",
                seconds,
            ],
        )
    };

    // The normal two and four second sleeps would consume this entire wait.
    let ready = command(&linked, "6").output().await.unwrap();
    let result: Value = serde_json::from_slice(&ready.stdout).unwrap();
    assert!(ready.status.success(), "{result}");
    assert_eq!(result["runner"]["servingLinkedRevision"], linked);
    assert_eq!(reads.load(Ordering::Relaxed), 3);

    let stale = command(&"ef".repeat(32), "1").output().await.unwrap();
    let result: Value = serde_json::from_slice(&stale.stdout).unwrap();
    assert!(!stale.status.success());
    assert_eq!(result["error"]["code"], "timeout");
    assert_eq!(result["error"]["retryable"], true);
    assert_eq!(reads.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn repositories_and_factory_keep_the_computer_bearer_on_the_mcp_endpoint() {
    let factory = json!({
        "caller": "fixture-principal",
        "routes": [],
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
    let origin = serve_factory({
        let factory = factory.clone();
        move || factory.clone()
    })
    .await;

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

    for (args, key, expected) in [
        (&["whoami"][..], "caller", json!("fixture-principal")),
        (&["status"][..], "caller", json!("fixture-principal")),
        (
            &["computer", "status"][..],
            "updated",
            json!({"from": "v1", "to": "v2"}),
        ),
        (&["computer", "restart"][..], "sandbox", json!("restarting")),
        (
            &["lore", "activity", "--limit", "3"][..],
            "nextCursor",
            json!("fixture-cursor"),
        ),
        (
            &["lore", "access", "Fixture models"][..],
            "access",
            json!([]),
        ),
        (&["doctor"][..], "status", json!(0)),
    ] {
        let mut command = vec!["--json"];
        command.extend_from_slice(args);
        let output = in_a_computer(&origin, &command).output().await.unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result[key], expected, "{args:?}: {result}");
    }

    // Full diagnostics still perform Hub discovery if the managed native credential
    // or recipient is absent. They do not switch to a stored personal identity.
    let scratch = tempfile::tempdir().unwrap();
    let output = in_a_computer(
        &origin,
        &[
            "--json",
            "--non-interactive",
            "--timeout",
            "20",
            "doctor",
            "--all",
            "--repository",
            "Fixture models",
        ],
    )
    .current_dir(scratch.path())
    .env_remove("VEOVEO_LORE_REMOTE")
    .env_remove("LORE_IDENTITY")
    .env_remove("LORE_ACCESS_TOKEN")
    .env("LORE_AUTH_PATH", scratch.path().join("auth"))
    .env("LORE_GLOBAL_PATH", scratch.path().join("global"))
    .output()
    .await
    .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["error"]["code"], "diagnostic_failed");
    let checks = result["checks"].as_array().unwrap();
    let check = |name: &str| checks.iter().find(|check| check["name"] == name).unwrap();
    assert_eq!(check("hub_auth")["outcome"], "passed");
    assert_eq!(check("mcp_discovery")["detail"]["tools"], 2);
    assert_eq!(check("checkout")["code"], "no_checkout");
    assert_eq!(check("lore_identity")["outcome"], "failed");
    assert_eq!(check("repository_access")["outcome"], "skipped");
    assert!(!result.to_string().contains("openshell:resolve"));
    assert!(!result.to_string().contains("fixture-principal"));

    let output = in_a_computer(&origin, &["--json", "capabilities", "pushed"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        result,
        json!([{ "name": "repo__activity", "description": "Read pushed changes" }])
    );

    let scratch = tempfile::TempDir::new().unwrap();
    let local = |args: &[&str]| {
        let mut command = in_a_computer(&origin, args);
        command
            .current_dir(scratch.path())
            .env("LORE_GLOBAL_PATH", scratch.path().join("global"))
            .env("LORE_AUTH_PATH", scratch.path().join("auth"))
            .env("LORE_USE_SERVICE", "0");
        command
    };
    let init = local(&["--json", "lore", "init", "work"])
        .output()
        .await
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let repo: Value = serde_json::from_slice(&init.stdout).unwrap();
    let status = local(&["--json", "factory", "status"])
        .current_dir(scratch.path().join("work"))
        .output()
        .await
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let instance: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(instance["repository"], repo["events"][0]["data"]["id"]);
}

#[tokio::test]
async fn computer_refusal_keeps_the_selected_profile_and_shows_the_owner_route() {
    #[derive(Clone)]
    struct Refusal(Arc<Mutex<Vec<Value>>>);

    impl ServerHandler for Refusal {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
        }

        async fn call_tool(
            &self,
            request: CallToolRequestParams,
            _: RequestContext<RoleServer>,
        ) -> Result<CallToolResponse, ErrorData> {
            assert_eq!(request.name.as_ref(), "console__computer");
            self.0
                .lock()
                .unwrap()
                .push(json!(request.arguments.unwrap_or_default()));
            Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                rmcp::model::ContentBlock::text("private provider diagnostic"),
            ])))
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    let service = StreamableHttpService::new(
        move || Ok(Refusal(record.clone())),
        veoveo_hub_sdk::stateless_session_manager(),
        veoveo_hub_sdk::canonical_streamable_http_server_config(),
    );
    let app = Router::new().nest_service("/mcp/selected", service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    for action in ["status", "restart"] {
        let output = in_a_computer(&origin, &["--json", "computer", action])
            .env("VEOVEO_CLI_PROFILE", "selected")
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
        let response = serde_json::from_slice::<Value>(&output.stdout).unwrap();
        let message = response["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("selected") && message.contains(&format!("{origin}/computer/status"))
        );
        assert!(!response.to_string().contains("private provider diagnostic"));
        assert_eq!(response["error"]["retryable"], false);
    }
    assert_eq!(
        *seen.lock().unwrap(),
        vec![json!({}), json!({"restart":true})]
    );
}
