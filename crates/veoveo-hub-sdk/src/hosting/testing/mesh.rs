//! An in-process Hub for calls between servers.
//!
//! [`TestMesh`] binds a loopback listener, registers servers with their authorization
//! declarations and gives each the [`ServerCalls`] its handlers call through. Started,
//! it serves the two Hub endpoints those calls use: the token endpoint, which
//! performs the RFC 8693 exchange with the Hub's narrowing, and the profile's MCP
//! endpoint, which routes each call to its provider with a delegated forwarded token.
//! Routes a test adds with [`TestMesh::hub_route`] stand for the Hub's own routes: the
//! mesh admits an exchanged token there as the Hub does and hands the handler its
//! [`ExchangedIdentity`]. The test user reaches a server with [`RunningMesh::call`].
//!
//! ```ignore
//! let mut mesh = TestMesh::bind().await;
//! let calls = mesh.register(relay::authorization()?);
//! mesh.register(ledger::authorization()?);
//! mesh.serve(testing::for_domain::<RelayDomain>().calls(calls).handler(relay::hosted).build());
//! mesh.serve(testing::for_domain::<LedgerDomain>().handler(ledger::hosted).build());
//! let mesh = mesh.granting(permissions).start();
//! let answer = mesh.call("relay", "relay_inspect", json!({})).await;
//! ```
//!
//! The mesh judges a Task subject live by asking the Task's server for it, where the
//! Hub reads core's Task runtime.
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use axum::{
    Form, Router,
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderMap, Request, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::post,
};
use chrono::{TimeDelta, Utc};
use serde::Deserialize;
use tower::ServiceExt;
use veoveo_types::{OAuthClientId, PermissionName, ResourceScheme, ServerSlug};

use super::{
    TEST_HOST, TEST_PROTOCOL_VERSION, access_token_trust, authority, principal, signing_key,
};
use crate::{
    ActingServer, DelegatedCaller, DelegationContext, ExchangeGrant, ExchangedIdentity,
    ExchangedTokenVerifier, ForwardedRequest, HubInternalTokenIssuer, HubInternalTokenVerifier,
    HubProfileId, HubRequestContext, MAX_DELEGATION_DEPTH, OAuthClientId as ClientId, OpaqueTaskId,
    TokenIssuer,
    calls::{
        ACCESS_TOKEN_TOKEN_TYPE, TASK_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE, TokenErrorCode,
        TokenErrorResponse, TokenExchangeResponse,
    },
    hosting::{HostedServer, ServerCalls},
    hub::HubToolName,
    identity::AccessTokenSubject,
    registration::{
        AuthorizationDeclaration, ClientMetadata, GrantType, PermissionsDetail,
        RegistrationDeclaration, ResourceIndicator, ServerEndpoint, ServerPublicKey, ServerVersion,
        assertion::{CLIENT_ASSERTION_TYPE, verify_client_assertion},
        statement::ServerKeyPair,
    },
};

/// The profile every mesh call goes through.
pub const MESH_PROFILE: &str = "operations";
/// The longest an exchanged token lives for a Task subject.
const TASK_DELEGATION: TimeDelta = TimeDelta::minutes(5);
/// The longest a child Task acts for its caller, as the Hub records it.
const CHILD_DELEGATION: TimeDelta = TimeDelta::days(7);

struct Registered {
    declaration: AuthorizationDeclaration,
    /// Whether the registration holds the token exchange grant.
    exchanges: bool,
    client: OAuthClientId,
    key: ServerPublicKey,
    router: Option<(Router, String)>,
}

/// A Task a server created for a caller through the mesh. A child Task, one another
/// server's call created, holds that call's servers in its caller's delegation context
/// and names the Task its call came from, which cancelling cascades from.
#[derive(Clone)]
struct Route {
    server: ServerSlug,
    caller: DelegatedCaller,
    parent: Option<String>,
}

type Catalog = Arc<dyn Fn(&ExchangedIdentity) -> Vec<rmcp::model::Resource> + Send + Sync>;
struct Shared {
    catalog: Option<Catalog>,
    base: url::Url,
    issuer: HubInternalTokenIssuer,
    exchanged: ExchangedTokenVerifier,
    servers: BTreeMap<ServerSlug, Registered>,
    grants: BTreeSet<PermissionName>,
    routes: parking_lot::Mutex<HashMap<String, Route>>,
    assertions: parking_lot::Mutex<HashSet<String>>,
}

/// An in-process Hub that routes calls between registered servers.
pub struct TestMesh {
    catalog: Option<Catalog>,
    listener: tokio::net::TcpListener,
    base: url::Url,
    servers: BTreeMap<ServerSlug, Registered>,
    grants: BTreeSet<PermissionName>,
    hub: Router,
}

impl TestMesh {
    /// Binds a loopback listener for the mesh's token and MCP endpoints.
    pub async fn bind() -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the mesh binds a loopback port");
        let base = url::Url::parse(&format!(
            "http://{}",
            listener.local_addr().expect("a bound address")
        ))
        .expect("a loopback URL");
        Self {
            catalog: None,
            listener,
            base,
            servers: BTreeMap::new(),
            grants: BTreeSet::new(),
            hub: Router::new(),
        }
    }

    /// Supply the Hub's projected resource catalog for each authenticated list.
    pub fn resource_catalog(
        &mut self,
        catalog: impl Fn(&ExchangedIdentity) -> Vec<rmcp::model::Resource> + Send + Sync + 'static,
    ) {
        self.catalog = Some(Arc::new(catalog));
    }
    /// The mesh's origin, where its token endpoint and profile live.
    pub fn base(&self) -> &url::Url {
        &self.base
    }

    /// Registers a server with `declaration` under the slug its permissions name, and
    /// returns the calls its handlers and Tasks make through the mesh.
    pub fn register(&mut self, declaration: AuthorizationDeclaration) -> ServerCalls {
        let slug = declaration
            .permissions
            .first()
            .map(|permission| permission.permission.namespace().to_owned())
            .and_then(|namespace| ServerSlug::parse(namespace).ok())
            .expect("a registered server declares at least one permission");
        self.register_server(slug, declaration)
    }

    /// Registers a server under `slug` with `declaration`, for a server that declares no
    /// permission, and returns the calls its handlers and Tasks make through the mesh.
    pub fn register_server(
        &mut self,
        slug: ServerSlug,
        declaration: AuthorizationDeclaration,
    ) -> ServerCalls {
        let key = ServerKeyPair::generate().expect("a server key");
        let client = OAuthClientId::parse(format!("{slug}-mesh")).expect("a client identifier");
        let metadata = ClientMetadata::new(
            key.public_key().clone(),
            RegistrationDeclaration {
                deployment: crate::hosting::testing::deployment_id(),
                slug: slug.clone(),
                uri_scheme: ResourceScheme::parse(slug.as_str()).expect("a scheme"),
                version: ServerVersion::new("0.1.0").expect("a version"),
                endpoint: ServerEndpoint::new(
                    url::Url::parse(super::TEST_RESOURCE).expect("the test resource"),
                )
                .expect("an endpoint"),
                // The mesh routes no public route; a declared app origin requirement
                // implies the app origin, as the Hub's rules require.
                surfaces: declaration.requirements.app_origin.is_some().then(|| {
                    crate::registration::SurfacesDeclaration {
                        public_routes: Vec::new(),
                        app_origin: true,
                        viewer: None,
                        content: None,
                    }
                }),
            },
            declaration.clone(),
        )
        .expect("the declaration admits");
        let mut token_endpoint = self.base.clone();
        token_endpoint.set_path("/oauth/token");
        let calls = ServerCalls::with_identity(
            client.clone(),
            &metadata,
            &key,
            self.base.clone(),
            token_endpoint,
            reqwest::Client::new(),
        )
        .expect("the mesh's calls");
        self.servers.insert(
            slug,
            Registered {
                exchanges: metadata.grant_types.contains(&GrantType::TokenExchange),
                declaration,
                client,
                key: key.public_key().clone(),
                router: None,
            },
        );
        calls
    }

    /// Routes a registered server's slug to its built router.
    pub fn serve(&mut self, server: HostedServer) {
        let registered = self
            .servers
            .get_mut(&server.slug)
            .expect("the server was registered first");
        registered.router = Some((server.router, server.mount.prefix().to_owned()));
    }

    /// Serves `router` as Hub routes, such as `/selection/{profile}/{server}`. A request
    /// reaches it only with a token the mesh exchanged for its profile, and the handler
    /// finds the token's [`ExchangedIdentity`] in the request extensions.
    pub fn hub_route(&mut self, router: Router) {
        self.hub = std::mem::take(&mut self.hub).merge(router);
    }

    /// The permissions the test user holds, in every namespace, as role evaluation
    /// would grant them.
    pub fn granting(mut self, permissions: impl IntoIterator<Item = PermissionName>) -> Self {
        self.grants = permissions.into_iter().collect();
        self
    }

    /// Serves the token and MCP endpoints until the returned mesh is dropped.
    pub fn start(self) -> RunningMesh {
        let shared = Arc::new(Shared {
            catalog: self.catalog,
            base: self.base,
            issuer: HubInternalTokenIssuer::new(
                TokenIssuer::parse(super::TEST_ISSUER).expect("the test issuer"),
                signing_key(),
            )
            .expect("the test issuer signs"),
            exchanged: ExchangedTokenVerifier::new(
                TokenIssuer::parse(super::TEST_ISSUER).expect("the test issuer"),
                super::trust_bundle(),
            ),
            servers: self.servers,
            grants: self.grants,
            routes: parking_lot::Mutex::default(),
            assertions: parking_lot::Mutex::default(),
        });
        let hub = self.hub.layer(axum::middleware::from_fn_with_state(
            shared.clone(),
            hub_admission,
        ));
        let router = Router::new()
            .route("/oauth/token", post(token))
            .route("/mcp/{profile}", post(mcp))
            .fallback(ingress)
            .with_state(shared.clone())
            .merge(hub);
        let listener = self.listener;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        RunningMesh { shared, task }
    }
}

/// A started mesh.
pub struct RunningMesh {
    shared: Arc<Shared>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningMesh {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningMesh {
    /// The mesh's origin. A request under a served server's mount reaches that server's
    /// routes there, as an ingress would deliver it, so a provider calls back a server's
    /// public routes at this origin.
    pub fn base(&self) -> url::Url {
        self.shared.base.clone()
    }

    /// The MCP endpoint of the mesh's profile.
    pub fn endpoint(&self) -> url::Url {
        let mut endpoint = self.shared.base.clone();
        endpoint.set_path(&format!("/mcp/{MESH_PROFILE}"));
        endpoint
    }

    /// Calls `tool` on `server` as the test user and returns the JSON-RPC response.
    pub async fn call(
        &self,
        server: &str,
        tool: &str,
        arguments: serde_json::Value,
    ) -> serde_json::Value {
        self.call_with(server, tool, arguments, false).await
    }

    /// Calls `tool` on `server` as the test user with Task support, so a tool that runs
    /// as a Task starts one. The mesh records the Task for its server's exchanges.
    pub async fn start_task(
        &self,
        server: &str,
        tool: &str,
        arguments: serde_json::Value,
    ) -> serde_json::Value {
        self.call_with(server, tool, arguments, true).await
    }

    /// Sends one MCP `method` with `params` to `server` as the test user and returns the
    /// JSON-RPC response, such as `skills/list`, `skills/get` or `resources/read`.
    pub async fn request(
        &self,
        server: &str,
        method: &str,
        mut params: serde_json::Value,
    ) -> serde_json::Value {
        let server = ServerSlug::parse(server).expect("a server slug");
        let caller = user_caller();
        params["_meta"] = meta(false);
        let name = params
            .get("uri")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params
        });
        let response = forward(
            &self.shared,
            &server,
            &caller,
            None,
            method,
            name.as_deref(),
            body,
        )
        .await;
        json_body(response).await
    }

    /// Reads a Task of `server` as the test user.
    pub async fn task(&self, server: &str, task: &str) -> serde_json::Value {
        let server = ServerSlug::parse(server).expect("a server slug");
        let caller = user_caller();
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tasks/get",
            "params": {"taskId": task, "_meta": meta(true)}
        });
        let response = forward(
            &self.shared,
            &server,
            &caller,
            None,
            "tasks/get",
            None,
            body,
        )
        .await;
        json_body(response).await
    }

    /// Cancels a Task of `server` as the test user, through MCP `tasks/cancel`.
    pub async fn cancel_task(&self, server: &str, task: &str) -> serde_json::Value {
        let server = ServerSlug::parse(server).expect("a server slug");
        let caller = user_caller();
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tasks/cancel",
            "params": {"taskId": task, "_meta": meta(true)}
        });
        let response = forward(
            &self.shared,
            &server,
            &caller,
            None,
            "tasks/cancel",
            None,
            body,
        )
        .await;
        let answer = json_body(response).await;
        cancel_children(&self.shared, task, 0).await;
        answer
    }

    /// The Tasks other servers created from calls `task` made, as the Hub links them.
    pub fn children(&self, task: &str) -> Vec<String> {
        let mut children = self
            .shared
            .routes
            .lock()
            .iter()
            .filter(|(_, route)| route.parent.as_deref() == Some(task))
            .map(|(child, _)| child.clone())
            .collect::<Vec<_>>();
        children.sort();
        children
    }

    async fn call_with(
        &self,
        server: &str,
        tool: &str,
        arguments: serde_json::Value,
        tasks: bool,
    ) -> serde_json::Value {
        let server = ServerSlug::parse(server).expect("a server slug");
        let caller = user_caller();
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments, "_meta": meta(tasks)}
        });
        let response = forward(
            &self.shared,
            &server,
            &caller,
            None,
            "tools/call",
            Some(tool),
            body,
        )
        .await;
        let answer = json_body(response).await;
        if let Some(task) = started_task(&answer) {
            self.shared.routes.lock().insert(
                task.to_owned(),
                Route {
                    server,
                    caller,
                    parent: None,
                },
            );
        }
        answer
    }
}

/// The Task a `tools/call` answer started, as the Hub records it: the Task a Task tool
/// created, or the one an ordinary call names as its related task.
fn started_task(answer: &serde_json::Value) -> Option<&str> {
    answer["result"]["taskId"]
        .as_str()
        .or_else(|| answer["result"]["_meta"][crate::RELATED_TASK_META_KEY]["taskId"].as_str())
}

fn meta(tasks: bool) -> serde_json::Value {
    serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": TEST_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "test-mesh", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": if tasks {
            serde_json::json!({"extensions": {rmcp::model::TASKS_EXTENSION_ID: {}}})
        } else {
            serde_json::json!({})
        }
    })
}

/// The test user calling directly, with the request context the Hub signs.
fn user_caller() -> DelegatedCaller {
    let actor = principal();
    let authority = authority();
    let now = Utc::now();
    DelegatedCaller {
        client: ClientId::parse(super::TEST_CLIENT).expect("the test client"),
        request_context: HubRequestContext {
            execution: crate::hosting::testing::execution_context(),
            audit: veoveo_audit_contract::AuditRequest::background(),
            app: None,
            access_token: AccessTokenSubject {
                issuer: actor.issuer.clone(),
                subject: actor.subject.clone(),
                oauth_client_id: ClientId::parse(super::TEST_CLIENT).expect("the test client"),
                session_family: None,
                audience: crate::ProtectedResourceId::parse(super::TEST_RESOURCE)
                    .expect("the test resource"),
                invocation_mode: authority.provenance.mode(),
                initiator: Some(actor.id.clone()),
                delegation_id: None,
                scopes: actor.scopes.clone(),
                jwt_id: None,
                issued_at: now,
                not_before: None,
                expires_at: now + TimeDelta::hours(1),
            },
            principal: actor.clone(),
        },
        actor,
        authority,
        delegation_context: None,
    }
}

/// A call another server made: the server, the permissions its exchanged token carries
/// and the Task it called from.
struct Delegation<'a> {
    acting: &'a ActingServer,
    permissions: &'a BTreeSet<PermissionName>,
    task: Option<&'a OpaqueTaskId>,
    expires_at: chrono::DateTime<Utc>,
}

/// Sends one JSON-RPC request to `server` for `caller`, with the permissions the user
/// holds in its namespace, narrowed to the delegation's for a call another server made.
async fn forward(
    shared: &Shared,
    server: &ServerSlug,
    caller: &DelegatedCaller,
    delegation: Option<Delegation<'_>>,
    method: &str,
    name: Option<&str>,
    body: serde_json::Value,
) -> Response {
    let Some(Registered {
        router: Some((router, mount)),
        ..
    }) = shared.servers.get(server)
    else {
        return (
            StatusCode::NOT_FOUND,
            "no registered server serves this call",
        )
            .into_response();
    };
    let permissions = shared
        .grants
        .iter()
        .filter(|permission| permission.is_owned_by(server))
        .filter(|permission| {
            delegation
                .as_ref()
                .is_none_or(|delegation| delegation.permissions.contains(*permission))
        })
        .cloned()
        .collect();
    let token = shared
        .issuer
        .issue(ForwardedRequest {
            deployment: crate::hosting::testing::deployment_id(),
            profile: HubProfileId::parse(MESH_PROFILE).expect("the mesh profile"),
            server: server.clone(),
            audience: ResourceIndicator::parse(super::TEST_RESOURCE).expect("the test resource"),
            client: caller.client.clone(),
            actor: caller.actor.clone(),
            authority: caller.authority.clone(),
            permissions,
            request_context: Some(caller.request_context.clone()),
            acting_server: delegation
                .as_ref()
                .map(|delegation| delegation.acting.clone()),
            acting_task: delegation
                .as_ref()
                .and_then(|delegation| delegation.task.cloned()),
            delegation_context: caller.delegation_context.clone(),
            expires_at: delegation
                .as_ref()
                .map_or(Utc::now() + TimeDelta::seconds(60), |delegation| {
                    (Utc::now() + TimeDelta::seconds(60)).min(delegation.expires_at)
                }),
        })
        .expect("the mesh signs forwarded tokens")
        .bearer_token;
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("{mount}/mcp"))
        .header(header::HOST, TEST_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("mcp-protocol-version", TEST_PROTOCOL_VERSION)
        .header("mcp-method", method);
    // MCP 2026-07-28 names the request's target in `Mcp-Name`.
    let name = name.map(str::to_owned).or_else(|| {
        let params = &body["params"];
        params["taskId"]
            .as_str()
            .or(params["name"].as_str())
            .or(params["uri"].as_str())
            .map(str::to_owned)
    });
    if let Some(name) = name {
        request = request.header("mcp-name", name);
    }
    let request = request
        .body(Body::from(body.to_string()))
        .expect("a forwarded request");
    match router.clone().oneshot(request).await {
        Ok(response) => response.into_response(),
        Err(never) => match never {},
    }
}

/// The registered server whose URI scheme a resource URI names. A mesh server's scheme is
/// its slug.
fn resource_owner(shared: &Shared, uri: &str) -> Option<ServerSlug> {
    let scheme = url::Url::parse(uri).ok()?.scheme().to_owned();
    let server = ServerSlug::parse(scheme).ok()?;
    shared.servers.contains_key(&server).then_some(server)
}

/// The route of `server`'s Task `task` while the Task runs, as its server reports it.
async fn live_route(shared: &Shared, server: &ServerSlug, task: &str) -> Option<Route> {
    let route = shared.routes.lock().get(task).cloned()?;
    if &route.server != server {
        return None;
    }
    // The person asks for their own Task; a child's chain of servers is not a request's.
    let current = forward(
        shared,
        server,
        &person(&route.caller),
        None,
        "tasks/get",
        None,
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tasks/get",
            "params": {"taskId": task, "_meta": meta(true)}
        }),
    )
    .await;
    let status = json_body(current).await["result"]["status"]
        .as_str()
        .map(str::to_owned);
    matches!(status.as_deref(), Some("working" | "input_required")).then_some(route)
}

async fn json_body(response: Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    // A Streamable HTTP answer may arrive as one SSE event.
    let json = text
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .unwrap_or(&text);
    serde_json::from_str(json.trim()).unwrap_or(serde_json::Value::Null)
}

#[derive(Deserialize)]
struct ExchangeForm {
    grant_type: String,
    #[serde(default)]
    client_id: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
    subject_token: Option<String>,
    subject_token_type: Option<String>,
    resource: Option<String>,
    authorization_details: Option<String>,
}

fn refused(error: TokenErrorCode, description: impl Into<String>) -> Response {
    let status = if error == TokenErrorCode::InvalidClient {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::BAD_REQUEST
    };
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(TokenErrorResponse {
            error,
            error_description: Some(description.into()),
        }),
    )
        .into_response()
}

/// The mesh's RFC 8693 token exchange, narrowed as the Hub narrows it.
async fn token(State(shared): State<Arc<Shared>>, Form(form): Form<ExchangeForm>) -> Response {
    if form.grant_type != TOKEN_EXCHANGE_GRANT_TYPE {
        return refused(
            TokenErrorCode::UnsupportedGrantType,
            "the mesh exchanges tokens only",
        );
    }
    // The registered server authenticates with its pinned key.
    let (Some(CLIENT_ASSERTION_TYPE), Some(assertion)) = (
        form.client_assertion_type.as_deref(),
        form.client_assertion.as_deref(),
    ) else {
        return refused(
            TokenErrorCode::InvalidClient,
            "a client assertion is required",
        );
    };
    let Some((server, registered)) = shared
        .servers
        .iter()
        .find(|(_, registered)| form.client_id.as_deref() == Some(registered.client.as_str()))
    else {
        return refused(TokenErrorCode::InvalidClient, "unknown client");
    };
    let mut endpoint = shared.base.clone();
    endpoint.set_path("/oauth/token");
    let Ok(verified) = verify_client_assertion(
        assertion,
        &registered.client,
        &registered.key,
        &endpoint,
        Utc::now(),
    ) else {
        return refused(
            TokenErrorCode::InvalidClient,
            "the client assertion did not verify",
        );
    };
    if !shared.assertions.lock().insert(verified.jwt_id.to_string()) {
        return refused(
            TokenErrorCode::InvalidClient,
            "the client assertion was replayed",
        );
    }
    if !registered.exchanges {
        return refused(
            TokenErrorCode::UnauthorizedClient,
            "the registration declares no uses and no calls to the Hub",
        );
    }
    let acting = ActingServer {
        deployment: super::deployment_id(),
        server: server.clone(),
        client: registered.client.clone(),
    };
    // The subject: this server's forwarded token, or one of its live Tasks.
    let (caller, task, expires_at) = match (
        form.subject_token.as_deref(),
        form.subject_token_type.as_deref(),
    ) {
        (Some(token), Some(ACCESS_TOKEN_TOKEN_TYPE)) => {
            let verifier =
                HubInternalTokenVerifier::from_access_tokens(&access_token_trust(), server.clone())
                    .expect("the mesh's trust");
            let Ok(identity) = verifier.verify(token) else {
                return refused(
                    TokenErrorCode::InvalidGrant,
                    "the subject token is not this server's",
                );
            };
            let Ok(caller) = DelegatedCaller::of(&identity) else {
                return refused(
                    TokenErrorCode::InvalidGrant,
                    "the forwarded identity has invalid delegation constraints",
                );
            };
            if let Some(task) = identity.delegating_task()
                && live_route(&shared, &task.server, task.task.as_str())
                    .await
                    .is_none()
            {
                return refused(
                    TokenErrorCode::InvalidGrant,
                    "the originating Task has ended",
                );
            }
            (caller, None, identity.expires_at)
        }
        (Some(task), Some(TASK_TOKEN_TYPE)) => {
            let Ok(task) = OpaqueTaskId::parse(task) else {
                return refused(
                    TokenErrorCode::InvalidGrant,
                    "the Task identifier is invalid",
                );
            };
            let Some(route) = live_route(&shared, server, task.as_str()).await else {
                return refused(
                    TokenErrorCode::InvalidGrant,
                    "the Task has ended or is not this server's",
                );
            };
            (route.caller, Some(task), Utc::now() + TASK_DELEGATION)
        }
        _ => {
            return refused(
                TokenErrorCode::InvalidRequest,
                "a subject token is required",
            );
        }
    };
    let profile_resource = {
        let mut resource = shared.base.clone();
        resource.set_path(&format!("/mcp/{MESH_PROFILE}"));
        resource
    };
    if form.resource.as_deref() != Some(profile_resource.as_str()) {
        return refused(
            TokenErrorCode::InvalidTarget,
            "the resource is not the mesh's profile",
        );
    }
    let uses: BTreeSet<&PermissionName> = registered.declaration.uses.iter().collect();
    let requested: BTreeSet<PermissionName> = match form.authorization_details.as_deref() {
        None => uses
            .iter()
            .map(|permission| (*permission).clone())
            .collect(),
        Some(details) => match serde_json::from_str::<Vec<PermissionsDetail>>(details) {
            Ok(details) => details
                .into_iter()
                .flat_map(|detail| detail.actions)
                .collect(),
            Err(_) => {
                return refused(
                    TokenErrorCode::InvalidAuthorizationDetails,
                    "authorization_details is not a permissions detail",
                );
            }
        },
    };
    if let Some(undeclared) = requested
        .iter()
        .find(|permission| !uses.contains(permission))
    {
        return refused(
            TokenErrorCode::InvalidAuthorizationDetails,
            format!("this server declares no use of {undeclared}"),
        );
    }
    let missing: Vec<String> = requested
        .iter()
        .filter(|permission| {
            !shared.servers.values().any(|server| {
                server
                    .declaration
                    .permissions
                    .iter()
                    .any(|declared| &declared.permission == *permission)
            })
        })
        .map(ToString::to_string)
        .collect();
    if !missing.is_empty() {
        return refused(
            TokenErrorCode::InvalidTarget,
            format!("no registered server provides {}", missing.join(", ")),
        );
    }
    let permissions: BTreeSet<PermissionName> = requested
        .into_iter()
        .filter(|permission| shared.grants.contains(permission))
        .collect();
    let expires_at = expires_at
        .min(Utc::now() + TimeDelta::seconds(60))
        .max(Utc::now() + TimeDelta::seconds(1));
    let issued = match shared.issuer.issue_exchanged(ExchangeGrant {
        profile: HubProfileId::parse(MESH_PROFILE).expect("the mesh profile"),
        resource: ResourceIndicator::parse(profile_resource.as_str())
            .expect("the profile resource"),
        caller,
        acting_server: acting,
        permissions,
        task,
        expires_at,
    }) {
        Ok(issued) => issued,
        Err(error) => return refused(TokenErrorCode::InvalidGrant, error.to_string()),
    };
    let expires_in = (issued.identity.expires_at - Utc::now())
        .num_seconds()
        .max(1) as u64;
    axum::Json(TokenExchangeResponse {
        access_token: issued.bearer_token,
        issued_token_type: ACCESS_TOKEN_TOKEN_TYPE.into(),
        token_type: "Bearer".into(),
        expires_in,
        authorization_details: (!issued.identity.permissions.is_empty())
            .then(|| PermissionsDetail::new(issued.identity.permissions.clone()))
            .into_iter()
            .collect(),
    })
    .into_response()
}

/// The mesh's profile endpoint: each call reaches its provider with a delegated
/// forwarded token.
async fn mcp(
    State(shared): State<Arc<Shared>>,
    Path(profile): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(identity) = admit(&shared, &headers, &profile).await else {
        return invalid_token();
    };
    let Ok(mut message) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return (StatusCode::BAD_REQUEST, "not one JSON-RPC message").into_response();
    };
    let method = message["method"].as_str().unwrap_or_default().to_owned();
    if matches!(method.as_str(), "resources/list" | "server/discover")
        && identity.permissions.is_empty()
        && let Some(catalog) = &shared.catalog
    {
        let result = if method == "server/discover" {
            serde_json::json!({"resultType":"complete","supportedVersions":[TEST_PROTOCOL_VERSION],"capabilities":{"resources":{}},"ttlMs":0,"cacheScope":"private"})
        } else {
            serde_json::json!({"resultType":"complete","resources":catalog(&identity),"ttlMs":0,"cacheScope":"private"})
        };
        let mut response =
            axum::Json(serde_json::json!({"jsonrpc":"2.0","id":message["id"],"result":result}))
                .into_response();
        response.headers_mut().insert(
            "mcp-protocol-version",
            TEST_PROTOCOL_VERSION.parse().unwrap(),
        );
        return response;
    }
    let message_task = message["params"]["taskId"].as_str().map(str::to_owned);
    let provider_of_permissions = identity
        .permissions
        .iter()
        .next()
        .and_then(|permission| ServerSlug::parse(permission.namespace()).ok());
    let (provider, name) = match method.as_str() {
        "tools/call" => {
            let Some((server, tool)) = message["params"]["name"]
                .as_str()
                .and_then(|name| HubToolName::parse(name).ok())
                .and_then(|name| name.parts().ok())
            else {
                return (StatusCode::BAD_REQUEST, "an unknown tool").into_response();
            };
            message["params"]["name"] = serde_json::json!(tool.as_str());
            (Some(server), Some(tool.to_string()))
        }
        "tasks/get" | "tasks/cancel" | "tasks/update" => {
            let task = message["params"]["taskId"].as_str().unwrap_or_default();
            (
                shared
                    .routes
                    .lock()
                    .get(task)
                    .map(|route| route.server.clone()),
                None,
            )
        }
        "resources/read" => (
            message["params"]["uri"]
                .as_str()
                .and_then(|uri| resource_owner(&shared, uri))
                .or(provider_of_permissions),
            None,
        ),
        "subscriptions/listen" => {
            let notifications = &message["params"]["notifications"];
            let task = notifications["taskIds"][0].as_str().unwrap_or_default();
            let task_server = shared
                .routes
                .lock()
                .get(task)
                .map(|route| route.server.clone());
            (
                task_server
                    .or_else(|| {
                        notifications["resourceSubscriptions"][0]
                            .as_str()
                            .and_then(|uri| resource_owner(&shared, uri))
                    })
                    .or(provider_of_permissions.clone()),
                None,
            )
        }
        _ => (provider_of_permissions, None),
    };
    let Some(provider) = provider else {
        return (
            StatusCode::NOT_FOUND,
            "no registered server serves this call",
        )
            .into_response();
    };
    let response = forward(
        &shared,
        &provider,
        &identity.caller,
        Some(Delegation {
            acting: &identity.acting_server,
            permissions: &identity.permissions,
            task: identity.task.as_ref(),
            expires_at: identity.expires_at,
        }),
        &method,
        name.as_deref(),
        message,
    )
    .await;
    if method == "tasks/cancel"
        && let Some(task) = message_task.as_deref()
    {
        cancel_children(&shared, task, 0).await;
    }
    if method != "tools/call" {
        return response;
    }
    // Record a Task the call started, so later requests about it reach its server.
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let json = text
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .unwrap_or(&text);
    if let Ok(answer) = serde_json::from_str::<serde_json::Value>(json.trim())
        && let Some(task) = started_task(&answer)
    {
        shared.routes.lock().insert(
            task.to_owned(),
            Route {
                server: provider,
                caller: child_caller(&identity),
                parent: identity
                    .delegating_task()
                    .map(|task| task.task.as_str().to_owned()),
            },
        );
    }
    Response::from_parts(parts, Body::from(bytes))
}

/// The caller a child Task acts for: the call's caller, with the call's servers and no
/// Task in its delegation context, so the child's own Task constrains its chain.
fn child_caller(identity: &ExchangedIdentity) -> DelegatedCaller {
    let mut caller = identity.caller.clone();
    let mut actors = caller
        .delegation_context
        .as_ref()
        .map(|context| context.actors.clone())
        .unwrap_or_default();
    actors.push(identity.acting_server.clone());
    caller.delegation_context = Some(DelegationContext {
        actors,
        task: None,
        expires_at: Utc::now() + CHILD_DELEGATION,
    });
    caller
}

/// The caller without its chain of servers: the person, as their own requests carry them.
fn person(caller: &DelegatedCaller) -> DelegatedCaller {
    let mut person = caller.clone();
    person.delegation_context = None;
    person
}

/// Cancels, as their person, the live Tasks that calls from `task` created, and theirs,
/// at most as deep as a chain of servers goes.
fn cancel_children<'a>(
    shared: &'a Shared,
    task: &'a str,
    depth: usize,
) -> futures::future::BoxFuture<'a, ()> {
    Box::pin(async move {
        if depth >= MAX_DELEGATION_DEPTH {
            return;
        }
        let children = shared
            .routes
            .lock()
            .iter()
            .filter(|(_, route)| route.parent.as_deref() == Some(task))
            .map(|(child, route)| (child.clone(), route.clone()))
            .collect::<Vec<_>>();
        for (child, route) in children {
            let body = serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "tasks/cancel",
                "params": {"taskId": child, "_meta": meta(true)}
            });
            let _ = forward(
                shared,
                &route.server,
                &person(&route.caller),
                None,
                "tasks/cancel",
                None,
                body,
            )
            .await;
            cancel_children(shared, &child, depth + 1).await;
        }
    })
}

/// The exchanged token a request carries for `profile`, as the Hub admits it: issued by
/// the mesh for that profile and, for a Task's delegation, while the Task runs.
async fn admit(shared: &Shared, headers: &HeaderMap, profile: &str) -> Option<ExchangedIdentity> {
    let mut resource = shared.base.clone();
    resource.set_path(&format!("/mcp/{profile}"));
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))?;
    let identity = shared
        .exchanged
        .verify(
            bearer,
            &ResourceIndicator::parse(resource.as_str()).expect("the profile resource"),
        )
        .ok()?;
    match identity.delegating_task() {
        Some(task)
            if live_route(shared, &task.server, task.task.as_str())
                .await
                .is_none() =>
        {
            None
        }
        _ => Some(identity),
    }
}

fn invalid_token() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, r#"Bearer error="invalid_token""#)],
    )
        .into_response()
}

/// The admission of the Hub routes a test added: an exchanged token for the mesh's
/// profile, whose identity the route's handler receives.
async fn hub_admission(
    State(shared): State<Arc<Shared>>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let Some(identity) = admit(&shared, request.headers(), MESH_PROFILE).await else {
        return invalid_token();
    };
    request.extensions_mut().insert(identity);
    next.run(request).await
}

/// A request outside the token and MCP endpoints, delivered as an ingress would: under a
/// served server's mount it reaches that server's router with the test host, without
/// Hub authentication, so only a server's public routes answer it.
async fn ingress(State(shared): State<Arc<Shared>>, request: Request<Body>) -> Response {
    let path = request.uri().path().to_owned();
    let served = shared
        .servers
        .values()
        .filter_map(|server| server.router.as_ref());
    let Some((router, _)) = served.into_iter().find(|(_, mount)| {
        !mount.is_empty()
            && path
                .strip_prefix(mount.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }) else {
        return (StatusCode::NOT_FOUND, "no served server owns this path").into_response();
    };
    let (mut parts, body) = request.into_parts();
    parts
        .headers
        .insert(header::HOST, header::HeaderValue::from_static(TEST_HOST));
    match router
        .clone()
        .oneshot(Request::from_parts(parts, body))
        .await
    {
        Ok(response) => response.into_response(),
        Err(never) => match never {},
    }
}
