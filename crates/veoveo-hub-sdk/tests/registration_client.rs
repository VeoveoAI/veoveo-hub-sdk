//! The registration client against an in-process RFC 7591 and RFC 7592 endpoint that
//! applies the Hub's admission rules: the initial access token, the software
//! statement, namespace pinning and registration access tokens.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use veoveo_hub_sdk::registration::{
    client::{ClientError, KeyDirectory, RegistrationClient},
    statement::{ServerKeyPair, verify_statement},
    *,
};
use veoveo_types::{OAuthClientId, ResourceScheme, ServerSlug, TokenIssuer};

const SECRET: &str = "installation-registration-secret";

#[derive(Default)]
struct Hub {
    base: String,
    pinned: HashMap<ServerSlug, ServerPublicKey>,
    clients: HashMap<String, (String, ClientMetadata)>,
    issued: usize,
    updates: usize,
    read_client_id: Option<OAuthClientId>,
    read_uri: Option<url::Url>,
}

type Shared = Arc<Mutex<Hub>>;

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// RFC 6750 §3: a 401 names the Bearer scheme.
fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [("www-authenticate", r#"Bearer error="invalid_token""#)],
    )
        .into_response()
}

fn error(code: RegistrationErrorCode, description: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(RegistrationErrorResponse {
            error: code,
            error_description: Some(description),
        }),
    )
        .into_response()
}

/// The Hub's admission steps; `Some` is the rejection to send.
fn admit(
    hub: &mut Hub,
    metadata: &ClientMetadata,
    statement: &SoftwareStatement,
    audience: &str,
) -> Option<Response> {
    if let Err(e) = metadata.check() {
        return Some(error(
            RegistrationErrorCode::InvalidClientMetadata,
            e.to_string(),
        ));
    }
    if let Err(e) = verify_statement(
        statement,
        metadata,
        hub.pinned.get(metadata.slug()),
        &url::Url::parse(audience).unwrap(),
        Utc::now(),
    ) {
        return Some(error(e.error_code(), e.to_string()));
    }
    hub.pinned
        .entry(metadata.slug().clone())
        .or_insert_with(|| metadata.key().clone());
    None
}

fn information(
    hub: &mut Hub,
    client_id: &str,
    metadata: ClientMetadata,
    statement: SoftwareStatement,
    database: bool,
) -> ClientInformation {
    hub.issued += 1;
    let token = format!("rat-{}", hub.issued);
    hub.clients
        .insert(client_id.to_owned(), (token.clone(), metadata.clone()));
    let grant = || {
        serde_json::from_value(json!({
            "binding": {"kind":"shared_logical_schema", "server":metadata.slug()},
            "url": "postgres://postgres.internal:5432/veoveo",
            "username": format!("{}_0b6f", metadata.slug()),
            "password": "issued-password"
        }))
        .unwrap()
    };
    let surfaces = metadata.registration.surfaces.as_ref();
    let slug = metadata.slug();
    ClientInformation {
        client_id: OAuthClientId::parse(client_id).unwrap(),
        client_id_issued_at: Utc::now(),
        registration_access_token: RegistrationAccessToken::new(token),
        registration_client_uri: url::Url::parse(&format!("{}/register/{client_id}", hub.base))
            .unwrap(),
        database: database.then(grant),
        // The Hub chooses where it serves the declared surfaces.
        public_base: surfaces
            .is_some_and(|surfaces| !surfaces.public_routes.is_empty())
            .then(|| {
                PublicBase::parse(&format!("https://hub.example/b/{client_id}/{slug}")).unwrap()
            }),
        app_origin: surfaces
            .is_some_and(|surfaces| surfaces.app_origin)
            .then(|| AppOrigin::parse(&format!("https://{slug}.apps.hub.example")).unwrap()),
        content_origin: None,
        access_tokens: AccessTokenTrust {
            deployment: metadata.registration.deployment,
            issuer: TokenIssuer::parse("https://hub.example").unwrap(),
            jwks: MlDsa87JwkSet::new(vec![MlDsa87Jwk::new(
                ServerPublicKey::from_bytes(&[9; ML_DSA_87_PUBLIC_KEY_LEN]).unwrap(),
            )])
            .unwrap(),
            resource: ResourceIndicator::from(&metadata.registration.endpoint),
        },
        metadata,
        software_statement: statement,
    }
}

async fn register(State(hub): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    if bearer(&headers) != Some(SECRET) {
        return unauthorized();
    }
    let Ok(request) = serde_json::from_slice::<ClientRegistrationRequest>(&body) else {
        return error(
            RegistrationErrorCode::InvalidClientMetadata,
            "malformed".into(),
        );
    };
    let mut hub = hub.lock().unwrap();
    let audience = format!("{}/register", hub.base);
    if let Some(response) = admit(
        &mut hub,
        &request.metadata,
        &request.software_statement,
        &audience,
    ) {
        return response;
    }
    let client_id = format!("{}-{}", request.metadata.slug(), hub.issued);
    let created = information(
        &mut hub,
        &client_id,
        request.metadata,
        request.software_statement,
        true,
    );
    (StatusCode::CREATED, axum::Json(created)).into_response()
}

fn authorized(hub: &Hub, id: &str, headers: &HeaderMap) -> Option<ClientMetadata> {
    let (token, metadata) = hub.clients.get(id)?;
    (bearer(headers) == Some(token)).then(|| metadata.clone())
}

async fn read(State(hub): State<Shared>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let mut hub = hub.lock().unwrap();
    let Some(metadata) = authorized(&hub, &id, &headers) else {
        return unauthorized();
    };
    let statement = SoftwareStatement::new("e30.e30.c2ln").unwrap();
    let mut read = information(&mut hub, &id, metadata, statement, false);
    if let Some(client_id) = &hub.read_client_id {
        read.client_id = client_id.clone();
    }
    if let Some(uri) = &hub.read_uri {
        read.registration_client_uri = uri.clone();
    }
    axum::Json(read).into_response()
}

async fn update(
    State(hub): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut hub = hub.lock().unwrap();
    if authorized(&hub, &id, &headers).is_none() {
        return unauthorized();
    }
    let Ok(request) = serde_json::from_slice::<ClientUpdateRequest>(&body) else {
        return error(
            RegistrationErrorCode::InvalidClientMetadata,
            "malformed".into(),
        );
    };
    if request.client_id.as_str() != id {
        return error(
            RegistrationErrorCode::InvalidClientMetadata,
            "client_id".into(),
        );
    }
    let audience = format!("{}/register/{id}", hub.base);
    if let Some(response) = admit(
        &mut hub,
        &request.metadata,
        &request.software_statement,
        &audience,
    ) {
        return response;
    }
    hub.updates += 1;
    let updated = information(
        &mut hub,
        &id,
        request.metadata,
        request.software_statement,
        false,
    );
    axum::Json(updated).into_response()
}

async fn delete(State(hub): State<Shared>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let mut hub = hub.lock().unwrap();
    if authorized(&hub, &id, &headers).is_none() {
        return unauthorized();
    }
    hub.clients.remove(&id);
    StatusCode::NO_CONTENT.into_response()
}

async fn hub() -> (Shared, url::Url) {
    let shared = Shared::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    shared.lock().unwrap().base = base.clone();
    let app = Router::new()
        .route("/register", post(register))
        .route("/register/{id}", get(read).put(update).delete(delete))
        .with_state(shared.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (
        shared,
        url::Url::parse(&format!("{base}/register")).unwrap(),
    )
}

fn http() -> reqwest::Client {
    veoveo_hub_sdk::tls::install().unwrap();
    reqwest::Client::new()
}

fn client(endpoint: &url::Url, key: ServerKeyPair, secret: &str) -> RegistrationClient {
    client_declaring(
        endpoint,
        key,
        secret,
        None,
        AuthorizationDeclaration {
            permissions: Vec::new(),
            requirements: Requirements::default(),
            uses: Vec::new(),
            calls_hub: false,
        },
    )
}

fn client_declaring(
    endpoint: &url::Url,
    key: ServerKeyPair,
    secret: &str,
    surfaces: Option<SurfacesDeclaration>,
    authorization: AuthorizationDeclaration,
) -> RegistrationClient {
    let metadata = ClientMetadata::new(
        key.public_key().clone(),
        RegistrationDeclaration {
            deployment: veoveo_hub_sdk::hosting::testing::deployment_id(),
            slug: ServerSlug::parse("clock").unwrap(),
            uri_scheme: ResourceScheme::parse("clock").unwrap(),
            version: ServerVersion::new("0.1.0").unwrap(),
            endpoint: ServerEndpoint::new(url::Url::parse("https://clock.example/mcp").unwrap())
                .unwrap(),
            surfaces,
        },
        authorization,
    )
    .unwrap();
    RegistrationClient::new(
        http(),
        endpoint.clone(),
        SecretString::from(secret.to_owned()),
        key,
        metadata,
    )
    .unwrap()
}

fn scratch() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("veoveo-registration-{}", uuid::Uuid::new_v4()))
}

#[test]
fn server_keys_persist_privately_in_their_directory() {
    let directory = scratch();
    let keys = KeyDirectory::new(directory.join("keys"));
    let first = keys.load_or_generate().unwrap();
    let second = keys.load_or_generate().unwrap();
    assert_eq!(first.public_key(), second.public_key());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(keys.key_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    std::fs::write(keys.key_path(), b"not a key").unwrap();
    assert!(keys.load_or_generate().is_err());
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn registers_reads_updates_and_deregisters() {
    let (shared, endpoint) = hub().await;
    let client = client(&endpoint, ServerKeyPair::generate().unwrap(), SECRET);
    let mut registration = client.register().await.unwrap();
    let database = registration.database().unwrap();
    assert_eq!(database.username.as_str(), "clock_0b6f");
    assert_eq!(
        database.url.as_str(),
        "postgres://postgres.internal:5432/veoveo"
    );
    assert_eq!(
        registration.access_tokens().issuer.as_str(),
        "https://hub.example"
    );
    let first_token = registration
        .information()
        .registration_access_token
        .expose_secret()
        .to_owned();

    client.update(&mut registration).await.unwrap();
    assert_eq!(shared.lock().unwrap().updates, 1);
    assert_ne!(
        registration
            .information()
            .registration_access_token
            .expose_secret(),
        first_token,
        "the client adopts a rotated registration access token"
    );
    assert!(
        registration.database().is_some(),
        "the database login survives updates"
    );

    let read = client.read(&registration).await.unwrap();
    assert_eq!(read.client_id(), registration.client_id());

    let stale = read.clone();
    client.deregister(read).await.unwrap();
    assert!(shared.lock().unwrap().clients.is_empty());
    assert!(matches!(
        client.read(&stale).await,
        Err(ClientError::Rejected {
            status: StatusCode::UNAUTHORIZED,
            ..
        })
    ));
}

#[tokio::test]
async fn an_update_of_a_removed_registration_is_refused() {
    let (shared, endpoint) = hub().await;
    let client = client(&endpoint, ServerKeyPair::generate().unwrap(), SECRET);
    let mut registration = client.register().await.unwrap();
    shared.lock().unwrap().clients.clear();
    assert!(matches!(
        client.update(&mut registration).await,
        Err(ClientError::Rejected {
            status: StatusCode::UNAUTHORIZED,
            ..
        })
    ));
}

#[tokio::test]
async fn the_namespace_stays_pinned_to_its_first_key() {
    let (_, endpoint) = hub().await;
    client(&endpoint, ServerKeyPair::generate().unwrap(), SECRET)
        .register()
        .await
        .unwrap();
    let impostor = client(&endpoint, ServerKeyPair::generate().unwrap(), SECRET);
    match impostor.register().await {
        Err(ClientError::Rejected {
            status: StatusCode::BAD_REQUEST,
            error: Some(error),
        }) => assert_eq!(
            error.error,
            RegistrationErrorCode::UnapprovedSoftwareStatement
        ),
        other => panic!("expected a pinned-key rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn registration_requires_the_initial_access_token() {
    let (_, endpoint) = hub().await;
    let client = client(&endpoint, ServerKeyPair::generate().unwrap(), "wrong");
    let rejected = client.register().await.unwrap_err();
    assert!(matches!(
        rejected,
        ClientError::Rejected {
            status: StatusCode::UNAUTHORIZED,
            ..
        }
    ));
    assert!(!rejected.is_transient());
}

#[tokio::test]
async fn process_shutdown_does_not_retire_the_registration() {
    let (shared, endpoint) = hub().await;
    let client = client(&endpoint, ServerKeyPair::generate().unwrap(), SECRET);
    let registration = client.register().await.unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let maintained = tokio::spawn(async move {
        client
            .maintain(registration, async {
                let _ = stopped.await;
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        shared.lock().unwrap().clients.len(),
        1,
        "the registration stays until shutdown"
    );
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), maintained)
        .await
        .expect("maintain finishes after shutdown")
        .unwrap()
        .unwrap();
    let hub = shared.lock().unwrap();
    assert_eq!(hub.updates, 0, "maintaining sends no updates");
    assert_eq!(
        hub.clients.len(),
        1,
        "ordinary shutdown retains restart credentials"
    );
}

#[test]
fn offline_preparation_reuses_only_its_native_worker_key() {
    let directory = scratch();
    let keys = KeyDirectory::new(&directory);
    let template = client(
        &url::Url::parse("https://hub.example/register").unwrap(),
        ServerKeyPair::generate().unwrap(),
        SECRET,
    );
    let declaration = template.metadata().registration.clone();
    let authorization = template.metadata().authorization.clone();
    let first = keys
        .prepare(declaration.clone(), authorization.clone())
        .unwrap();
    let second = keys.prepare(declaration, authorization).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.key(), keys.load_or_generate().unwrap().public_key());
    assert!(
        !keys.registration_path().exists(),
        "description performs no registration"
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn restart_resumes_and_persists_rotated_private_native_information_without_initial_admission()
{
    let (_, endpoint) = hub().await;
    let directory = scratch();
    let keys = KeyDirectory::new(&directory);
    let first = client(&endpoint, keys.load_or_generate().unwrap(), SECRET);
    let registration = first.resume_or_register(&keys).await.unwrap();
    let restarted = RegistrationClient::new(
        http(),
        endpoint,
        SecretString::from("already-consumed-admission"),
        keys.load_or_generate().unwrap(),
        first.metadata().clone(),
    )
    .unwrap();
    for _ in 0..2 {
        let resumed = restarted.resume_or_register(&keys).await.unwrap();
        assert_eq!(resumed.client_id(), registration.client_id());
        assert_eq!(
            resumed.database().unwrap().username,
            registration.database().unwrap().username
        );
        let saved: ClientInformation =
            serde_json::from_slice(&std::fs::read(keys.registration_path()).unwrap()).unwrap();
        assert_eq!(
            saved.registration_access_token.expose_secret(),
            resumed
                .information()
                .registration_access_token
                .expose_secret()
        );
        assert!(
            saved.database.is_some(),
            "native private grant survives GET without password"
        );
        assert_eq!(
            saved.database.as_ref().unwrap().password.expose_secret(),
            registration.database().unwrap().password.expose_secret()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(keys.registration_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn lost_changed_or_unreadable_registration_registers_again_and_replaces_saved_state() {
    let (shared, endpoint) = hub().await;
    let directory = scratch();
    let keys = KeyDirectory::new(&directory);
    let client = client(&endpoint, keys.load_or_generate().unwrap(), SECRET);
    let first = client.resume_or_register(&keys).await.unwrap();

    // The Hub no longer knows the registration.
    shared.lock().unwrap().clients.clear();
    let again = client.resume_or_register(&keys).await.unwrap();
    assert_ne!(again.client_id(), first.client_id());
    assert_eq!(shared.lock().unwrap().clients.len(), 1);
    let saved: ClientInformation =
        serde_json::from_slice(&std::fs::read(keys.registration_path()).unwrap()).unwrap();
    assert_eq!(&saved.client_id, again.client_id());

    // The server's declaration changed, as after a push that changes its tools.
    let mut changed = client.metadata().clone();
    changed.registration.deployment = veoveo_hub_sdk::DeploymentId::new();
    let changed = RegistrationClient::new(
        http(),
        endpoint.clone(),
        SecretString::from(SECRET),
        keys.load_or_generate().unwrap(),
        changed,
    )
    .unwrap();
    let replaced = changed.resume_or_register(&keys).await.unwrap();
    assert_ne!(replaced.client_id(), again.client_id());
    assert_eq!(replaced.information().metadata, *changed.metadata());

    // The saved state is unreadable.
    std::fs::write(keys.registration_path(), b"not json").unwrap();
    let recovered = changed.resume_or_register(&keys).await.unwrap();
    assert_ne!(recovered.client_id(), replaced.client_id());
    let saved: ClientInformation =
        serde_json::from_slice(&std::fs::read(keys.registration_path()).unwrap()).unwrap();
    assert_eq!(&saved.client_id, recovered.client_id());
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn resumed_response_cannot_rebind_the_client_or_configuration_uri() {
    for change_client in [true, false] {
        let (shared, endpoint) = hub().await;
        let directory = scratch();
        let keys = KeyDirectory::new(&directory);
        let client = client(&endpoint, keys.load_or_generate().unwrap(), SECRET);
        client.resume_or_register(&keys).await.unwrap();
        let before = std::fs::read(keys.registration_path()).unwrap();
        if change_client {
            shared.lock().unwrap().read_client_id =
                Some(OAuthClientId::parse("another-client").unwrap());
        } else {
            shared.lock().unwrap().read_uri = Some(endpoint.join("another-registration").unwrap());
        }
        assert!(matches!(
            client.resume_or_register(&keys).await,
            Err(ClientError::ResponseMismatch(_))
        ));
        assert_eq!(std::fs::read(keys.registration_path()).unwrap(), before);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[tokio::test]
async fn the_registration_names_where_the_hub_serves_the_declared_surfaces() {
    let (_, endpoint) = hub().await;
    let plain = client(&endpoint, ServerKeyPair::generate().unwrap(), SECRET)
        .register()
        .await
        .unwrap();
    assert!(plain.public_base().is_none() && plain.app_origin().is_none());

    let surfaces = SurfacesDeclaration {
        public_routes: vec![PublicRouteDeclaration {
            prefix: PublicRoutePrefix::new("/clock/hooks/").unwrap(),
            max_body_bytes: BodyLimit::new(1024).unwrap(),
            requests_per_minute: RequestRate::per_minute(60).unwrap(),
        }],
        app_origin: true,
        viewer: None,
        content: None,
    };
    let editor = PermissionDeclaration {
        permission: veoveo_types::PermissionName::parse("clock.editor").unwrap(),
        resource: veoveo_types::ResourceTypeName::parse("clock.workflow").unwrap(),
        access: Access::Write,
        risks: Default::default(),
    };
    let authorization = AuthorizationDeclaration {
        requirements: Requirements {
            app_origin: Some(RouteAccess::Permission(editor.permission.clone())),
            ..Requirements::default()
        },
        permissions: vec![editor],
        uses: Vec::new(),
        calls_hub: false,
    };
    // Another installation, since the first key pinned the namespace on this one.
    let (_, endpoint) = hub().await;
    let surfaced = client_declaring(
        &endpoint,
        ServerKeyPair::generate().unwrap(),
        SECRET,
        Some(surfaces),
        authorization,
    );
    let registration = surfaced.register().await.unwrap();
    let base = registration.public_base().unwrap();
    assert!(
        base.as_str().starts_with("https://hub.example/b/clock-"),
        "{base}"
    );
    assert_eq!(
        registration.app_origin().unwrap().as_str(),
        "https://clock.apps.hub.example"
    );
    // A read returns the same declaration and the Hub's current choice.
    let read = surfaced.read(&registration).await.unwrap();
    assert!(read.public_base().is_some() && read.app_origin().is_some());
}
