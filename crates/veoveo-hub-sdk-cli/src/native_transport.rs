//! One invocation's private native gRPC listener and authenticated Hub transport.
use std::{
    env,
    fs::{self, OpenOptions},
    future::Future,
    io::{self, Read as _, Seek as _, Write as _},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use futures::{SinkExt as _, StreamExt as _};
use lore_transport::local_socket::{AsyncStream, Claim};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config,
    tungstenite::{
        Error as WebSocketError, Message,
        client::IntoClientRequest,
        http::{HeaderValue, header},
        protocol::WebSocketConfig,
    },
};
use url::Url;
use veoveo_hub_sdk::{HubProfileId, client::HubClient};
use veoveo_hub_sdk_cli::hub::HubAccess;

use crate::{
    CommandExit, HubArgs, SIGN_IN_CHECK_TIMEOUT,
    automation::{Budget, DeadlineExceeded, WORKER_BUDGET_ENV},
    check_http_origin, lore_client, print_json,
};

const ROUTE: &str = "/lore/transport";
const PROTOCOL: &str = "lore-grpc";
const WORKER_ENV: &str = "_VEOVEO_NATIVE_WORKER";
const DIRECT_WORKER_ENV: &str = "_VEOVEO_NATIVE_DIRECT_WORKER";
const ORIGIN_FILE: &str = "veoveo-hub-origin";
const FRAME_SIZE: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 16;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

type WebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub async fn phase<T>(
    deadline: Instant,
    name: &'static str,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let started = Instant::now();
    let deadline = Budget::current()
        .deadline()
        .map_or(deadline, |limit| limit.min(deadline));
    let result = timeout_at(deadline, work).await;
    let outcome = match &result {
        Ok(Ok(_)) => "ok",
        Ok(Err(_)) => "failed",
        Err(_) => "timed out",
    };
    record_timing(name, started, outcome);
    result.with_context(|| format!("timed out during {name}"))?
}

pub fn record_timing(name: &str, started: Instant, outcome: &str) {
    if timings_enabled() {
        eprintln!(
            "veoveo lore: {name} {outcome} ({} ms)",
            started.elapsed().as_millis()
        );
    }
}

fn timings_enabled() -> bool {
    env::var_os("VEOVEO_CLI_LORE_TIMINGS").is_some_and(|value| value == "1")
}

pub fn http_failure(
    error: &dyn std::error::Error,
    timed_out: bool,
    connection_error: bool,
) -> &'static str {
    if timed_out {
        return "request timed out";
    }
    let mut cause = error.source();
    while let Some(error) = cause {
        if error.is::<rustls::Error>() {
            return "could not establish a verified TLS connection";
        }
        if let Some(error) = error.downcast_ref::<io::Error>() {
            if error
                .get_ref()
                .is_some_and(|cause| cause.is::<rustls::Error>())
            {
                return "could not establish a verified TLS connection";
            }
            match error.kind() {
                io::ErrorKind::ConnectionRefused => return "connection was refused",
                io::ErrorKind::ConnectionReset => return "connection was reset",
                io::ErrorKind::TimedOut => return "connection timed out",
                _ => {}
            }
        }
        cause = error.source();
    }
    if connection_error {
        "could not connect"
    } else {
        "request or response could not be completed"
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub endpoint: Url,
    pub issuer: Url,
}

impl Target {
    fn verify(&self, hub: &Url) -> Result<()> {
        lore_client::validate_remote(&self.endpoint, true)?;
        ensure!(
            self.endpoint.scheme() == "grpcs",
            "the Hub did not advertise a secure native gRPC endpoint"
        );
        check_http_origin(&self.issuer)?;
        ensure!(
            self.issuer.origin() == hub.origin(),
            "the native Lore issuer does not belong to the selected Hub"
        );
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Worker {
    pub target: Target,
    pub hub: Url,
    profile: HubProfileId,
}

impl Worker {
    pub fn read() -> Result<Option<Self>> {
        let Some(value) = env::var_os(WORKER_ENV) else {
            return Ok(None);
        };
        ensure!(
            lore_transport::uds::route().is_some(),
            "the native Lore worker has no private socket"
        );
        let worker =
            serde_json::from_str(value.to_str().context("invalid native worker settings")?)
                .map_err(|_| anyhow::anyhow!("invalid native worker settings"))?;
        Ok(Some(worker))
    }

    pub fn verify(&self, hub: &HubArgs) -> Result<()> {
        let access = hub.access()?;
        ensure!(
            self.hub == access.hub && self.profile == access.profile,
            "the selected Hub or profile changed while starting native Lore"
        );
        self.target.verify(&self.hub)
    }
}

#[derive(Clone)]
struct Tunnel {
    worker: Worker,
    url: Url,
    etag: HeaderValue,
    client: HubClient,
    connect: Option<SocketAddr>,
    tls: Connector,
}

impl Tunnel {
    async fn discover(access: HubAccess) -> Result<Self> {
        check_http_origin(&access.hub)?;
        ensure!(
            access.hub.path() == "/",
            "use the selected Hub's public origin for native Lore"
        );
        let endpoint = access.hub.join(ROUTE)?;
        let client = access.client().await?;
        let bearer = client.hub_bearer().await?;
        let mut response = access
            .oauth_http()?
            .get(endpoint.clone())
            .header(header::ACCEPT_ENCODING, "identity")
            .bearer_auth(bearer.expose())
            .send()
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "Hub Lore transport discovery {}; retry or check the Hub with veoveo doctor",
                    http_failure(&error, error.is_timeout(), error.is_connect())
                )
            })?;
        ensure!(
            response.status().is_success(),
            "Hub Lore transport discovery returned HTTP {}; check the Hub with veoveo doctor",
            response.status().as_u16()
        );
        let mut tags = response.headers().get_all(header::ETAG).iter();
        let etag = tags
            .next()
            .filter(|tag| strong_tag(tag))
            .filter(|_| tags.next().is_none())
            .context("Hub Lore discovery did not return one strong target ETag")?
            .clone();
        let mut body = Vec::new();
        while let Some(part) = response.chunk().await.map_err(|error| {
            anyhow::anyhow!(
                "could not read Hub Lore transport discovery: {}",
                http_failure(&error, error.is_timeout(), error.is_connect())
            )
        })? {
            ensure!(
                body.len() + part.len() <= 8192,
                "Hub Lore discovery exceeded its size limit"
            );
            body.extend_from_slice(&part);
        }
        let target: Target = serde_json::from_slice(&body)
            .map_err(|_| anyhow::anyhow!("invalid Hub Lore discovery response"))?;
        target.verify(&access.hub)?;
        let mut url = endpoint;
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        url.set_scheme(scheme)
            .map_err(|()| anyhow::anyhow!("invalid Hub transport scheme"))?;
        let mut tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            veoveo_hub_sdk::tls::provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(lore_transport::tls::client_root_store())
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".into()];
        Ok(Self {
            worker: Worker {
                target,
                hub: access.hub,
                profile: access.profile,
            },
            url,
            etag,
            client,
            connect: access.connect,
            tls: Connector::Rustls(std::sync::Arc::new(tls)),
        })
    }

    async fn open(&self, phase_name: &'static str) -> Result<WebSocket> {
        phase(
            Instant::now() + SIGN_IN_CHECK_TIMEOUT,
            phase_name,
            self.connect_websocket(),
        )
        .await
    }

    async fn connect_websocket(&self) -> Result<WebSocket> {
        let bearer = self.client.hub_bearer().await.map_err(|_| {
            anyhow::anyhow!(
                "could not obtain the Hub credential for native Lore; check it with veoveo login"
            )
        })?;
        let mut request = self
            .url
            .as_str()
            .into_client_request()
            .context("form Hub Lore upgrade")?;
        let mut authorization = HeaderValue::from_str(&format!("Bearer {}", bearer.expose()))?;
        authorization.set_sensitive(true);
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, authorization);
        request
            .headers_mut()
            .insert(header::IF_MATCH, self.etag.clone());
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(PROTOCOL),
        );
        let socket = match self.connect {
            Some(address) => TcpStream::connect(address).await,
            None => {
                let host = self
                    .url
                    .host_str()
                    .context("the selected Hub has no hostname")?
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                let port = self
                    .url
                    .port_or_known_default()
                    .context("the selected Hub has no port")?;
                TcpStream::connect((host, port)).await
            }
        }
        .map_err(|_| {
            anyhow::anyhow!(
                "could not connect to the selected Hub for native Lore; check the Hub connection"
            )
        })?;
        socket
            .set_nodelay(true)
            .map_err(|_| anyhow::anyhow!("could not configure the Hub Lore connection"))?;
        let limit = WebSocketConfig::default()
            .read_buffer_size(FRAME_SIZE)
            .write_buffer_size(0)
            .max_write_buffer_size(2 * FRAME_SIZE)
            .max_frame_size(Some(FRAME_SIZE))
            .max_message_size(Some(FRAME_SIZE));
        let (socket, answer) =
            client_async_tls_with_config(request, socket, Some(limit), Some(self.tls.clone()))
                .await
                .map_err(upgrade_error)?;
        ensure!(
            answer
                .headers()
                .get(header::SEC_WEBSOCKET_PROTOCOL)
                .is_some_and(|value| value == PROTOCOL),
            "the selected Hub did not negotiate the native Lore protocol"
        );
        Ok(socket)
    }
}

pub async fn run(access: HubAccess, expected: &[Url], json: bool) -> Result<()> {
    let tunnel = phase(
        Instant::now() + SIGN_IN_CHECK_TIMEOUT,
        "Hub Lore transport discovery",
        Tunnel::discover(access),
    )
    .await?;
    for remote in expected {
        require_recipient(remote, &tunnel.worker.target.endpoint)?;
    }
    // Admit the target before spawning the child. No child can write JSON on an upgrade failure.
    let mut first = Some(tunnel.open("initial Hub Lore WebSocket upgrade").await?);
    let directory = tempfile::Builder::new()
        .prefix("vl")
        .tempdir()
        .context("create private native Lore socket directory")?;
    let listener = Claim::acquire(&directory.path().join("s"))?
        .context("the private native Lore socket is already claimed")?
        .listen(0o600)?
        .into_async()?;
    let child_started = Instant::now();
    let (mut command, output) = worker_command(json)?;
    let mut child = command
        .env(WORKER_ENV, serde_json::to_string(&tunnel.worker)?)
        .env(lore_transport::uds::SOCKET_ENV, listener.path())
        .env("LORE_USE_SERVICE", "0")
        .env("VEOVEO_CLI_HUB", tunnel.worker.hub.as_str())
        .env("VEOVEO_CLI_PROFILE", tunnel.worker.profile.as_str())
        .kill_on_drop(true)
        .spawn()
        .context("start Veoveo's native Lore worker")?;
    let mut forwards = JoinSet::new();
    let interrupted = interrupted();
    tokio::pin!(interrupted);
    let status = loop {
        tokio::select! {
            biased;
            status = child.wait() => break status.context("wait for Veoveo's native Lore worker")?,
            () = &mut interrupted => {
                let _ = child.kill().await;
                forwards.shutdown().await;
                return stopped_worker(output, true);
            }
            () = worker_deadline() => {
                let _ = child.kill().await;
                forwards.shutdown().await;
                return stopped_worker(output, false);
            }
            accepted = listener.accept(), if forwards.len() < MAX_CONNECTIONS => {
                let local = match accepted {
                    Ok(local) => local,
                    Err(error) => {
                        let _ = child.kill().await;
                        forwards.shutdown().await;
                        return Err(error).context("accept the private native Lore connection");
                    }
                };
                let initial = first.take();
                let request = tunnel.clone();
                forwards.spawn(async move {
                    if let Some(websocket) = initial {
                        record_timing("first native Lore socket connection", child_started, "accepted");
                        forward(local, websocket).await;
                    } else {
                        match request.open("subsequent Hub Lore WebSocket upgrade").await {
                            Ok(websocket) => forward(local, websocket).await,
                            Err(error) if timings_enabled() => {
                                eprintln!("veoveo lore: subsequent connection failed: {error}");
                            }
                            Err(_) => {}
                        }
                    }
                });
            }
            _ = forwards.join_next(), if !forwards.is_empty() => {}
        }
    };
    forwards.shutdown().await;
    worker_result(status, output)
}

/// For a bounded direct native command, supervise the same executable once. This
/// covers a blocking native call without assuming that dropping a Rust future
/// cancels an in-flight native write.
pub fn needs_direct_worker() -> Result<bool> {
    Ok(Budget::current().deadline().is_some()
        && env::var_os(DIRECT_WORKER_ENV).is_none()
        && Worker::read()?.is_none())
}

pub async fn run_direct(json: bool) -> Result<()> {
    let (mut command, output) = worker_command(json)?;
    let mut child = command
        .env(DIRECT_WORKER_ENV, "1")
        .spawn()
        .context("start Veoveo's bounded native Lore worker")?;
    let status = tokio::select! {
        biased;
        status = child.wait() => status.context("wait for Veoveo's native Lore worker")?,
        () = interrupted() => {
            let _ = child.kill().await;
            return stopped_worker(output, true);
        }
        () = worker_deadline() => {
            let _ = child.kill().await;
            return stopped_worker(output, false);
        }
    };
    worker_result(status, output)
}

fn worker_command(json: bool) -> Result<(tokio::process::Command, Option<fs::File>)> {
    if Budget::current().remaining(Duration::from_secs(1)) <= Duration::from_millis(500) {
        return Err(DeadlineExceeded.into());
    }
    let mut command = tokio::process::Command::new(env::current_exe()?);
    command.args(env::args_os().skip(1)).kill_on_drop(true);
    if let Some(deadline) = Budget::current().child_deadline() {
        // Allow the worker's asynchronous wait to flush an acknowledged result
        // before the supervisor's hard deadline, including process startup time.
        command.env(WORKER_BUDGET_ENV, deadline);
    }
    let output = if json {
        let file = tempfile::tempfile().context("capture native Lore's JSON result")?;
        command.stdout(Stdio::from(file.try_clone()?));
        Some(file)
    } else {
        None
    };
    Ok((command, output))
}

async fn worker_deadline() {
    match Budget::current().deadline() {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

fn read_worker_document(mut output: fs::File) -> Result<serde_json::Value> {
    output.rewind()?;
    serde_json::from_reader(io::BufReader::new(output))
        .context("the native Lore worker ended without a complete JSON result; inspect the operation state before retrying")
}

fn stopped_worker(output: Option<fs::File>, interrupted: bool) -> Result<()> {
    let json = output.is_some();
    // If the child's complete result was written before the supervisor stopped it,
    // keep the acknowledged outcome, particularly a push whose Factory wait ended.
    if let Some(output) = output
        && let Ok(document) = read_worker_document(output)
        && let Some(status) = document["status"]
            .as_u64()
            .and_then(|status| u8::try_from(status).ok())
    {
        print_json(&document)?;
        return if status == 0 {
            Ok(())
        } else {
            Err(CommandExit(status).into())
        };
    }
    if interrupted {
        if json {
            print_json(
                &serde_json::json!({"status":130,"error":{"code":"interrupted","message":"the native worker was interrupted; the operation outcome may be unknown","retryable":false,"outcome":"unknown","nextAction":"Inspect the repository state before retrying."}}),
            )?;
        }
        return Err(CommandExit(130).into());
    }
    Err(DeadlineExceeded.into())
}

fn worker_result(status: ExitStatus, output: Option<fs::File>) -> Result<()> {
    if let Some(output) = output {
        print_json(&read_worker_document(output)?)?;
    }
    if !status.success() {
        let exit = status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(1);
        return Err(CommandExit(exit).into());
    }
    Ok(())
}

pub fn require_recipient(remote: &Url, endpoint: &Url) -> Result<()> {
    lore_client::validate_remote(remote, matches!(remote.path(), "" | "/"))?;
    ensure!(
        lore_client::same_authority(remote, endpoint),
        "the native Lore remote differs from this Hub's deployment; use a repository name or ID from this Hub"
    );
    Ok(())
}

fn upgrade_error(error: WebSocketError) -> anyhow::Error {
    match error {
        WebSocketError::Http(response) if response.status() == StatusCode::PRECONDITION_FAILED => {
            anyhow::anyhow!(
                "the selected Hub changed its native Lore target; run the command again"
            )
        }
        WebSocketError::Http(response)
            if response.status() == StatusCode::PRECONDITION_REQUIRED =>
        {
            anyhow::anyhow!(
                "the selected Hub did not accept the native Lore target precondition; check the Hub and Veoveo versions"
            )
        }
        WebSocketError::Http(response)
            if matches!(
                response.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ) =>
        {
            anyhow::anyhow!(
                "Hub Lore upgrade returned HTTP {}; verify this Hub session with veoveo login",
                response.status().as_u16()
            )
        }
        WebSocketError::Http(response) => anyhow::anyhow!(
            "Hub Lore upgrade returned HTTP {}; retry or check the Hub with veoveo doctor",
            response.status().as_u16()
        ),
        WebSocketError::Io(error)
            if error
                .get_ref()
                .is_some_and(|cause| cause.is::<rustls::Error>()) =>
        {
            anyhow::anyhow!(
                "could not establish TLS for the Hub Lore WebSocket; check the selected Hub's certificate"
            )
        }
        WebSocketError::Tls(_) => anyhow::anyhow!(
            "could not establish TLS for the Hub Lore WebSocket; check the selected Hub's certificate"
        ),
        WebSocketError::Io(_) => anyhow::anyhow!(
            "the Hub connection failed during the Lore WebSocket upgrade; retry or check the Hub with veoveo doctor"
        ),
        _ => anyhow::anyhow!(
            "the Hub Lore WebSocket did not complete a valid upgrade; check the Hub with veoveo doctor"
        ),
    }
}

fn strong_tag(tag: &HeaderValue) -> bool {
    let tag = tag.as_bytes();
    tag.len() == 66
        && tag[0] == b'"'
        && tag[65] == b'"'
        && tag[1..65].iter().all(u8::is_ascii_hexdigit)
}

async fn interrupted() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn forward(local: AsyncStream, websocket: WebSocket) {
    let (mut send, mut receive) = websocket.split();
    let (mut read, mut write) = tokio::io::split(local);
    let upload = async {
        let mut buffer = vec![0; FRAME_SIZE];
        while let Ok(size) = read.read(&mut buffer).await {
            if size == 0
                || !matches!(
                    timeout(
                        WRITE_TIMEOUT,
                        send.send(Message::Binary(buffer[..size].to_vec().into()))
                    )
                    .await,
                    Ok(Ok(()))
                )
            {
                break;
            }
        }
    };
    let download = async {
        while let Some(Ok(message)) = receive.next().await {
            match message {
                Message::Binary(bytes) => {
                    if !matches!(
                        timeout(WRITE_TIMEOUT, write.write_all(&bytes)).await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) | Message::Text(_) | Message::Frame(_) => break,
            }
        }
    };
    tokio::select! {
        _ = upload => {}
        _ = download => {}
    }
}

fn binding_path(root: &Path) -> Result<PathBuf> {
    Ok(lore_revision::repository::get_dot_lore_path(root)
        .map_err(|_| anyhow::anyhow!("locate the native checkout's metadata directory"))?
        .join(ORIGIN_FILE))
}

pub fn bound_hub(root: &Path) -> Result<Option<Url>> {
    let path = binding_path(root)?;
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("read the checkout's Hub binding"),
    };
    ensure!(
        metadata.is_file(),
        "the checkout's Hub binding must be a regular file"
    );
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(&path)
        .context("open the checkout's Hub binding")?;
    ensure!(
        file.metadata()?.is_file(),
        "the checkout's Hub binding must be a regular file"
    );
    let mut body = String::new();
    file.take(4097)
        .read_to_string(&mut body)
        .context("read the checkout's Hub binding")?;
    ensure!(
        body.len() <= 4096,
        "the checkout's Hub binding is too large"
    );
    let claimed = body.strip_suffix('\n').unwrap_or(&body);
    let hub = Url::parse(claimed)
        .map_err(|_| anyhow::anyhow!("the checkout has an invalid Hub binding"))?;
    check_http_origin(&hub)?;
    ensure!(
        hub.origin().ascii_serialization() == claimed,
        "the checkout has a noncanonical Hub origin"
    );
    Ok(Some(hub))
}

pub fn require_bound_hub(root: &Path, hub: &Url) -> Result<()> {
    let bound = bound_hub(root)?.context(
        "this checkout has no Hub binding; clone it again through its Hub to use native network operations",
    )?;
    ensure!(
        bound.origin() == hub.origin(),
        "this checkout belongs to {}; select that Hub or clone another checkout",
        bound.origin().ascii_serialization()
    );
    Ok(())
}

pub fn bind(root: &Path, hub: &Url) -> Result<()> {
    if bound_hub(root)?.is_some() {
        return require_bound_hub(root, hub);
    }
    let path = binding_path(root)?;
    let directory = path
        .parent()
        .context("the native checkout has no metadata directory")?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    writeln!(file, "{}", hub.origin().ascii_serialization())?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(&path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            require_bound_hub(root, hub)
        }
        Err(_) => bail!("could not record the checkout's Hub binding"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::http::Response;

    #[test]
    fn upgrade_diagnostics_report_status_without_headers_or_body() {
        let response = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::SET_COOKIE, "private-header=value")
            .body(Some(b"private body".to_vec()))
            .unwrap();
        let diagnostic = format!(
            "{:?}",
            upgrade_error(WebSocketError::Http(Box::new(response)))
        );
        assert!(diagnostic.contains("HTTP 403"));
        assert!(diagnostic.contains("veoveo login"));
        assert!(!diagnostic.contains("private"));
    }

    #[tokio::test]
    async fn a_phase_names_its_operation_at_the_shared_deadline() {
        let error = phase::<()>(Instant::now(), "fixture phase", std::future::pending())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "timed out during fixture phase");
    }
}
