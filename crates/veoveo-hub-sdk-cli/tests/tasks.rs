#![cfg(feature = "native-lore")]

//! `tasks get` and `tasks cancel` as a Computer runs them, against a real MCP server that
//! runs one Task of the caller's and refuses every other identifier, as the Hub refuses
//! a Task the caller does not reach. Its one tool is a write that names that Task in its
//! result, as a write whose follow-up work runs as the caller's Task does.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::Router;
use rmcp::{
    ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskParams, ContentBlock,
        CreateTaskResult, DetailedTask, ErrorData, GetTaskParams, GetTaskResult, MetaObject,
        ServerCapabilities, ServerConfig, SubscriptionFilter, Task, TaskPayload, TaskStatus,
    },
    service::{RequestContext, RoleServer, SubscriptionContext},
    transport::streamable_http_server::StreamableHttpService,
};
use serde_json::{Value, json};

const OWN_TASK: &str = "own-task";

#[derive(Clone, Default)]
struct OneTask {
    cancellations: Arc<AtomicUsize>,
    slow_calls: Arc<AtomicUsize>,
    failing_submissions: Arc<AtomicUsize>,
    terminal_result: Arc<AtomicUsize>,
}

impl OneTask {
    fn status(&self) -> DetailedTask {
        let cancelled = self.cancellations.load(Ordering::SeqCst) > 0;
        let terminal = self.terminal_result.load(Ordering::SeqCst);
        let (status, payload) = if cancelled {
            (TaskStatus::Cancelled, TaskPayload::Cancelled)
        } else if self.failing_submissions.load(Ordering::SeqCst) > 0 {
            let error = ErrorData::internal_error("fixture rejected the work", None);
            (
                TaskStatus::Failed,
                TaskPayload::Failed {
                    error: serde_json::to_value(error)
                        .unwrap()
                        .as_object()
                        .unwrap()
                        .clone(),
                },
            )
        } else if terminal > 0 {
            let mut result = CallToolResult::success(vec![ContentBlock::text("fixture completed")]);
            result.is_error = Some(terminal == 2);
            (
                TaskStatus::Completed,
                TaskPayload::Completed {
                    result: serde_json::to_value(result)
                        .unwrap()
                        .as_object()
                        .unwrap()
                        .clone(),
                },
            )
        } else {
            (TaskStatus::Working, TaskPayload::Working)
        };
        DetailedTask::new(
            Task::new(
                OWN_TASK,
                status,
                "2026-11-03T00:00:00Z",
                "2026-11-03T00:00:00Z",
            ),
            payload,
        )
    }
}

impl ServerHandler for OneTask {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_tasks()
                .build(),
        )
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if request.name == "probe__eventual_failure" {
            // The first response acknowledges a working Task. Every subsequent
            // listen or status read observes its failed terminal receipt.
            let mut accepted = self.status().task;
            accepted.status = TaskStatus::Working;
            self.failing_submissions.fetch_add(1, Ordering::SeqCst);
            return Ok(CreateTaskResult::new(accepted).into());
        }
        if request.name == "probe__slow" {
            self.slow_calls.fetch_add(1, Ordering::SeqCst);
            return Ok(CreateTaskResult::new(self.status().task).into());
        }
        if request.name == "probe__done" || request.name == "probe__done_error" {
            self.terminal_result.store(
                if request.name == "probe__done" { 1 } else { 2 },
                Ordering::SeqCst,
            );
            return Ok(CreateTaskResult::new(self.status().task).into());
        }
        let mut result = CallToolResult::success(vec![ContentBlock::text("written")]);
        let mut meta = MetaObject::default();
        meta.0.insert(
            veoveo_hub_sdk::RELATED_TASK_META_KEY.to_owned(),
            json!({"taskId": OWN_TASK}),
        );
        result.meta = Some(meta);
        Ok(CallToolResponse::Complete(result))
    }
    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        Some(requested.clone())
    }

    async fn listen(&self, context: SubscriptionContext) -> Result<(), ErrorData> {
        context
            .sink()
            .notify_task_status(self.status())
            .await
            .unwrap();
        context.cancelled().await;
        Ok(())
    }

    async fn get_task(
        &self,
        request: GetTaskParams,
        _: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, ErrorData> {
        if request.task_id != OWN_TASK {
            return Err(ErrorData::invalid_params("no such Task", None));
        }
        Ok(GetTaskResult::new(self.status()))
    }
    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        _: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        if request.task_id != OWN_TASK {
            return Err(ErrorData::invalid_params("no such Task", None));
        }
        self.cancellations.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// The server at `{origin}/mcp/computer`, which answers only the Computer's placeholder.
async fn hub(server: OneTask) -> String {
    let served = server.clone();
    let service = StreamableHttpService::new(
        move || Ok(served.clone()),
        veoveo_hub_sdk::stateless_session_manager(),
        veoveo_hub_sdk::canonical_streamable_http_server_config(),
    );
    let router =
        Router::new()
            .nest_service("/mcp/computer", service)
            .layer(axum::middleware::from_fn(
                |request: axum::extract::Request, next: axum::middleware::Next| async move {
                    assert_eq!(
                        request.headers().get("authorization").unwrap(),
                        "Bearer openshell:resolve:env:COMPUTER_HUB_REFERENCE"
                    );
                    next.run(request).await
                },
            ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    origin
}

/// The CLI with the Computer template's environment, and its exit status and JSON output.
async fn cli(origin: &str, arguments: &[&str]) -> (bool, Value) {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_veoveo"))
        .args(arguments)
        .env_remove("VEOVEO_CLI_KEY_DIRECTORY")
        .env_remove("VEOVEO_CLI_GRANT_DIRECTORY")
        .env_remove("VEOVEO_CLI_CONNECT")
        .env("VEOVEO_CLI_HUB", origin)
        .env("VEOVEO_CLI_PROFILE", "computer")
        .env("VEOVEO_CLI_BEARER_ENV", "COMPUTER_HUB_REFERENCE")
        .env(
            "COMPUTER_HUB_REFERENCE",
            "openshell:resolve:env:COMPUTER_HUB_REFERENCE",
        )
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let printed = serde_json::from_str(&stdout).unwrap_or_else(|_| {
        panic!(
            "{arguments:?} printed no JSON: {stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.success(), printed)
}

#[tokio::test]
async fn a_computer_follows_the_task_a_write_names_and_an_unknown_one_is_refused() {
    veoveo_hub_sdk::tls::install().unwrap();
    let server = OneTask::default();
    let origin = hub(server.clone()).await;

    // A write names the caller's Task in its result's `_meta`, which `call` prints.
    let (ok, written) = cli(&origin, &["--json", "call", "probe__write", "{}"]).await;
    assert!(ok, "{written}");
    let task = written["_meta"][veoveo_hub_sdk::RELATED_TASK_META_KEY]["taskId"]
        .as_str()
        .unwrap_or_else(|| panic!("the call printed no related Task: {written}"));
    assert_eq!(task, OWN_TASK);
    assert_eq!(written["taskIds"], json!([OWN_TASK]));

    // The caller's own Task: its status, then its cancellation and the status after.
    let (ok, read) = cli(&origin, &["--json", "tasks", "get", task]).await;
    assert!(ok, "{read}");
    assert_eq!(read["taskId"], OWN_TASK);
    assert_eq!(read["status"], "working");
    let (ok, cancelled) = cli(&origin, &["--json", "tasks", "cancel", OWN_TASK]).await;
    assert!(ok, "{cancelled}");
    assert_eq!(cancelled["status"], "cancelled");
    assert_eq!(server.cancellations.load(Ordering::SeqCst), 1);

    // An identifier the server refuses prints the JSON-RPC error and fails the command.
    for command in ["get", "cancel"] {
        let (ok, refused) = cli(&origin, &["--json", "tasks", command, "unknown"]).await;
        assert!(!ok, "{refused}");
        assert_eq!(refused["refused"]["code"], -32602);
        assert_eq!(refused["error"]["code"], "task_refused");
        assert_eq!(refused["error"]["retryable"], false);
        assert_eq!(refused["taskId"], "unknown");
    }
    assert_eq!(server.cancellations.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn timeout_retains_an_acknowledged_task_without_repeating_or_cancelling_the_call() {
    veoveo_hub_sdk::tls::install().unwrap();
    let server = OneTask::default();
    let origin = hub(server.clone()).await;
    let started = std::time::Instant::now();
    let (ok, result) = cli(
        &origin,
        &["--json", "--timeout", "3", "call", "probe__slow"],
    )
    .await;
    assert!(!ok, "{result}");
    assert_eq!(result["error"]["code"], "timeout");
    assert_eq!(result["error"]["outcome"], "unknown");
    assert_eq!(result["error"]["retryable"], false);
    assert_eq!(result["taskIds"], json!([OWN_TASK]));
    assert_eq!(server.slow_calls.load(Ordering::SeqCst), 1);
    assert_eq!(server.cancellations.load(Ordering::SeqCst), 0);
    assert!(started.elapsed() < std::time::Duration::from_secs(8));
    let (ok, current) = cli(&origin, &["--json", "tasks", "get", OWN_TASK]).await;
    assert!(ok);
    assert_eq!(current["status"], "working");
}

#[tokio::test]
async fn task_ids_are_retained_in_successful_and_error_tool_results() {
    veoveo_hub_sdk::tls::install().unwrap();
    let origin = hub(OneTask::default()).await;
    for (tool, success) in [("probe__done", true), ("probe__done_error", false)] {
        let (ok, result) = cli(&origin, &["--json", "--timeout", "5", "call", tool]).await;
        assert_eq!(ok, success, "{result}");
        assert_eq!(result["taskIds"], json!([OWN_TASK]), "{result}");
        assert_eq!(result["isError"], !success);
        if !success {
            assert_eq!(result["error"]["code"], "tool_error");
        }
    }
}

#[tokio::test]
async fn a_failed_task_keeps_the_submission_id_without_replaying_the_write() {
    veoveo_hub_sdk::tls::install().unwrap();
    let server = OneTask::default();
    let origin = hub(server.clone()).await;
    let (ok, receipt) = cli(
        &origin,
        &[
            "--json",
            "--timeout",
            "6",
            "call",
            "probe__eventual_failure",
        ],
    )
    .await;
    assert!(!ok, "{receipt}");
    assert_eq!(receipt["taskIds"], json!([OWN_TASK]), "{receipt}");
    assert_eq!(receipt["error"]["retryable"], false);
    assert_eq!(receipt["error"]["code"], "command_failed");
    assert!(
        receipt["error"]["nextAction"]
            .as_str()
            .unwrap()
            .contains("tasks get")
    );
    for _ in 0..2 {
        let (read, state) = cli(
            &origin,
            &[
                "--json",
                "tasks",
                "get",
                receipt["taskIds"][0].as_str().unwrap(),
            ],
        )
        .await;
        assert!(read, "{state}");
        assert_eq!(state["status"], "failed", "{state}");
        assert_eq!(state["error"]["message"], "fixture rejected the work");
        assert!(state.get("result").is_none());
    }
    assert_eq!(server.failing_submissions.load(Ordering::SeqCst), 1);
    assert_eq!(server.cancellations.load(Ordering::SeqCst), 0);
}
