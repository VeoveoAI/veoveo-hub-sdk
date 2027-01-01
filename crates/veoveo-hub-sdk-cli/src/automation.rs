use std::{
    cell::RefCell,
    future::Future,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use serde_json::{Value, json};
use tokio::time::{Instant, error::Elapsed, timeout_at};
use veoveo_hub_sdk::{calls::TokenErrorCode, client::CallError};
use veoveo_hub_sdk_cli::grant::SignInUnavailable;

use crate::SignInRequired;

/// One invocation's monotonic deadline, including setup and discovery.
#[derive(Clone, Copy)]
pub struct Budget(Option<Instant>);

#[derive(Debug)]
pub struct DeadlineExceeded;

impl std::fmt::Display for DeadlineExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the command exceeded its time limit")
    }
}

impl std::error::Error for DeadlineExceeded {}

pub const WORKER_BUDGET_ENV: &str = "_VEOVEO_WORKER_DEADLINE_MS";
const MAX_BUDGET: Duration = Duration::from_secs(86400);

tokio::task_local! {
    static INVOCATION: Budget;
    static TASKS: RefCell<Vec<String>>;
    static LOGIN_HINT: RefCell<Option<String>>;
    static COMPLETED_CALLS: RefCell<u64>;
}

impl Budget {
    pub fn new(seconds: Option<u64>) -> Self {
        let configured = seconds
            .map(Duration::from_secs)
            .map(|limit| limit.min(MAX_BUDGET));
        let inherited = std::env::var(WORKER_BUDGET_ENV)
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(|millis| {
                Duration::from_millis(millis)
                    .saturating_sub(unix_now())
                    .min(MAX_BUDGET)
            });
        let limit = match (configured, inherited) {
            (Some(configured), Some(inherited)) => Some(configured.min(inherited)),
            (configured, inherited) => configured.or(inherited),
        };
        Self(limit.map(|limit| Instant::now() + limit))
    }

    pub fn current() -> Self {
        INVOCATION.try_with(|budget| *budget).unwrap_or(Self(None))
    }

    pub fn deadline(self) -> Option<Instant> {
        self.0
    }

    pub fn child_deadline(self) -> Option<String> {
        let deadline = self.0?;
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .saturating_sub(Duration::from_millis(500));
        Some(unix_now().saturating_add(remaining).as_millis().to_string())
    }

    pub fn remaining(self, maximum: Duration) -> Duration {
        self.0.map_or(maximum, |deadline| {
            maximum.min(deadline.saturating_duration_since(Instant::now()))
        })
    }

    pub async fn run<T>(self, work: impl Future<Output = Result<T>>) -> Result<T> {
        match self.0 {
            Some(deadline) => timeout_at(deadline, work).await?,
            None => work.await,
        }
    }

    pub async fn scope<T>(self, work: impl Future<Output = T>) -> T {
        INVOCATION
            .scope(
                self,
                TASKS.scope(
                    RefCell::new(Vec::new()),
                    LOGIN_HINT.scope(
                        RefCell::new(None),
                        COMPLETED_CALLS.scope(RefCell::new(0), work),
                    ),
                ),
            )
            .await
    }
}

fn unix_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

pub fn set_login_hint(command: String) {
    let _ = LOGIN_HINT.try_with(|hint| *hint.borrow_mut() = Some(command));
}

fn has_login_hint() -> bool {
    LOGIN_HINT
        .try_with(|hint| hint.borrow().is_some())
        .unwrap_or(false)
}

pub fn stored_sign_in_refused(error: &CallError) -> bool {
    has_login_hint()
        && matches!(
            error,
            CallError::Refused {
                error: TokenErrorCode::InvalidGrant,
                ..
            }
        )
}

pub fn record_task(id: &str) {
    let _ = TASKS.try_with(|tasks| {
        let mut tasks = tasks.borrow_mut();
        if !tasks.iter().any(|existing| existing == id) {
            tasks.push(id.to_owned());
        }
    });
}

pub fn record_completed_call() {
    let _ = COMPLETED_CALLS.try_with(|count| *count.borrow_mut() += 1);
}

pub fn observed_tasks() -> Vec<String> {
    TASKS
        .try_with(|tasks| tasks.borrow().clone())
        .unwrap_or_default()
}

pub fn timed_out(error: &anyhow::Error) -> bool {
    error.is::<Elapsed>()
        || error.is::<DeadlineExceeded>()
        || error.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<CallError>(),
                Some(CallError::Timeout(_))
            ) || cause
                .downcast_ref::<reqwest::Error>()
                .is_some_and(reqwest::Error::is_timeout)
        })
}

/// Build a failure document without serializing provider error bodies, transport URLs
/// or credential values. Locally written command guidance is retained.
pub fn error_value(error: &anyhow::Error, read_only: bool) -> Value {
    let (code, message, next_action, retryable) = if timed_out(error) {
        if read_only {
            (
                "timeout",
                "the command exceeded its time limit".into(),
                "Retry with a larger --timeout or inspect the connection with veoveo doctor --all.",
                true,
            )
        } else {
            (
                "timeout",
                "the command exceeded its time limit; its outcome may be unknown".into(),
                "Inspect the operation, Task or repository state before retrying; the command may already have taken effect.",
                false,
            )
        }
    } else if error.is::<SignInRequired>() || error.is::<SignInUnavailable>() {
        (
            "sign_in_required",
            error.to_string(),
            "Follow the sign-in instructions in the message using an interactive human session.",
            false,
        )
    } else if let Some(call) = error.downcast_ref::<CallError>() {
        match call {
            CallError::InputRequired => (
                "input_required",
                "the tool requires additional input".into(),
                "Inspect the tool's requirements and any returned Task before continuing.",
                false,
            ),
            CallError::Rejected { code, .. } => (
                "command_failed",
                format!("the Hub rejected the request (JSON-RPC code {code})"),
                "Check the selected profile, permissions and tool arguments.",
                false,
            ),
            CallError::Refused { .. } if stored_sign_in_refused(call) => {
                let command = LOGIN_HINT.with(|hint| hint.borrow().clone().unwrap_or_default());
                (
                    "sign_in_required",
                    format!("the Hub refused the stored sign-in; run `{command} --reauthenticate`"),
                    "Approve a new grant using an interactive human session.",
                    false,
                )
            }
            CallError::Refused { .. } => (
                "command_failed",
                "the Hub refused the requested authorization".into(),
                "Check the caller's permissions and sign-in with veoveo doctor --all.",
                false,
            ),
            CallError::Task { task, .. } => {
                record_task(task);
                (
                    "command_failed",
                    "the Task ended without a successful result".into(),
                    "Inspect the Task with veoveo tasks get before retrying.",
                    false,
                )
            }
            CallError::Transport(_) => (
                "command_failed",
                "the Hub connection failed before a result was received".into(),
                "Check the connection with veoveo doctor --all and inspect the operation state before retrying a write.",
                read_only,
            ),
            _ => (
                "command_failed",
                "the Hub did not return the expected result".into(),
                "Check the tool schema, permissions and any Task state.",
                false,
            ),
        }
    } else if error.is::<crate::platform::UnconfirmedSelection>() {
        (
            "command_failed",
            crate::platform::UnconfirmedSelection::MESSAGE.into(),
            crate::platform::UnconfirmedSelection::ACTION,
            false,
        )
    } else if error.is::<crate::platform::MissingFactoryInventory>() {
        (
            "command_failed",
            error.to_string(),
            "Check Console access and availability. Resume an existing push with veoveo factory wait using the same revision and link options.",
            read_only,
        )
    } else if error.chain().any(|cause| cause.is::<reqwest::Error>()) {
        (
            "command_failed",
            "an HTTP request failed before a usable response was received".into(),
            "Check the connection with veoveo doctor --all and inspect the operation state before retrying a write.",
            read_only,
        )
    } else {
        (
            "command_failed",
            error.to_string(),
            "Check the command's arguments, context and permissions with veoveo doctor --all.",
            false,
        )
    };
    let mut value = json!({"code": code, "message": message, "nextAction": next_action, "retryable": retryable});
    if !read_only
        && (code == "timeout"
            || error.is::<crate::platform::UnconfirmedSelection>()
            || matches!(
                error.downcast_ref::<CallError>(),
                Some(CallError::Transport(_))
            )
            || error.chain().any(|cause| cause.is::<reqwest::Error>()))
    {
        value["outcome"] = json!("unknown");
    }
    value
}

pub fn document(error: &anyhow::Error, read_only: bool) -> Value {
    let mut result = json!({"status": 1, "error": error_value(error, read_only)});
    let tasks = observed_tasks();
    if !tasks.is_empty() {
        result["taskIds"] = json!(tasks);
    }
    if let Ok(completed) = COMPLETED_CALLS.try_with(|count| *count.borrow())
        && completed > 0
    {
        result["completedCalls"] = json!(completed);
    }
    result
}
