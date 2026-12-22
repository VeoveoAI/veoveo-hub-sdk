//! Full read-only diagnostics, including the real native client route.
use std::{process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::{Instant, timeout};
use veoveo_hub_sdk_cli::hub::HubAccess;

use crate::{
    CommandExit, HubArgs, SIGN_IN_CHECK_TIMEOUT,
    automation::{self, Budget},
    lore_client, print_json,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Check {
    name: &'static str,
    outcome: &'static str,
    code: &'static str,
    elapsed_ms: u128,
    retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_action: Option<&'static str>,
}

impl Check {
    fn passed(name: &'static str, started: Instant, detail: Value) -> Self {
        Self {
            name,
            outcome: "passed",
            code: "ok",
            elapsed_ms: started.elapsed().as_millis(),
            retryable: false,
            detail: Some(detail),
            next_action: None,
        }
    }

    fn failed(
        name: &'static str,
        started: Instant,
        code: &'static str,
        next_action: &'static str,
    ) -> Self {
        Self {
            name,
            outcome: "failed",
            code,
            elapsed_ms: started.elapsed().as_millis(),
            retryable: false,
            detail: None,
            next_action: Some(next_action),
        }
    }

    fn skipped(name: &'static str, code: &'static str, next_action: Option<&'static str>) -> Self {
        Self {
            name,
            outcome: "skipped",
            code,
            elapsed_ms: 0,
            retryable: false,
            detail: None,
            next_action,
        }
    }
}

const SELECT_HUB: &str =
    "Choose a valid Hub with --hub or --context and check the selected profile.";
const HUB_SIGN_IN: &str = "Use veoveo login to verify the existing session; if human approval is required, run veoveo --interactive login at the selected Hub.";
const NATIVE_SIGN_IN: &str = "Check veoveo --non-interactive lore login at the selected Hub; if human approval is required, run veoveo --interactive lore login.";
const REPOSITORY_ACCESS: &str =
    "Check veoveo lore repositories and the repository's access with the owner.";

pub async fn all(hub: &mut HubArgs, explicit_repository: Option<String>) -> Result<()> {
    // Even a terminal caller or an explicit --interactive must not cause a
    // credential dialog during a read-only diagnostic.
    hub.interactive = false;
    hub.non_interactive = true;
    let mut checks = Vec::new();
    let started = Instant::now();
    let access = hub.apply_context().and_then(|()| hub.access());
    let access = match access {
        Ok(access) => {
            checks.push(Check::passed("context", started, json!({
                "hub": access.hub.origin().ascii_serialization(),
                "profile": access.profile,
                "context": hub.context,
                "credentialSource": if hub.bearer_env.is_some() { "runtime" } else if hub.keys.is_some() { "caller_key" } else { "stored_grant" },
                "interactive": false
            })));
            Some(access)
        }
        Err(error) => {
            let mut check = Check::failed("context", started, "context_unavailable", SELECT_HUB);
            // Only locally authored sign-in guidance is appropriate to show here.
            if error.is::<crate::SignInRequired>() {
                check.detail = Some(automation::error_value(&error, true));
            }
            checks.push(check);
            None
        }
    };
    if let Some(access) = &access {
        check_hub(access, &mut checks).await;
    } else {
        checks.push(Check::skipped(
            "hub_auth",
            "context_unavailable",
            Some(SELECT_HUB),
        ));
        checks.push(Check::skipped(
            "mcp_discovery",
            "context_unavailable",
            Some(SELECT_HUB),
        ));
    }

    let started = Instant::now();
    let mut checkout_id = None;
    let mut use_checkout = false;
    match lore_client::remote_checkout() {
        Ok(None) => checks.push(Check::skipped("checkout", "no_checkout", None)),
        Ok(Some(false)) => checks.push(Check::skipped("checkout", "local_only", None)),
        Ok(Some(true)) if access.is_some() => {
            let found = timeout(Budget::current().remaining(SIGN_IN_CHECK_TIMEOUT), lore_client::checkout(hub)).await;
            match found {
                Ok(Ok(Some(checkout))) => {
                    use_checkout = true;
                    checkout_id = Some(checkout.repository);
                    checks.push(Check::passed("checkout", started, json!({"remoteAttached": true})));
                }
                _ => checks.push(Check::failed("checkout", started, "checkout_binding_unverified", "Select the Hub that owns this checkout and inspect veoveo lore status --offline. Re-clone through its Hub if it has no binding.")),
            }
        }
        Ok(Some(true)) => checks.push(Check::skipped("checkout", "context_unavailable", Some(SELECT_HUB))),
        Err(_) => checks.push(Check::failed("checkout", started, "checkout_invalid", "Inspect the working tree with veoveo lore status --offline or clone it again through its Hub.")),
    }

    let target = explicit_repository.as_deref().or(checkout_id.as_deref());
    if let Some(access) = &access {
        check_native(hub, access, target, use_checkout, &mut checks).await;
    } else {
        checks.push(Check::skipped(
            "lore_transport",
            "context_unavailable",
            Some(SELECT_HUB),
        ));
        checks.push(Check::skipped(
            "lore_identity",
            "context_unavailable",
            Some(SELECT_HUB),
        ));
        checks.push(Check::skipped(
            "repository_access",
            "context_unavailable",
            Some(SELECT_HUB),
        ));
    }
    let failed = checks.iter().any(|check| check.outcome == "failed");
    if hub.json {
        let mut result = json!({"status": u8::from(failed), "checks": checks});
        if failed {
            result["error"] = json!({"code": "diagnostic_failed", "message": "one or more applicable checks failed", "retryable": false, "nextAction": "Follow the next action on each failed check."});
        }
        print_json(&result)?;
    } else {
        for check in checks {
            println!(
                "{}  {}  {} ({} ms)",
                check.name, check.outcome, check.code, check.elapsed_ms
            );
            if let Some(detail) = check.detail {
                println!("  {detail}");
            }
            if let Some(action) = check.next_action {
                println!("  {action}");
            }
        }
    }
    if failed {
        Err(CommandExit(1).into())
    } else {
        Ok(())
    }
}

pub(crate) fn discovery_detail(
    tools: usize,
    discovery: &veoveo_hub_sdk::hub::HubDiscovery,
) -> Value {
    json!({"tools":tools, "providerFailures":discovery.failures.len(),"failures":discovery.failures})
}

async fn check_hub(access: &HubAccess, checks: &mut Vec<Check>) {
    let started = Instant::now();
    // A real authenticated MCP listing establishes both admission and discovery.
    // In particular, knowing the name of a runtime bearer is not authentication.
    let answer = timeout(Budget::current().remaining(SIGN_IN_CHECK_TIMEOUT), async {
        Ok::<_, anyhow::Error>(access.client().await?.tools().await?)
    })
    .await;
    match answer {
        Ok(Ok(listing)) => {
            checks.push(Check::passed(
                "hub_auth",
                started,
                json!({"verified": true}),
            ));
            let detail = discovery_detail(listing.items.len(), &listing.discovery);
            let mut discovery = if listing.discovery.failures.is_empty() {
                Check::passed("mcp_discovery", started, detail.clone())
            } else {
                Check::failed(
                    "mcp_discovery",
                    started,
                    "provider_discovery_failed",
                    "Inspect veoveo tools and check the unavailable providers with the operator.",
                )
            };
            discovery.retryable = !listing.discovery.failures.is_empty();
            discovery.detail = Some(detail);
            checks.push(discovery);
        }
        Ok(Err(error)) => {
            let detail = automation::error_value(&error, true);
            let sign_in = detail["code"] == "sign_in_required";
            let retryable = detail["retryable"].as_bool().unwrap_or(false);
            let (code, action) = if sign_in {
                ("sign_in_required", HUB_SIGN_IN)
            } else if automation::timed_out(&error) {
                ("timeout", "Check the Hub connection or increase --timeout.")
            } else {
                (
                    "hub_connection_unverified",
                    "Check the Hub connection, the selected profile and credential admission before retrying.",
                )
            };
            let mut check = Check::failed("hub_auth", started, code, action);
            check.retryable = retryable;
            check.detail = Some(detail);
            checks.push(check);
            checks.push(Check::skipped(
                "mcp_discovery",
                "hub_auth_unverified",
                Some(action),
            ));
        }
        Err(_) => {
            let mut check = Check::failed(
                "hub_auth",
                started,
                "timeout",
                "Check the Hub connection or increase --timeout.",
            );
            check.retryable = true;
            checks.push(check);
            checks.push(Check::skipped(
                "mcp_discovery",
                "hub_auth_unverified",
                Some(HUB_SIGN_IN),
            ));
        }
    }
}

async fn check_native(
    hub: &HubArgs,
    access: &HubAccess,
    target: Option<&str>,
    use_checkout: bool,
    checks: &mut Vec<Check>,
) {
    let started = Instant::now();
    let answer = native_probe(hub, access, target, use_checkout).await;
    let events = answer
        .as_ref()
        .ok()
        .and_then(|answer| answer["events"].as_array());
    let event = |kind: &str| {
        events
            .and_then(|events| events.iter().find(|event| event["kind"] == kind))
            .map(|event| &event["data"])
    };
    let route = event("transport")
        .and_then(|data| data["route"].as_str())
        .filter(|route| matches!(*route, "hub" | "managed" | "loopback"));
    let identity = event("identity").and_then(|data| data["managed"].as_bool());
    let verified = answer.as_ref().is_ok_and(|answer| answer["status"] == 0)
        && route.is_some()
        && identity.is_some();
    if let Some(route) = route {
        checks.push(Check::passed(
            "lore_transport",
            started,
            json!({"route": route}),
        ));
    } else {
        checks.push(Check::failed(
            "lore_transport",
            started,
            "native_transport_unverified",
            "Check the selected Hub's native Lore route or the Computer's managed recipient.",
        ));
    }
    if verified {
        checks.push(Check::passed(
            "lore_identity",
            started,
            json!({"managed": identity}),
        ));
    } else {
        let mut check = Check::failed(
            "lore_identity",
            started,
            "native_identity_unverified",
            NATIVE_SIGN_IN,
        );
        // Only the bounded, recognized error categories from our own CLI child.
        if let Ok(answer) = &answer
            && let Some(code @ ("sign_in_required" | "timeout" | "command_failed")) =
                answer["error"]["code"].as_str()
        {
            check.detail = Some(json!({"errorCode": code}));
            if code == "timeout" {
                check.retryable = true;
                check.next_action = Some("Check the native route or increase --timeout.");
            }
        } else if answer.as_ref().is_err_and(automation::timed_out) {
            check.code = "timeout";
            check.retryable = true;
            check.next_action = Some("Check the native route or increase --timeout.");
        }
        checks.push(check);
    }
    if target.is_none() {
        checks.push(Check::skipped(
            "repository_access",
            "no_remote_repository_selected",
            None,
        ));
    } else if !verified {
        checks.push(Check::skipped(
            "repository_access",
            "native_identity_unverified",
            Some(NATIVE_SIGN_IN),
        ));
    } else if event("repositoryAccess").and_then(|data| data["matches"].as_u64()) == Some(1) {
        checks.push(Check::passed(
            "repository_access",
            started,
            json!({"visible": true}),
        ));
    } else {
        checks.push(Check::failed(
            "repository_access",
            started,
            "repository_missing_or_ambiguous",
            REPOSITORY_ACCESS,
        ));
    }
}

/// Reuse the normal native admission, issuer and credential verification in an
/// independent invocation. The process has no approval UI and its output is never
/// relayed verbatim. If the current checkout cannot be used, probe the selected Hub
/// itself in an empty directory; the checkout failure remains in the report.
async fn native_probe(
    hub: &HubArgs,
    access: &HubAccess,
    target: Option<&str>,
    use_checkout: bool,
) -> Result<Value> {
    let allowed = Budget::current().remaining(Duration::from_secs(60));
    let seconds = allowed.saturating_sub(Duration::from_secs(2)).as_secs();
    ensure!(seconds > 0, automation::DeadlineExceeded);
    let scratch =
        tempfile::tempdir().context("create a private directory for native diagnostics")?;
    let mut command = tokio::process::Command::new(std::env::current_exe()?);
    command.args([
        "--non-interactive",
        "--json",
        "--timeout",
        &seconds.to_string(),
        "--hub",
        access.hub.as_str(),
        "--profile",
        access.profile.as_str(),
        "--caller",
        &hub.caller,
        "--scope",
        &hub.scope,
    ]);
    if let Some(remote) = &hub.lore_remote {
        command.arg("--lore-remote").arg(remote.as_str());
    }
    if let Some(context) = &hub.context {
        command.arg("--context").arg(context);
    }
    if let Some(connect) = hub.connect {
        command.arg("--connect").arg(connect.to_string());
    }
    if let Some(path) = &hub.keys {
        command.arg("--keys").arg(std::path::absolute(path)?);
    }
    if let Some(path) = &hub.grants {
        command.arg("--grants").arg(std::path::absolute(path)?);
    }
    if let Some(variable) = &hub.bearer_env {
        command.arg("--bearer-env").arg(variable);
    }
    command.args(["lore", "login", "--diagnostic"]);
    if let Some(target) = target {
        command.arg(format!("--check-repository={target}"));
    }
    if !use_checkout {
        command.current_dir(scratch.path());
    }
    let output = timeout(
        allowed,
        command
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    let answer: Value = serde_json::from_slice(&output.stdout)
        .context("native diagnostic did not return a complete JSON result")?;
    ensure!(
        answer["status"]
            .as_u64()
            .is_some_and(|status| (status == 0) == output.status.success()),
        "native diagnostic result did not match its exit status"
    );
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_discovery_reports_the_missing_provider_and_surface() {
        let failures = json!([{"server":"sample","surface":"tools","code":"upstream_unavailable"}]);
        let discovery = serde_json::from_value(json!({"failures":failures})).unwrap();
        let detail = discovery_detail(7, &discovery);
        assert_eq!(detail["tools"], 7);
        assert_eq!(detail["providerFailures"], 1);
        assert_eq!(detail["failures"], failures);
        assert_eq!(
            discovery_detail(0, &Default::default())["failures"],
            json!([])
        );
    }
}
