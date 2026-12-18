#![cfg(feature = "native-lore")]

//! Opt-in black-box scenarios. Only the installed CLI acts on the installation.
//! Required references are supplied independently; fixture writes need separate opt-ins.
#[path = "installed_qualification/support.rs"]
mod support;

use std::{fs, path::Path, time::Duration};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use support::{
    Answer, Manifest, Runner, directory, event, expected_hex, is_hex, manifest, opt_in, optional,
    path_arg, required, safe_label, structured,
};

const READ_SECONDS: u64 = 45;
const CLONE_SECONDS: u64 = 90;
const LOCAL_SECONDS: u64 = 30;
const MAIN: &str = "main";
const MARKER_FILE: &str = "qualification-marker.txt";

#[derive(Clone)]
struct Reference {
    repository: String,
    branch: String,
    revision: String,
}

fn selected_route() -> Result<String> {
    let route = optional("VEOVEO_QUALIFY_ROUTE").unwrap_or_else(|| {
        if optional("VEOVEO_CLI_PROFILE").as_deref() == Some("computer") {
            "managed".into()
        } else {
            "hub".into()
        }
    });
    ensure!(
        matches!(route.as_str(), "hub" | "managed"),
        "VEOVEO_QUALIFY_ROUTE must be hub or managed"
    );
    Ok(route)
}

fn unique<'a>(entries: &'a Value, field: &str, expected: &str) -> Option<&'a Value> {
    let mut entries = entries
        .as_array()?
        .iter()
        .filter(|entry| entry[field] == expected);
    let entry = entries.next()?;
    entries.next().is_none().then_some(entry)
}

async fn doctor(
    runner: &mut Runner,
    cwd: &Path,
    target: Option<&str>,
    route: &str,
    checkout: bool,
) -> Result<()> {
    let mut args = vec!["doctor", "--all"];
    let repository_argument;
    if let Some(target) = target {
        repository_argument = format!("--repository={target}");
        args.push(&repository_argument);
    }
    let answer = runner
        .command(
            if checkout {
                "doctor_checkout"
            } else {
                "doctor_repository"
            },
            cwd,
            90,
            &args,
        )
        .await?;
    runner.success(&answer)?;
    let stage = answer.stage;
    let doc = answer.document;
    let check = |name| unique(&doc["checks"], "name", name);
    let passed = |name| check(name).is_some_and(|check| check["outcome"] == "passed");
    runner.check(stage, "healthy_doctor_status", doc["status"] == 0)?;
    runner.check(
        stage,
        "effective_noninteractive_context",
        passed("context")
            && check("context").is_some_and(|check| check["detail"]["interactive"] == false),
    )?;
    runner.check(
        stage,
        "authenticated_hub",
        passed("hub_auth")
            && check("hub_auth").is_some_and(|check| check["detail"]["verified"] == true),
    )?;
    runner.check(
        stage,
        "complete_mcp_discovery",
        passed("mcp_discovery")
            && check("mcp_discovery").is_some_and(|check| {
                check["detail"]["providerFailures"] == 0
                    && check["detail"]["tools"]
                        .as_u64()
                        .is_some_and(|count| count > 0)
            }),
    )?;
    runner.check(
        stage,
        "approved_native_transport",
        passed("lore_transport")
            && check("lore_transport").is_some_and(|check| check["detail"]["route"] == route),
    )?;
    runner.check(
        stage,
        "verified_native_identity",
        passed("lore_identity")
            && check("lore_identity")
                .is_some_and(|check| check["detail"]["managed"] == (route == "managed")),
    )?;
    runner.check(
        stage,
        "native_repository_visible",
        passed("repository_access")
            && check("repository_access").is_some_and(|check| check["detail"]["visible"] == true),
    )?;
    runner.check(
        stage,
        "checkout_binding_expected",
        check("checkout").is_some_and(|check| {
            if checkout {
                check["outcome"] == "passed" && check["detail"]["remoteAttached"] == true
            } else {
                check["outcome"] == "skipped" && check["code"] == "no_checkout"
            }
        }),
    )?;
    runner.fact(stage, "nativeRoute", json!(route));
    runner.fact(
        stage,
        "toolCount",
        check("mcp_discovery").unwrap()["detail"]["tools"].clone(),
    );
    Ok(())
}

async fn tools(runner: &mut Runner, cwd: &Path, required_tool: &str) -> Result<()> {
    let answer = runner
        .command("mcp_discovery", cwd, READ_SECONDS, &["tools"])
        .await?;
    runner.success(&answer)?;
    let listed = answer
        .document
        .as_array()
        .context("tools did not return a discovery array")?;
    runner.check(
        answer.stage,
        "required_tool_discovered",
        listed
            .iter()
            .any(|tool| tool["name"] == required_tool && tool["inputSchema"].is_object()),
    )?;
    runner.fact(answer.stage, "toolCount", json!(listed.len()));
    Ok(())
}

async fn mcp(
    runner: &mut Runner,
    name: &'static str,
    cwd: &Path,
    tool: &str,
    arguments: Value,
) -> Result<Answer> {
    runner
        .command(
            name,
            cwd,
            READ_SECONDS,
            &["call", tool, &arguments.to_string()],
        )
        .await
}

fn checked_content<'a>(runner: &mut Runner, answer: &'a Answer) -> Result<&'a Value> {
    runner.success(answer)?;
    let content = structured(&answer.document);
    runner.check(answer.stage, "mcp_structured_result", content.is_some())?;
    content.context("MCP did not return structured content")
}

async fn access(runner: &mut Runner, cwd: &Path, alias: &str, id: &str) -> Result<()> {
    let convenience = runner
        .command(
            "repository_access",
            cwd,
            READ_SECONDS,
            &["lore", "access", alias],
        )
        .await?;
    runner.success(&convenience)?;
    runner.check(
        convenience.stage,
        "expected_repository_access",
        convenience.document["repository"] == id && convenience.document["access"].is_array(),
    )?;
    let direct = mcp(
        runner,
        "repository_access_mcp",
        cwd,
        "console__repository_access",
        json!({"repository": id}),
    )
    .await?;
    let content = checked_content(runner, &direct)?;
    runner.check(
        direct.stage,
        "identical_cli_and_mcp_access",
        *content == convenience.document,
    )?;
    runner.fact(
        direct.stage,
        "accessEntryCount",
        json!(content["access"].as_array().map_or(0, Vec::len)),
    );
    Ok(())
}

async fn clone(
    runner: &mut Runner,
    stage_name: &'static str,
    cwd: &Path,
    alias: &str,
    destination: &Path,
    reference: &Reference,
) -> Result<()> {
    ensure!(
        !destination.exists(),
        "qualification clone destination must be absent"
    );
    let answer = runner
        .command(
            stage_name,
            cwd,
            CLONE_SECONDS,
            &[
                "lore",
                "clone",
                alias,
                path_arg(destination)?,
                "--branch",
                &reference.branch,
            ],
        )
        .await?;
    runner.success(&answer)?;
    runner.fact(answer.stage, "expectedRevision", json!(reference.revision));
    if let Some(revision) = event(&answer.document, "clone")
        .and_then(|data| data["revision"].as_str())
        .filter(|revision| is_hex(revision, 64))
    {
        runner.fact(answer.stage, "observedRevision", json!(revision));
    }
    runner.check(
        answer.stage,
        "native_clone_revision_matches",
        answer.document["status"] == 0
            && event(&answer.document, "clone")
                .is_some_and(|data| data["revision"] == reference.revision),
    )?;
    runner.check(
        answer.stage,
        "ordinary_checkout_created",
        fs::symlink_metadata(destination).is_ok_and(|metadata| metadata.is_dir()),
    )?;
    runner.fact(answer.stage, "revision", json!(reference.revision));
    Ok(())
}

async fn head(
    runner: &mut Runner,
    stage_name: &'static str,
    checkout: &Path,
    reference: &Reference,
) -> Result<usize> {
    let answer = runner
        .command(
            stage_name,
            checkout,
            LOCAL_SECONDS,
            &["lore", "status", "--offline", "--no-scan"],
        )
        .await?;
    runner.success(&answer)?;
    let data = event(&answer.document, "head");
    runner.fact(answer.stage, "expectedRevision", json!(reference.revision));
    if let Some(revision) = data
        .and_then(|data| data["revision"].as_str())
        .filter(|revision| is_hex(revision, 64))
    {
        runner.fact(answer.stage, "observedRevision", json!(revision));
    }
    runner.check(
        answer.stage,
        "expected_native_repository_branch_head",
        answer.document["status"] == 0
            && data.is_some_and(|data| {
                data["repository"] == reference.repository
                    && data["branchName"] == reference.branch
                    && data["revision"] == reference.revision
            }),
    )?;
    runner.fact(answer.stage, "repository", json!(reference.repository));
    runner.fact(answer.stage, "branch", json!(reference.branch));
    runner.fact(answer.stage, "revision", json!(reference.revision));
    Ok(answer.stage)
}

fn record_manifest(runner: &mut Runner, stage: usize, checkout: &Path) -> Result<Manifest> {
    let actual = manifest(checkout)?;
    runner.fact(
        stage,
        "manifest",
        serde_json::to_value(&actual).context("encode aggregate checkout manifest")?,
    );
    Ok(actual)
}

#[tokio::test]
#[ignore = "requires installed CLI, caller's existing sign-in and independent fixture reference"]
async fn installed_user_read_only() -> Result<()> {
    let reference = Reference {
        repository: expected_hex("VEOVEO_QUALIFY_REPOSITORY_ID", 32)?,
        branch: optional("VEOVEO_QUALIFY_BRANCH").unwrap_or_else(|| MAIN.into()),
        revision: expected_hex("VEOVEO_QUALIFY_REVISION", 64)?,
    };
    ensure!(
        safe_label(&reference.branch, 128),
        "unsafe qualification branch name"
    );
    let alias =
        optional("VEOVEO_QUALIFY_REPOSITORY").unwrap_or_else(|| reference.repository.clone());
    let expected_manifest = expected_hex("VEOVEO_QUALIFY_MANIFEST_SHA256", 64)?;
    let route = selected_route()?;
    let scratch = tempfile::tempdir().context("create the disposable qualification directory")?;
    let checkout = scratch.path().join("clone");
    let mut runner = Runner::new("installed_user_read_only")?;
    runner.version(scratch.path()).await?;
    doctor(&mut runner, scratch.path(), Some(&alias), &route, false).await?;
    tools(&mut runner, scratch.path(), "console__repository_access").await?;
    access(&mut runner, scratch.path(), &alias, &reference.repository).await?;
    clone(
        &mut runner,
        "clone",
        scratch.path(),
        &alias,
        &checkout,
        &reference,
    )
    .await?;
    let before_stage = head(
        &mut runner,
        "head_before_diagnostics",
        &checkout,
        &reference,
    )
    .await?;
    let before = record_manifest(&mut runner, before_stage, &checkout)?;
    runner.fact(
        before_stage,
        "expectedManifestSha256",
        json!(expected_manifest),
    );
    runner.check(
        before_stage,
        "independent_file_manifest_matches",
        before.manifest_sha256 == expected_manifest,
    )?;
    doctor(&mut runner, &checkout, None, &route, true).await?;
    let after_stage = head(&mut runner, "head_after_diagnostics", &checkout, &reference).await?;
    let after = record_manifest(&mut runner, after_stage, &checkout)?;
    runner.check(
        after_stage,
        "files_unchanged_after_diagnostics",
        before == after,
    )?;
    scratch
        .close()
        .map_err(|_| anyhow::anyhow!("could not clean the disposable qualification checkout"))?;
    runner.finish();
    Ok(())
}

fn installation_checks(
    runner: &mut Runner,
    answer: &Answer,
    action: &str,
    expected_route: Option<&str>,
) -> Result<()> {
    runner.success(answer)?;
    let stage = answer.stage;
    let doc = &answer.document;
    runner.check(
        stage,
        "installer_ready",
        doc["action"] == action
            && doc["status"] == 0
            && doc["installerExit"] == 0
            && doc["outcome"] == "ready",
    )?;
    let checks = doc["checks"]
        .as_array()
        .context("installation diagnostic checks missing")?;
    for name in ["local_tools", "kubernetes", "openshell", "hub"] {
        runner.check(
            stage,
            "owner_check_passed",
            checks
                .iter()
                .any(|check| check["name"] == name && check["code"] == "ok"),
        )?;
    }
    let route = unique(&doc["checks"], "name", "openshell")
        .and_then(|check| check["route"].as_str())
        .filter(|route| matches!(*route, "configured" | "kubernetes_portforward"));
    runner.check(
        stage,
        "installer_route_verified",
        route.is_some() && expected_route.is_none_or(|expected| route == Some(expected)),
    )?;
    runner.fact(stage, "openshellRoute", json!(route));
    if action == "preflight" {
        for name in ["nodes", "registry", "buildkit"] {
            runner.check(
                stage,
                "deployment_check_passed",
                checks
                    .iter()
                    .any(|check| check["name"] == name && check["code"] == "ok"),
            )?;
        }
        let mut measurements = Vec::new();
        for name in ["node_filesystem", "image_filesystem"] {
            let rows: Vec<_> = checks
                .iter()
                .filter(|check| check["name"] == name)
                .collect();
            runner.check(stage, "filesystem_measurements_present", !rows.is_empty())?;
            for row in rows {
                let available = row["availableBytes"].as_u64();
                let required = row["requiredBytes"].as_u64();
                runner.check(
                    stage,
                    "filesystem_margin_sufficient",
                    row["code"] == "ok"
                        && available
                            .zip(required)
                            .is_some_and(|(available, required)| available >= required)
                        && row["node"].as_u64().is_some_and(|node| node > 0),
                )?;
                measurements.push(json!({"name":name,"node":row["node"],"availableBytes":available,"requiredBytes":required}));
            }
        }
        runner.fact(stage, "filesystems", json!(measurements));
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the installed operator CLI and installer, trusted private inputs and independently supplied expected scope"]
async fn installed_operator_read_only() -> Result<()> {
    let repository = directory("VEOVEO_QUALIFY_INSTALLATION_REPOSITORY")?;
    let private = directory("VEOVEO_QUALIFY_INSTALLATION_PRIVATE")?;
    let peak = required("VEOVEO_QUALIFY_PEAK_BYTES")?
        .parse::<u64>()
        .context("VEOVEO_QUALIFY_PEAK_BYTES must be a positive integer")?;
    ensure!(
        peak > 0,
        "provide a positive peak estimate for this qualification"
    );
    let step = required("VEOVEO_QUALIFY_PLAN_STEP")?;
    ensure!(
        safe_label(&step, 128),
        "invalid installation qualification step name"
    );
    let expected_position = required("VEOVEO_QUALIFY_PLAN_POSITION")?
        .parse::<u32>()
        .context("VEOVEO_QUALIFY_PLAN_POSITION must be a positive step position")?;
    ensure!(
        expected_position > 0,
        "provide the one-based installation step position"
    );
    let expected_exit = optional("VEOVEO_QUALIFY_PLAN_EXIT")
        .unwrap_or_else(|| "0".into())
        .parse::<i32>()
        .context("invalid expected plan exit")?;
    ensure!(
        matches!(expected_exit, 0 | 2 | 3 | 4),
        "expected plan exit must be 0, 2, 3 or 4"
    );
    let expected_route = optional("VEOVEO_QUALIFY_OPERATOR_ROUTE");
    ensure!(
        expected_route
            .as_deref()
            .is_none_or(|route| matches!(route, "configured" | "kubernetes_portforward")),
        "invalid expected operator route"
    );
    let scratch =
        tempfile::tempdir().context("create the disposable operator qualification directory")?;
    let mut runner = Runner::new("installed_operator_read_only")?;
    let installer = runner.installer()?;
    runner.version(scratch.path()).await?;
    let common = [
        "--repository",
        path_arg(&repository)?,
        "--private",
        path_arg(&private)?,
        "--installer",
        path_arg(&installer)?,
    ];
    let mut args = vec!["installation", "doctor"];
    args.extend(common);
    let doctor_answer = runner
        .command("installation_doctor", scratch.path(), 90, &args)
        .await?;
    installation_checks(
        &mut runner,
        &doctor_answer,
        "doctor",
        expected_route.as_deref(),
    )?;
    let peak = peak.to_string();
    let mut args = vec!["installation", "preflight", "--peak-bytes", &peak];
    args.extend(common);
    let preflight = runner
        .command("installation_preflight", scratch.path(), 120, &args)
        .await?;
    installation_checks(
        &mut runner,
        &preflight,
        "preflight",
        expected_route.as_deref(),
    )?;
    let mut args = vec!["installation", "plan", "--step", &step];
    args.extend(common);
    let plan = runner
        .command("installation_scoped_plan", scratch.path(), 120, &args)
        .await?;
    let observed_position = plan.document["checks"][0]["step"].as_u64();
    runner.fact(plan.stage, "expectedPlanPosition", json!(expected_position));
    runner.fact(plan.stage, "observedPlanPosition", json!(observed_position));
    let outcome = match expected_exit {
        0 => "matches",
        2 => "differences",
        3 => "unreadable",
        _ => "differences_and_unreadable",
    };
    runner.check(
        plan.stage,
        "independent_plan_outcome_matches",
        plan.exit == expected_exit
            && plan.document["status"] == expected_exit
            && plan.document["installerExit"] == expected_exit
            && plan.document["action"] == "plan"
            && plan.document["outcome"] == outcome,
    )?;
    runner.check(
        plan.stage,
        "exact_scoped_comparison_position",
        plan.document["checks"].as_array().is_some_and(|checks| {
            checks.len() == 1
                && checks[0]["name"] == "comparison"
                && observed_position == Some(u64::from(expected_position))
        }),
    )?;
    let counts = &plan.document["counts"];
    let differences = counts["differences"].as_u64();
    let unreadable = counts["unreadable"].as_u64();
    runner.check(
        plan.stage,
        "plan_counts_match_outcome",
        counts["matching"].as_u64().is_some()
            && differences.is_some_and(|count| (count > 0) == matches!(expected_exit, 2 | 4))
            && unreadable.is_some_and(|count| (count > 0) == matches!(expected_exit, 3 | 4)),
    )?;
    runner.fact(plan.stage, "planOutcome", json!(outcome));
    runner.fact(
        plan.stage,
        "counts",
        json!({"matching":counts["matching"],"differences":differences,"unreadable":unreadable}),
    );
    scratch.close().map_err(|_| {
        anyhow::anyhow!("could not clean the disposable operator qualification directory")
    })?;
    runner.finish();
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Owner,
    Reader,
}
impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Reader => "reader",
        }
    }
}

struct FixtureAuthority {
    caller: String,
    email: Option<String>,
    watch: Value,
    route: Option<Value>,
}

/// Positively establish the fixture's direct assignment of the current caller.
/// Exactly one owner may write, and no member or write-capable group may appear.
/// Factory's caller principal is compared in memory; private principals never enter evidence.
fn fixture_authority(
    state: &Value,
    repo: &str,
    role: Role,
    revision: &str,
    server: &str,
) -> Result<FixtureAuthority> {
    ensure!(
        state["scope"] == "own",
        "Factory answer is not scoped to the caller"
    );
    let caller = state["caller"]
        .as_str()
        .filter(|caller| !caller.is_empty())
        .context("Factory did not report an authenticated caller")?;
    let repository = unique(&state["repositories"], "id", repo)
        .context("the fixture is absent or ambiguous in the caller's Factory inventory")?;
    ensure!(
        repository["reached"] == true && repository["branchesError"].is_null(),
        "the caller cannot reach the fixture's native repository"
    );
    let assignments = repository["access"]
        .as_array()
        .context("the fixture has no access inventory")?;
    let mut owner = None;
    let mut own_assignment = None;
    for entry in assignments {
        let principal = entry["principal"]
            .as_str()
            .filter(|principal| !principal.is_empty());
        let group = entry["group"].as_str().filter(|group| !group.is_empty());
        ensure!(
            principal.is_some() != group.is_some(),
            "the fixture has an ambiguous access assignment"
        );
        match entry["level"].as_str() {
            Some("owner") => {
                ensure!(
                    owner.is_none() && principal.is_some(),
                    "the fixture must have exactly one directly assigned owner"
                );
                owner = principal;
            }
            Some("reader") => {}
            _ => anyhow::bail!("the fixture has an additional or unrecognized writer assignment"),
        }
        if principal == Some(caller) {
            ensure!(
                own_assignment.is_none(),
                "the caller has ambiguous fixture assignments"
            );
            own_assignment = entry["level"].as_str();
        }
    }
    let owner = owner.context("the fixture has no directly assigned owner")?;
    ensure!(
        own_assignment == Some(role.name()) && (caller == owner) == (role == Role::Owner),
        "the current caller lacks the independently required fixture role"
    );
    let branch = unique(&repository["branches"], "name", MAIN)
        .context("the fixture has no unambiguous watched main branch")?;
    ensure!(
        branch["latest"] == revision,
        "the fixture's live main head differs from the independently supplied revision"
    );
    let watch = repository["watch"].clone();
    ensure!(
        watch["watcher"] == owner && watch["failed"].is_null(),
        "the fixture has no healthy owner watch"
    );
    ensure!(
        veoveo_types::ServerSlug::parse(server).is_ok() && repository["server"] == server,
        "the fixture's registered server differs from the supplied server slug"
    );
    let route = if role == Role::Owner {
        let route = unique(&state["routes"], "server", server)
            .context("the supplied server has no unambiguous caller route")?;
        ensure!(
            route["branch"] == MAIN
                && route["unavailable"].is_null()
                && route["selected"].is_boolean(),
            "the caller is not routed to the fixture's main branch"
        );
        Some(route.clone())
    } else {
        None
    };
    let email = unique(&state["people"], "principal", caller)
        .and_then(|person| person["email"].as_str())
        .map(str::to_owned);
    Ok(FixtureAuthority {
        caller: caller.to_owned(),
        email,
        watch,
        route,
    })
}

async fn catalog_role(
    runner: &mut Runner,
    cwd: &Path,
    reference: &Reference,
    role: Role,
) -> Result<()> {
    let answer = runner
        .command(
            "repository_catalog_role",
            cwd,
            READ_SECONDS,
            &["lore", "repositories"],
        )
        .await?;
    runner.success(&answer)?;
    let entry = unique(
        &answer.document["repositories"],
        "id",
        &reference.repository,
    );
    runner.check(
        answer.stage,
        "fixture_visible_in_repository_catalog",
        entry.is_some(),
    )?;
    // The standalone catalog includes effective access. A managed Computer's Repo
    // discovery omits it, so the direct Factory assignment below is mandatory in both.
    if let Some(access) = entry.and_then(|entry| entry["access"].as_str()) {
        runner.check(
            answer.stage,
            "effective_catalog_role_matches",
            access == role.name(),
        )?;
        runner.fact(answer.stage, "catalogRole", json!(role.name()));
    }
    Ok(())
}

async fn factory_authority(
    runner: &mut Runner,
    name: &'static str,
    cwd: &Path,
    reference: &Reference,
    role: Role,
    server: &str,
    previous: Option<&FixtureAuthority>,
) -> Result<FixtureAuthority> {
    let answer = runner
        .command(name, cwd, READ_SECONDS, &["factory", "list"])
        .await?;
    runner.success(&answer)?;
    let authority = fixture_authority(
        &answer.document,
        &reference.repository,
        role,
        &reference.revision,
        server,
    );
    runner.check(
        answer.stage,
        "verified_fixture_authority_and_head",
        authority.is_ok(),
    )?;
    let authority = authority?;
    if let Some(previous) = previous {
        runner.check(
            answer.stage,
            "caller_watch_and_route_unchanged",
            authority.caller == previous.caller
                && authority.watch == previous.watch
                && authority.route == previous.route,
        )?;
    }
    runner.fact(answer.stage, "role", json!(role.name()));
    runner.fact(answer.stage, "revision", json!(reference.revision));
    Ok(authority)
}

async fn same_native_caller(
    runner: &mut Runner,
    cwd: &Path,
    authority: &FixtureAuthority,
    expected_caller: Option<&str>,
) -> Result<()> {
    let who = runner
        .command("verified_hub_caller", cwd, READ_SECONDS, &["whoami"])
        .await?;
    runner.success(&who)?;
    runner.check(
        who.stage,
        "same_authenticated_caller",
        who.document["caller"] == authority.caller
            && expected_caller.is_none_or(|expected| expected == authority.caller),
    )?;
    let login = runner
        .command(
            "verified_native_caller",
            cwd,
            READ_SECONDS,
            &["lore", "login"],
        )
        .await?;
    runner.success(&login)?;
    let identity = event(&login.document, "identity").and_then(|data| data["id"].as_str());
    runner.check(
        login.stage,
        "native_identity_matches_hub_person",
        login.document["status"] == 0
            && identity.is_some_and(|identity| {
                identity == authority.caller
                    || authority
                        .email
                        .as_deref()
                        .is_some_and(|email| identity.eq_ignore_ascii_case(email))
            }),
    )
}

fn fixture_server(variable: &str) -> Result<String> {
    let server = required(variable)?;
    ensure!(
        veoveo_types::ServerSlug::parse(&server).is_ok(),
        "{variable} must name the dedicated fixture server slug"
    );
    Ok(server)
}

fn check_fixture_run(runner: &mut Runner, stage: usize, checkout: &Path) -> Result<()> {
    let directory = checkout.join("openshell");
    runner.check(
        stage,
        "fixture_openshell_directory_regular",
        fs::symlink_metadata(&directory).is_ok_and(|metadata| metadata.is_dir()),
    )?;
    let metadata = fs::symlink_metadata(directory.join("run"));
    runner.check(
        stage,
        "fixture_run_regular_file",
        metadata.as_ref().is_ok_and(fs::Metadata::is_file),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        runner.check(
            stage,
            "fixture_run_executable",
            metadata.is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0),
        )?;
    }
    Ok(())
}

fn valid_marker(marker: &str) -> bool {
    marker.starts_with("cliqproof-")
        && marker.len() <= 128
        && marker
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn read_marker(checkout: &Path) -> Result<String> {
    let path = checkout.join(MARKER_FILE);
    let metadata = fs::symlink_metadata(&path)
        .map_err(|_| anyhow::anyhow!("fixture root marker is missing"))?;
    ensure!(
        metadata.is_file() && metadata.len() <= 256,
        "fixture marker must be a bounded regular file"
    );
    use std::io::Read as _;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .map_err(|_| anyhow::anyhow!("fixture marker is not readable"))?;
    ensure!(
        file.metadata().is_ok_and(|metadata| metadata.is_file()),
        "fixture marker must be a regular file"
    );
    let mut marker = String::new();
    file.take(257)
        .read_to_string(&mut marker)
        .map_err(|_| anyhow::anyhow!("fixture marker is not readable UTF-8"))?;
    ensure!(marker.len() <= 256, "fixture marker exceeds its byte limit");
    let marker = marker.trim().to_owned();
    ensure!(
        valid_marker(&marker),
        "fixture marker is not a harmless qualification marker"
    );
    Ok(marker)
}

fn write_marker(checkout: &Path, expected: &str, marker: &str) -> Result<()> {
    use std::io::Write as _;
    ensure!(
        valid_marker(marker) && read_marker(checkout)? == expected,
        "fixture marker changed before the planned local edit"
    );
    let mut options = fs::OpenOptions::new();
    options.write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(checkout.join(MARKER_FILE))
        .map_err(|_| anyhow::anyhow!("could not edit the existing fixture marker safely"))?;
    ensure!(
        file.metadata().is_ok_and(|metadata| metadata.is_file()),
        "fixture marker no longer names a regular file"
    );
    writeln!(file, "{marker}")
        .map_err(|_| anyhow::anyhow!("could not write the fixture marker"))?;
    Ok(())
}

async fn commit_marker(
    runner: &mut Runner,
    checkout: &Path,
    reference: &Reference,
    marker: &str,
) -> Result<Reference> {
    let staged = runner
        .command(
            "stage_marker",
            checkout,
            LOCAL_SECONDS,
            &["lore", "stage", "--offline", MARKER_FILE],
        )
        .await?;
    runner.success(&staged)?;
    runner.check(
        staged.stage,
        "only_fixture_marker_staged",
        staged.document["status"] == 0
            && staged.document["events"].as_array().is_some_and(|events| {
                events
                    .iter()
                    .any(|event| event["kind"] == "file" && event["data"]["path"] == MARKER_FILE)
                    && events
                        .iter()
                        .filter(|event| event["kind"] == "file")
                        .all(|event| event["data"]["path"] == MARKER_FILE)
            }),
    )?;
    let message = format!("Qualification marker {marker}");
    let committed = runner
        .command(
            "commit_marker",
            checkout,
            LOCAL_SECONDS,
            &["lore", "commit", "--offline", "-m", &message],
        )
        .await?;
    runner.success(&committed)?;
    let revision = event(&committed.document, "revision")
        .and_then(|event| event["revision"].as_str())
        .filter(|revision| is_hex(revision, 64))
        .context("Lore did not report a valid new local revision")?;
    runner.check(
        committed.stage,
        "new_local_revision",
        committed.document["status"] == 0 && revision != reference.revision,
    )?;
    let committed = Reference {
        revision: revision.to_owned(),
        ..reference.clone()
    };
    let stage = head(runner, "head_after_local_commit", checkout, &committed).await?;
    check_fixture_run(runner, stage, checkout)?;
    runner.fact(stage, "marker", json!(marker));
    Ok(committed)
}

fn observed_revision(value: &Value) -> Option<&str> {
    value.as_str().filter(|revision| is_hex(revision, 64))
}

fn record_serving(runner: &mut Runner, stage: usize, status: &Value, target: &Reference) {
    let phase = status["sandbox"]["phase"].as_str().filter(|phase| {
        matches!(
            *phase,
            "provisioning"
                | "starting"
                | "ready"
                | "stopping"
                | "stopped"
                | "completed"
                | "error"
                | "deleting"
                | "unknown"
        )
    });
    runner.fact(stage, "expectedRevision", json!(target.revision));
    runner.fact(
        stage,
        "appliedRevision",
        json!(observed_revision(&status["appliedRevision"])),
    );
    runner.fact(
        stage,
        "servingRevision",
        json!(observed_revision(&status["servingRevision"])),
    );
    runner.fact(stage, "expectedPhase", json!("ready"));
    runner.fact(stage, "phase", json!(phase));
}

fn marker_matches(content: &Value, target: &Reference, marker: &str) -> bool {
    content["revision"] == target.revision && content["marker"] == marker
}

fn exact_receipt(answer: &Answer, target: &Reference) -> bool {
    let receipt = &answer.document["push"];
    answer.exit == 0
        && answer.document["status"] == 0
        && answer.document.get("partialPush").is_none()
        && receipt["repository"] == target.repository
        && receipt["branch"] == target.branch
        && receipt["revision"] == target.revision
}

fn serving_ready(status: &Value, target: &Reference) -> bool {
    status["appliedRevision"] == target.revision
        && status["servingRevision"] == target.revision
        && status["sandbox"]["phase"] == "ready"
        && status["failed"].is_null()
        && status["prepareFailure"].is_null()
}

fn serving(status: &Value, target: &Reference, watcher: &Value) -> bool {
    serving_ready(status, target) && status.get("watch") == Some(watcher)
}

fn inventory_serving(status: &Value, target: &Reference, watcher: &Value) -> bool {
    // Factory's inventory puts the watch on the repository, not the instance.
    // The independent console__status read must still supply the full watch.
    serving_ready(status, target) && status.get("watch").is_none_or(|watch| watch == watcher)
}

fn previous_or_pending_revision(
    value: &Value,
    target: &Reference,
    previous: Option<&Reference>,
) -> bool {
    value.is_null()
        || value.as_str() == Some(target.revision.as_str())
        || previous.is_some_and(|previous| value.as_str() == Some(previous.revision.as_str()))
}

async fn check_serving(
    runner: &mut Runner,
    cwd: &Path,
    target: &Reference,
    watcher: &Value,
    previous: Option<&Reference>,
) -> Result<()> {
    for attempt in 1..=5 {
        let answer = mcp(
            runner,
            "independent_factory_status",
            cwd,
            "console__status",
            json!({"repository":target.repository,"branch":target.branch}),
        )
        .await?;
        let status = checked_content(runner, &answer)?;
        runner.fact(answer.stage, "attempt", json!(attempt));
        record_serving(runner, answer.stage, status, target);
        if serving(status, target, watcher) {
            runner.check(answer.stage, "exact_revision_ready_and_serving", true)?;
            return Ok(());
        }
        // A rollout observation may still be at the known prior revision, but a
        // different or failed revision is never accepted or treated as a retry.
        let pending = previous.is_some()
            && attempt < 5
            && status["watch"] == *watcher
            && status["prepareFailure"].is_null()
            && status["failed"].is_null()
            && previous_or_pending_revision(&status["appliedRevision"], target, previous)
            && previous_or_pending_revision(&status["servingRevision"], target, previous);
        runner.check(answer.stage, "only_expected_rollout_pending", pending)?;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    anyhow::bail!("the exact Factory revision did not serve within the read observation limit")
}

async fn check_marker_tool(
    runner: &mut Runner,
    cwd: &Path,
    tool: &str,
    reference: &Reference,
    marker: &str,
    previous: Option<(&Reference, &str)>,
) -> Result<()> {
    for attempt in 1..=5 {
        let answer = mcp(runner, "independent_marker_tool", cwd, tool, json!({})).await?;
        let content = checked_content(runner, &answer)?;
        runner.fact(answer.stage, "attempt", json!(attempt));
        runner.fact(answer.stage, "expectedRevision", json!(reference.revision));
        runner.fact(answer.stage, "expectedMarker", json!(marker));
        runner.fact(
            answer.stage,
            "revision",
            json!(observed_revision(&content["revision"])),
        );
        runner.fact(
            answer.stage,
            "marker",
            json!(
                content["marker"]
                    .as_str()
                    .filter(|value| valid_marker(value))
            ),
        );
        if marker_matches(content, reference, marker) {
            runner.check(answer.stage, "exact_fresh_marker_and_revision", true)?;
            return Ok(());
        }
        let stale = attempt < 5
            && previous.is_some_and(|(previous, old_marker)| {
                marker_matches(content, previous, old_marker)
            });
        runner.check(answer.stage, "only_known_previous_marker_pending", stale)?;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    anyhow::bail!("the independent tool did not return the new marker within the observation limit")
}

#[tokio::test]
#[ignore = "explicitly opted-in publication to the isolated private watched marker fixture only"]
async fn installed_publication() -> Result<()> {
    opt_in("VEOVEO_QUALIFY_ALLOW_PUBLICATION")?;
    let mut reference = Reference {
        repository: expected_hex("VEOVEO_QUALIFY_PUBLISH_REPOSITORY_ID", 32)?,
        branch: MAIN.into(),
        revision: expected_hex("VEOVEO_QUALIFY_PUBLISH_BASE_REVISION", 64)?,
    };
    let server = fixture_server("VEOVEO_QUALIFY_PUBLISH_SERVER")?;
    let tool = required("VEOVEO_QUALIFY_PUBLISH_TOOL")?;
    ensure!(
        tool == format!("{server}__marker"),
        "supply the isolated proof server and its known marker tool"
    );
    let route = selected_route()?;
    let scratch = tempfile::tempdir().context("create the disposable publication checkout")?;
    let checkout = scratch.path().join("publication");
    let mut runner = Runner::new("installed_publication")?;
    runner.version(scratch.path()).await?;
    doctor(
        &mut runner,
        scratch.path(),
        Some(&reference.repository),
        &route,
        false,
    )
    .await?;
    catalog_role(&mut runner, scratch.path(), &reference, Role::Owner).await?;
    let authority = factory_authority(
        &mut runner,
        "publication_authority",
        scratch.path(),
        &reference,
        Role::Owner,
        &server,
        None,
    )
    .await?;
    same_native_caller(&mut runner, scratch.path(), &authority, None).await?;
    clone(
        &mut runner,
        "publication_clone",
        scratch.path(),
        &reference.repository,
        &checkout,
        &reference,
    )
    .await?;
    let stage = head(
        &mut runner,
        "publication_baseline_head",
        &checkout,
        &reference,
    )
    .await?;
    check_fixture_run(&mut runner, stage, &checkout)?;
    let mut marker = read_marker(&checkout)?;
    check_serving(
        &mut runner,
        scratch.path(),
        &reference,
        &authority.watch,
        None,
    )
    .await?;
    check_marker_tool(
        &mut runner,
        scratch.path(),
        &tool,
        &reference,
        &marker,
        None,
    )
    .await?;
    for _ in 0..2 {
        let next_marker = format!("cliqproof-qualification-{}", uuid::Uuid::new_v4().simple());
        write_marker(&checkout, &marker, &next_marker)?;
        let committed = commit_marker(&mut runner, &checkout, &reference, &next_marker).await?;
        factory_authority(
            &mut runner,
            "before_push_authority",
            scratch.path(),
            &reference,
            Role::Owner,
            &server,
            Some(&authority),
        )
        .await?;
        // Once sent, this mutation is never repeated by the test. The runner records
        // an acknowledged receipt even on a non-success factory wait or timeout.
        let pushed = runner
            .command(
                "push_wait",
                &checkout,
                900,
                &["lore", "push", "--wait", "900"],
            )
            .await?;
        record_serving(
            &mut runner,
            pushed.stage,
            &pushed.document["factory"],
            &committed,
        );
        runner.fact(pushed.stage, "expectedPush", json!({"repository":committed.repository,"branch":committed.branch,"revision":committed.revision}));
        runner.success(&pushed)?;
        runner.check(
            pushed.stage,
            "exact_acknowledged_native_push",
            exact_receipt(&pushed, &committed),
        )?;
        runner.check(
            pushed.stage,
            "exact_wait_result_serving",
            inventory_serving(&pushed.document["factory"], &committed, &authority.watch),
        )?;
        check_serving(
            &mut runner,
            scratch.path(),
            &committed,
            &authority.watch,
            Some(&reference),
        )
        .await?;
        check_marker_tool(
            &mut runner,
            scratch.path(),
            &tool,
            &committed,
            &next_marker,
            Some((&reference, &marker)),
        )
        .await?;
        factory_authority(
            &mut runner,
            "after_push_authority",
            scratch.path(),
            &committed,
            Role::Owner,
            &server,
            Some(&authority),
        )
        .await?;
        head(&mut runner, "published_head", &checkout, &committed).await?;
        reference = committed;
        marker = next_marker;
    }
    scratch
        .close()
        .map_err(|_| anyhow::anyhow!("could not clean the disposable publication checkout"))?;
    runner.finish();
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReaderTarget {
    Main,
    NewBranch,
}

fn reader_target(value: Option<&str>) -> Result<ReaderTarget> {
    match value {
        None | Some("main") => Ok(ReaderTarget::Main),
        Some("new-branch") => Ok(ReaderTarget::NewBranch),
        _ => anyhow::bail!("VEOVEO_QUALIFY_READER_TARGET must be main or new-branch"),
    }
}

fn remote_main_entry<'a>(answer: &'a Answer, reference: &Reference) -> Option<&'a Value> {
    let entry = event(&answer.document, "branch")?;
    (answer.exit == 0
        && answer.document["status"] == 0
        && entry["location"] == "remote"
        && entry["name"] == MAIN
        && entry["latest"] == reference.revision
        && entry["archived"] == false
        && entry["isCurrent"] == false
        && entry["id"].as_str().is_some_and(|id| is_hex(id, 32)))
    .then_some(entry)
}

async fn remote_main_inventory(
    runner: &mut Runner,
    stage_name: &'static str,
    checkout: &Path,
    reference: &Reference,
    previous: Option<&Value>,
) -> Result<Value> {
    let answer = runner
        .command(
            stage_name,
            checkout,
            READ_SECONDS,
            &["lore", "branch", "list", "--remote"],
        )
        .await?;
    runner.fact(answer.stage, "expectedRevision", json!(reference.revision));
    if let Some(events) = answer.document["events"].as_array() {
        runner.fact(
            answer.stage,
            "remoteBranchCount",
            json!(
                events
                    .iter()
                    .filter(|entry| entry["kind"] == "branch")
                    .count()
            ),
        );
    }
    if let Some(revision) =
        event(&answer.document, "branch").and_then(|entry| observed_revision(&entry["latest"]))
    {
        runner.fact(answer.stage, "observedRevision", json!(revision));
    }
    let main = remote_main_entry(&answer, reference);
    runner.check(
        answer.stage,
        "only_active_expected_remote_main",
        main.is_some(),
    )?;
    let main = main.context("expected one active remote main branch")?;
    if let Some(previous) = previous {
        runner.check(
            answer.stage,
            "native_remote_inventory_unchanged",
            main == previous,
        )?;
    }
    Ok(main.clone())
}

async fn create_reader_branch(
    runner: &mut Runner,
    checkout: &Path,
    reference: &Reference,
) -> Result<Reference> {
    let branch = Reference {
        branch: format!("cliqproof-reader-{}", uuid::Uuid::new_v4().simple()),
        ..reference.clone()
    };
    let answer = runner
        .command(
            "create_local_reader_branch",
            checkout,
            LOCAL_SECONDS,
            &["lore", "branch", "create", "--offline", &branch.branch],
        )
        .await?;
    runner.success(&answer)?;
    runner.fact(answer.stage, "branch", json!(branch.branch));
    runner.check(
        answer.stage,
        "local_branch_created_at_original_head",
        answer.document["status"] == 0
            && event(&answer.document, "branch").is_some_and(|entry| {
                entry["name"] == branch.branch
                    && entry["latest"] == branch.revision
                    && entry["isCommit"] == false
            }),
    )?;
    head(runner, "reader_new_branch_head", checkout, &branch).await?;
    Ok(branch)
}

fn reader_push_event_matches(answer: &Answer, committed: &Reference) -> bool {
    event(&answer.document, "branch").is_some_and(|entry| {
        entry["repository"] == committed.repository
            && entry["branch"] == committed.branch
            && entry["localRevision"] == committed.revision
            && observed_revision(&entry["remoteRevision"]).is_some()
            && entry["alreadyPushed"] == false
    })
}

#[tokio::test]
#[ignore = "explicitly opted-in denial test using the fixture's existing second reader caller"]
async fn installed_reader_cannot_push() -> Result<()> {
    opt_in("VEOVEO_QUALIFY_ALLOW_READER_PUSH")?;
    let target = match std::env::var("VEOVEO_QUALIFY_READER_TARGET") {
        Ok(value) => reader_target(Some(&value))?,
        Err(std::env::VarError::NotPresent) => reader_target(None)?,
        Err(_) => anyhow::bail!("VEOVEO_QUALIFY_READER_TARGET must be main or new-branch"),
    };
    let reference = Reference {
        repository: expected_hex("VEOVEO_QUALIFY_READER_REPOSITORY_ID", 32)?,
        branch: MAIN.into(),
        revision: expected_hex("VEOVEO_QUALIFY_READER_REVISION", 64)?,
    };
    let expected_caller = required("VEOVEO_QUALIFY_READER_CALLER")?;
    let server = fixture_server("VEOVEO_QUALIFY_READER_SERVER")?;
    let route = selected_route()?;
    let scratch = tempfile::tempdir().context("create the disposable reader checkout")?;
    let checkout = scratch.path().join("reader");
    let mut runner = Runner::new("installed_reader_cannot_push")?;
    runner.version(scratch.path()).await?;
    doctor(
        &mut runner,
        scratch.path(),
        Some(&reference.repository),
        &route,
        false,
    )
    .await?;
    catalog_role(&mut runner, scratch.path(), &reference, Role::Reader).await?;
    let authority = factory_authority(
        &mut runner,
        "reader_authority",
        scratch.path(),
        &reference,
        Role::Reader,
        &server,
        None,
    )
    .await?;
    same_native_caller(
        &mut runner,
        scratch.path(),
        &authority,
        Some(&expected_caller),
    )
    .await?;
    clone(
        &mut runner,
        "reader_clone",
        scratch.path(),
        &reference.repository,
        &checkout,
        &reference,
    )
    .await?;
    let before_stage = head(&mut runner, "reader_original_head", &checkout, &reference).await?;
    runner.fact(
        before_stage,
        "readerTarget",
        json!(match target {
            ReaderTarget::Main => "main",
            ReaderTarget::NewBranch => "new-branch",
        }),
    );
    check_fixture_run(&mut runner, before_stage, &checkout)?;
    let before = record_manifest(&mut runner, before_stage, &checkout)?;
    let marker = read_marker(&checkout)?;
    let (local, remote_before) = match target {
        ReaderTarget::Main => (reference.clone(), None),
        ReaderTarget::NewBranch => {
            let inventory = remote_main_inventory(
                &mut runner,
                "reader_remote_inventory_before",
                &checkout,
                &reference,
                None,
            )
            .await?;
            let local = create_reader_branch(&mut runner, &checkout, &reference).await?;
            (local, Some(inventory))
        }
    };
    let denied_marker = format!("cliqproof-reader-{}", uuid::Uuid::new_v4().simple());
    write_marker(&checkout, &marker, &denied_marker)?;
    let committed = commit_marker(&mut runner, &checkout, &local, &denied_marker).await?;
    factory_authority(
        &mut runner,
        "before_reader_push_authority",
        scratch.path(),
        &reference,
        Role::Reader,
        &server,
        Some(&authority),
    )
    .await?;
    let denied = runner
        .command(
            "reader_push_denied",
            &checkout,
            CLONE_SECONDS,
            &["lore", "push"],
        )
        .await?;
    // Preserve the observed status and receipt presence before checking the
    // refusal. The CLI constructs the fixed diagnostic from Lore's FFI status.
    runner.fact(
        denied.stage,
        "loreStatus",
        json!(native_lore_status(&denied)),
    );
    runner.fact(
        denied.stage,
        "pushPresent",
        json!(denied.document.get("push").is_some()),
    );
    runner.fact(
        denied.stage,
        "partialPushPresent",
        json!(denied.document.get("partialPush").is_some()),
    );
    let attempted = if target == ReaderTarget::NewBranch {
        runner.fact(denied.stage, "repository", json!(committed.repository));
        runner.fact(denied.stage, "branch", json!(committed.branch));
        runner.fact(denied.stage, "expectedRevision", json!(committed.revision));
        if let Some(entry) = event(&denied.document, "branch") {
            runner.fact(
                denied.stage,
                "observedRevision",
                json!(observed_revision(&entry["localRevision"])),
            );
            runner.fact(
                denied.stage,
                "pushRemoteRevision",
                json!(observed_revision(&entry["remoteRevision"])),
            );
            runner.fact(
                denied.stage,
                "pushAlreadyPushed",
                json!(entry["alreadyPushed"].as_bool()),
            );
        }
        runner.check(
            denied.stage,
            "exact_new_branch_push_event",
            reader_push_event_matches(&denied, &committed),
        )
    } else {
        Ok(())
    };
    let refusal = runner.check(
        denied.stage,
        "native_authorization_refusal",
        native_reader_denial(&denied),
    );
    // Read back the remote even if the returned result did not prove a denial.
    // An unchanged checkout cannot make an unrelated error an authorization refusal.
    let inventory_reconciliation = if let Some(previous) = remote_before.as_ref() {
        remote_main_inventory(
            &mut runner,
            "reader_remote_inventory_after",
            &checkout,
            &reference,
            Some(previous),
        )
        .await
        .map(|_| ())
    } else {
        Ok(())
    };
    let fresh = scratch.path().join("reader-fresh");
    clone(
        &mut runner,
        "reader_remote_readback",
        scratch.path(),
        &reference.repository,
        &fresh,
        &reference,
    )
    .await?;
    let stage = head(
        &mut runner,
        "reader_remote_head_unchanged",
        &fresh,
        &reference,
    )
    .await?;
    check_fixture_run(&mut runner, stage, &fresh)?;
    let after = record_manifest(&mut runner, stage, &fresh)?;
    runner.check(
        stage,
        "reader_left_remote_bytes_unchanged",
        before == after && read_marker(&fresh)? == marker,
    )?;
    scratch
        .close()
        .map_err(|_| anyhow::anyhow!("could not clean the disposable reader directories"))?;
    inventory_reconciliation?;
    attempted?;
    refusal?;
    runner.finish();
    Ok(())
}

fn native_lore_status(answer: &Answer) -> Option<i32> {
    let encoded = answer.document["error"]["message"]
        .as_str()?
        .strip_prefix("native Lore command failed (Lore status ")?
        .strip_suffix(')')?;
    let status: i32 = encoded.parse().ok()?;
    (status.to_string() == encoded).then_some(status)
}

fn native_reader_denial(answer: &Answer) -> bool {
    answer.exit == 1
        && answer.document["status"] == 1
        && answer.document["error"]["code"] == "command_failed"
        && native_lore_status(answer) == Some(17)
        && answer.document.get("push").is_none()
        && answer.document.get("partialPush").is_none()
}

#[tokio::test]
#[ignore = "run only after the owner independently removes the temporary reader grant"]
async fn installed_restricted_repository_read() -> Result<()> {
    opt_in("VEOVEO_QUALIFY_ALLOW_RESTRICTED")?;
    let repository = expected_hex("VEOVEO_QUALIFY_READER_REPOSITORY_ID", 32)?;
    let expected_caller = required("VEOVEO_QUALIFY_READER_CALLER")?;
    let scratch = tempfile::tempdir().context("create the disposable restricted-read directory")?;
    let mut runner = Runner::new("installed_restricted_repository_read")?;
    runner.version(scratch.path()).await?;
    tools(&mut runner, scratch.path(), "console__repository_access").await?;
    let who = runner
        .command(
            "restricted_caller_positive_control",
            scratch.path(),
            READ_SECONDS,
            &["whoami"],
        )
        .await?;
    runner.success(&who)?;
    runner.check(
        who.stage,
        "same_authenticated_reader_caller",
        who.document["caller"] == expected_caller,
    )?;
    let catalog = runner
        .command(
            "restricted_catalog_positive_control",
            scratch.path(),
            READ_SECONDS,
            &["lore", "repositories"],
        )
        .await?;
    runner.success(&catalog)?;
    runner.check(
        catalog.stage,
        "fixture_absent_from_healthy_catalog",
        catalog.document["repositories"]
            .as_array()
            .is_some_and(|entries| entries.iter().all(|entry| entry["id"] != repository)),
    )?;
    let denied = runner
        .command(
            "restricted_cli_access",
            scratch.path(),
            READ_SECONDS,
            &["lore", "access", &repository],
        )
        .await?;
    runner.check(
        denied.stage,
        "cli_repository_access_refused",
        denied.exit == 1
            && denied.document["status"] == 1
            && denied.document["error"]["code"] == "command_failed"
            && denied.document["error"]["message"]
                == "console__repository_access did not return a successful structured result"
            && denied.document.get("access").is_none(),
    )?;
    let direct = mcp(
        &mut runner,
        "restricted_direct_mcp_access",
        scratch.path(),
        "console__repository_access",
        json!({"repository":repository}),
    )
    .await?;
    runner.check(
        direct.stage,
        "direct_mcp_repository_access_forbidden",
        restricted_mcp_denial(&direct),
    )?;
    runner.fact(direct.stage, "hubHttpStatus", json!(403));
    scratch
        .close()
        .map_err(|_| anyhow::anyhow!("could not clean the disposable restricted-read directory"))?;
    runner.finish();
    Ok(())
}

fn restricted_mcp_denial(answer: &Answer) -> bool {
    // Console uses the existing Hub HTTP 403 problem for an authenticated caller
    // with no repository grant. Only that discriminator is observed, never printed.
    answer.exit == 1
        && answer.document["isError"] == true
        && answer.document["error"]["code"] == "tool_error"
        && answer.document.get("structuredContent").is_none()
        && answer.document["content"]
            .as_array()
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry["type"] == "text"
                        && entry["text"].as_str().is_some_and(|text| {
                            text.contains(
                                "the Hub answered 403 Forbidden: No access to the repository",
                            )
                        })
                })
            })
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    #[test]
    fn reader_target_is_explicit_and_never_falls_back() {
        assert_eq!(reader_target(None).unwrap(), ReaderTarget::Main);
        assert_eq!(reader_target(Some("main")).unwrap(), ReaderTarget::Main);
        assert_eq!(
            reader_target(Some("new-branch")).unwrap(),
            ReaderTarget::NewBranch
        );
        for value in ["", "new", "MAIN", " new-branch", "main,new-branch"] {
            assert!(reader_target(Some(value)).is_err());
        }
    }

    #[test]
    fn reader_remote_inventory_requires_only_the_same_active_main_entry() {
        let reference = Reference {
            repository: "a".repeat(32),
            branch: MAIN.into(),
            revision: "b".repeat(64),
        };
        let entry = json!({
            "location": "remote", "id": "c".repeat(32), "name": MAIN,
            "latest": reference.revision, "archived": false, "isCurrent": false,
            "category": "main", "stack": [], "creator": "synthetic", "created": 1,
        });
        let answer = |entries: Vec<Value>| Answer {
            stage: 0,
            exit: 0,
            document: json!({"status": 0, "events": entries.into_iter().map(|data| json!({"kind": "branch", "data": data})).collect::<Vec<_>>()}),
        };
        let original = answer(vec![entry.clone()]);
        let before = remote_main_entry(&original, &reference).unwrap();
        assert_eq!(
            remote_main_entry(&answer(vec![entry.clone()]), &reference),
            Some(before)
        );
        let mut changed = entry.clone();
        changed["id"] = json!("d".repeat(32));
        assert_ne!(
            remote_main_entry(&answer(vec![changed]), &reference),
            Some(before)
        );
        assert!(remote_main_entry(&answer(vec![]), &reference).is_none());
        assert!(
            remote_main_entry(&answer(vec![entry.clone(), entry.clone()]), &reference).is_none()
        );
        let mut new_branch = entry.clone();
        new_branch["name"] = json!("cliqproof-reader-00000000000000000000000000000001");
        assert!(remote_main_entry(&answer(vec![entry.clone(), new_branch]), &reference).is_none());
        for (key, wrong) in [
            ("location", json!("local")),
            ("name", json!("other")),
            ("latest", json!("d".repeat(64))),
            ("archived", json!(true)),
            ("isCurrent", json!(true)),
            ("id", Value::Null),
        ] {
            let mut wrong_entry = entry.clone();
            wrong_entry[key] = wrong;
            assert!(remote_main_entry(&answer(vec![wrong_entry]), &reference).is_none());
        }
        let mut failed = answer(vec![entry.clone()]);
        failed.exit = 1;
        assert!(remote_main_entry(&failed, &reference).is_none());
        let mut failed = answer(vec![entry]);
        failed.document["status"] = json!(1);
        assert!(remote_main_entry(&failed, &reference).is_none());
    }

    #[test]
    fn new_branch_denial_requires_the_exact_attempt_event_and_native_refusal() {
        let committed = Reference {
            repository: "a".repeat(32),
            branch: "cliqproof-reader-00000000000000000000000000000001".into(),
            revision: "b".repeat(64),
        };
        let entry = json!({
            "repository": committed.repository, "branch": committed.branch,
            "localRevision": committed.revision, "remoteRevision": "c".repeat(64),
            "alreadyPushed": false,
        });
        let answer = |entries: Vec<Value>, status: i32| Answer {
            stage: 0,
            exit: 1,
            document: json!({"status": 1, "error": {"code": "command_failed", "message": format!("native Lore command failed (Lore status {status})")}, "events": entries.into_iter().map(|data| json!({"kind": "branch", "data": data})).collect::<Vec<_>>()}),
        };
        let valid = answer(vec![entry.clone()], 17);
        assert!(reader_push_event_matches(&valid, &committed) && native_reader_denial(&valid));
        let mut zero_remote = entry.clone();
        zero_remote["remoteRevision"] = json!("0".repeat(64));
        assert!(reader_push_event_matches(
            &answer(vec![zero_remote], 17),
            &committed
        ));
        let internal = answer(vec![entry.clone()], -1);
        assert!(
            reader_push_event_matches(&internal, &committed) && !native_reader_denial(&internal)
        );
        assert!(!reader_push_event_matches(&answer(vec![], 17), &committed));
        assert!(!reader_push_event_matches(
            &answer(vec![entry.clone(), entry.clone()], 17),
            &committed
        ));
        for (key, wrong) in [
            ("repository", json!("d".repeat(32))),
            ("branch", json!(MAIN)),
            ("localRevision", json!("d".repeat(64))),
            ("remoteRevision", Value::Null),
            ("alreadyPushed", json!(true)),
        ] {
            let mut wrong_entry = entry.clone();
            wrong_entry[key] = wrong;
            assert!(!reader_push_event_matches(
                &answer(vec![wrong_entry], 17),
                &committed
            ));
        }
        for key in ["push", "partialPush"] {
            let mut acknowledged = answer(vec![entry.clone()], 17);
            acknowledged.document[key] = json!({"repository": committed.repository, "branch": committed.branch, "revision": committed.revision});
            assert!(reader_push_event_matches(&acknowledged, &committed));
            assert!(!native_reader_denial(&acknowledged));
        }
    }

    #[test]
    fn native_status_evidence_accepts_only_the_canonical_signed_diagnostic() {
        let answer = |message: &str| Answer {
            stage: 0,
            exit: 1,
            document: json!({"status":1,"error":{"code":"command_failed","message":message}}),
        };
        for status in [-1, 0, 16, 17, 19, 28, 80, i32::MIN, i32::MAX] {
            let message = format!("native Lore command failed (Lore status {status})");
            assert_eq!(native_lore_status(&answer(&message)), Some(status));
            assert_eq!(native_reader_denial(&answer(&message)), status == 17);
        }
        for message in [
            "native Lore command failed (Lore status +17)",
            "native Lore command failed (Lore status 017)",
            "native Lore command failed (Lore status 17 )",
            "native Lore command failed (Lore status -0)",
            "native Lore command failed (Lore status 2147483648)",
            "native Lore command failed (Lore status 17) extra",
            "Lore status 17: another diagnostic",
            "timeout",
        ] {
            assert_eq!(native_lore_status(&answer(message)), None);
            assert!(!native_reader_denial(&answer(message)));
        }
    }

    #[test]
    fn an_unrelated_error_is_never_a_reader_permission_denial() {
        let answer = |message: &str| Answer {
            stage: 0,
            exit: 1,
            document: json!({"status":1,"error":{"code":"command_failed","message":message}}),
        };
        assert!(native_reader_denial(&answer(
            "native Lore command failed (Lore status 17)"
        )));
        assert!(!native_reader_denial(&answer(
            "native Lore command failed (Lore status 80)"
        )));
        assert!(!native_reader_denial(&answer("timeout")));
        let mut partial = answer("native Lore command failed (Lore status 17)");
        partial.document["partialPush"] =
            json!({"repository":"fixture","branch":"main","revision":"revision"});
        assert!(!native_reader_denial(&partial));
        let mut full = answer("native Lore command failed (Lore status 17)");
        full.document["push"] = Value::Null;
        assert!(!native_reader_denial(&full));
        let mut wrong_code = answer("native Lore command failed (Lore status 17)");
        wrong_code.document["error"]["code"] = json!("tool_error");
        assert!(!native_reader_denial(&wrong_code));
        let mut wrong_status = answer("native Lore command failed (Lore status 17)");
        wrong_status.document["status"] = json!(0);
        assert!(!native_reader_denial(&wrong_status));
        let mut wrong_exit = answer("native Lore command failed (Lore status 17)");
        wrong_exit.exit = 0;
        assert!(!native_reader_denial(&wrong_exit));
        let direct = |text: &str| Answer {
            stage: 0,
            exit: 1,
            document: json!({"status":1,"isError":true,"error":{"code":"tool_error"},"content":[{"type":"text","text":text}]}),
        };
        assert!(restricted_mcp_denial(&direct(
            "access: the Hub answered 403 Forbidden: No access to the repository"
        )));
        assert!(!restricted_mcp_denial(&direct(
            "the Hub could not be reached"
        )));
        assert!(!restricted_mcp_denial(&direct(
            "the Hub answered 401 Unauthorized"
        )));
    }
    #[test]
    fn exact_serving_marker_and_receipt_reject_stale_or_incomplete_observations() {
        let target = Reference {
            repository: "a".repeat(32),
            branch: MAIN.into(),
            revision: "b".repeat(64),
        };
        let watcher = json!({"watcher":"fixture-owner","failed":null});
        let status = json!({"appliedRevision":target.revision,"servingRevision":target.revision,"watch":watcher,"failed":null,"sandbox":{"phase":"ready"}});
        assert!(serving(&status, &target, &watcher));
        assert!(inventory_serving(&status, &target, &watcher));
        let mut inventory = status.clone();
        inventory.as_object_mut().unwrap().remove("watch");
        assert!(inventory_serving(&inventory, &target, &watcher));
        assert!(!serving(&inventory, &target, &watcher));
        inventory["watch"] = Value::Null;
        assert!(!inventory_serving(&inventory, &target, &watcher));
        assert!(!serving(&inventory, &target, &watcher));
        let previous = Reference {
            revision: "a".repeat(64),
            ..target.clone()
        };
        assert!(previous_or_pending_revision(
            &json!(previous.revision),
            &target,
            Some(&previous)
        ));
        assert!(previous_or_pending_revision(
            &Value::Null,
            &target,
            Some(&previous)
        ));
        assert!(!previous_or_pending_revision(
            &json!("c".repeat(64)),
            &target,
            Some(&previous)
        ));
        for revision in ["c".repeat(64), "d".repeat(64)] {
            for field in ["appliedRevision", "servingRevision"] {
                let mut changed = status.clone();
                changed[field] = json!(revision);
                assert!(!serving(&changed, &target, &watcher));
                changed.as_object_mut().unwrap().remove("watch");
                assert!(!inventory_serving(&changed, &target, &watcher));
            }
        }
        for (field, value) in [
            ("failed", json!({"stage":"build"})),
            ("prepareFailure", json!({"revision":target.revision})),
            ("sandbox", json!({"phase":"starting"})),
            ("watch", json!({"watcher":"other"})),
        ] {
            let mut changed = status.clone();
            changed[field] = value;
            assert!(!serving(&changed, &target, &watcher));
            assert!(!inventory_serving(&changed, &target, &watcher));
        }
        let marker = "cliqproof-qualification-exact";
        let exact = json!({"revision":target.revision,"marker":marker});
        assert!(marker_matches(&exact, &target, marker));
        assert!(!marker_matches(
            &json!({"revision":"c".repeat(64),"marker":marker}),
            &target,
            marker
        ));
        assert!(!marker_matches(
            &json!({"revision":target.revision,"marker":"cliqproof-stale"}),
            &target,
            marker
        ));
        let push = json!({"repository":target.repository,"branch":target.branch,"revision":target.revision});
        let mut answer = Answer {
            stage: 0,
            exit: 0,
            document: json!({"status":0,"push":push}),
        };
        assert!(exact_receipt(&answer, &target));
        answer.document["partialPush"] = push;
        assert!(!exact_receipt(&answer, &target));
        answer
            .document
            .as_object_mut()
            .unwrap()
            .remove("partialPush");
        answer.document["push"]["revision"] = json!("c".repeat(64));
        assert!(!exact_receipt(&answer, &target));
    }

    #[test]
    fn fixture_role_refuses_additional_writers_or_missing_direct_assignment() {
        let state = json!({"scope":"own","caller":"fixture-reader","repositories":[{"id":"fixture","reached":true,"branchesError":null,"server":"fixture-proof","branches":[{"name":"main","latest":"revision"}],"watch":{"watcher":"fixture-owner","failed":null},"access":[{"principal":"fixture-owner","level":"owner"},{"principal":"fixture-reader","level":"reader"}]}]});
        assert!(
            fixture_authority(&state, "fixture", Role::Reader, "revision", "fixture-proof").is_ok()
        );
        assert!(
            fixture_authority(&state, "fixture", Role::Owner, "revision", "fixture-proof").is_err()
        );
        let mut owner = state.clone();
        owner["caller"] = json!("fixture-owner");
        owner["routes"] =
            json!([{"server":"fixture-proof","branch":"main","unavailable":null,"selected":false}]);
        assert!(
            fixture_authority(&owner, "fixture", Role::Owner, "revision", "fixture-proof").is_ok()
        );
        owner["routes"][0]["branch"] = json!("other");
        assert!(
            fixture_authority(&owner, "fixture", Role::Owner, "revision", "fixture-proof").is_err()
        );
        let mut tenant = state.clone();
        tenant["scope"] = json!("tenant");
        assert!(
            fixture_authority(
                &tenant,
                "fixture",
                Role::Reader,
                "revision",
                "fixture-proof"
            )
            .is_err()
        );
        let mut unrelated = state.clone();
        unrelated["repositories"][0]["server"] = json!("unrelated");
        assert!(
            fixture_authority(
                &unrelated,
                "fixture",
                Role::Reader,
                "revision",
                "fixture-proof"
            )
            .is_err()
        );
        let mut extra = state.clone();
        extra["repositories"][0]["access"]
            .as_array_mut()
            .unwrap()
            .push(json!({"group":"fixture-group","level":"member"}));
        assert!(
            fixture_authority(&extra, "fixture", Role::Reader, "revision", "fixture-proof")
                .is_err()
        );
        let mut absent = state;
        absent["repositories"][0]["access"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(
            fixture_authority(
                &absent,
                "fixture",
                Role::Reader,
                "revision",
                "fixture-proof"
            )
            .is_err()
        );
    }
}
