//! The `ask` loop: a chat model works on a request with the Hub's tools, as the
//! client's caller, until it answers or reaches the step limit. Every tool call goes
//! through the Hub, which authorizes it as for any other client.

use std::time::Duration;

use anyhow::Result;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject, Tool};
use serde::Serialize;
use serde_json::{Value, json};
use veoveo_hub_sdk::{
    client::{CallError, HubClient},
    hub::HubToolName,
};

use crate::model::{ChatModel, Message, function};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Model turns, each of which may call several tools.
    pub max_turns: usize,
    /// How long one tool call may take, a Task's wait included.
    pub tool_deadline: Duration,
}

/// What happened, in order, for a reader or a test.
#[derive(Debug, Clone, Serialize)]
pub struct Transcript {
    pub request: String,
    pub model: String,
    pub steps: Vec<Step>,
    pub answer: Option<String>,
    pub stop: Stop,
    pub usage: Vec<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub tool: String,
    pub arguments: Value,
    /// The result as the model received it.
    pub result: Value,
    pub is_error: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    /// The model answered without calling another tool.
    Answered,
    /// The model was still calling tools after the last allowed turn.
    TurnLimit,
    /// The model ran out of output tokens before it answered or called a tool.
    Length,
}

/// The system message: who the model acts for, through what, and the current time,
/// which requests such as "tomorrow" need.
fn instructions() -> String {
    format!(
        "You act for the user through the tools of a Veoveo installation, reached through its \
         MCP Hub. Use the tools to carry out the request rather than describing how. When a \
         tool refuses or fails, read its error and adjust or report it. Finish with a short \
         answer saying what you did and what each tool returned that matters. The current time \
         is {} UTC.",
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S")
    )
}

/// Work on `request` with every tool the client's caller sees. `observe` receives each
/// step as it completes.
pub async fn ask(
    client: &HubClient,
    model: &ChatModel,
    request: &str,
    limits: Limits,
    observe: impl FnMut(&Step),
) -> Result<Transcript> {
    ask_with_tasks(client, model, request, limits, observe, |_| {}).await
}

/// Also observe Task identifiers at admission, before awaiting their results.
pub async fn ask_with_tasks(
    client: &HubClient,
    model: &ChatModel,
    request: &str,
    limits: Limits,
    mut observe: impl FnMut(&Step),
    observe_task: impl Fn(&str) + Clone + Send + 'static,
) -> Result<Transcript> {
    let system = instructions();
    let mut messages = vec![Message::system(&system), Message::user(request)];
    let mut transcript = Transcript {
        request: request.to_owned(),
        model: model.model.clone(),
        steps: Vec::new(),
        answer: None,
        stop: Stop::TurnLimit,
        usage: Vec::new(),
    };
    for _ in 0..limits.max_turns {
        let listing = client.tools().await?;
        messages[0] = if listing.is_complete() {
            Message::system(&system)
        } else {
            Message::system(format!(
                "{system} Tool discovery is incomplete. Use available tools and report any gaps. Absence from this list does not prove a tool is unavailable."
            ))
        };
        let functions: Vec<Value> = listing.items.iter().map(function).collect();
        let completion = model.complete(&messages, &functions).await?;
        transcript.usage.push(completion.usage);
        let calls = completion.message.tool_calls.clone();
        let content = completion.message.content.clone();
        messages.push(completion.message);
        if calls.is_empty() {
            transcript.answer = content.filter(|answer| !answer.trim().is_empty());
            transcript.stop = if completion.finish_reason.as_deref() == Some("length") {
                Stop::Length
            } else {
                Stop::Answered
            };
            return Ok(transcript);
        }
        for call in calls {
            let step = run(
                client,
                &listing.items,
                &call.function.name,
                &call.function.arguments,
                limits,
                observe_task.clone(),
            )
            .await?;
            observe(&step);
            messages.push(Message::tool(call.id, step.result.to_string()));
            transcript.steps.push(step);
        }
    }
    Ok(transcript)
}

/// Run one tool call. A refusal, a malformed argument string and a failed Task all come
/// back as an error result for the model to read.
async fn run(
    client: &HubClient,
    offered: &[Tool],
    tool: &str,
    arguments: &str,
    limits: Limits,
    observe_task: impl Fn(&str) + Clone + Send + 'static,
) -> Result<Step> {
    let parsed = if arguments.trim().is_empty() {
        Ok(JsonObject::new())
    } else {
        serde_json::from_str::<JsonObject>(arguments)
    };
    let (arguments, outcome) = match parsed {
        Ok(object) if !current_tool(offered, &client.tools().await?.items, tool) => {
            return Ok(Step {
                tool: tool.to_owned(),
                arguments: Value::Object(object),
                is_error: true,
                result: json!({"isError":true,"error":"This tool is absent or changed. No call was made. Review the current tool list."}),
            });
        }
        Ok(object) => (
            Value::Object(object.clone()),
            call(client, tool, object, limits, observe_task).await,
        ),
        Err(error) => (
            Value::String(arguments.to_owned()),
            Err(anyhow::anyhow!(
                "the arguments are not a JSON object: {error}"
            )),
        ),
    };
    Ok(match outcome {
        Ok(result) => Step {
            tool: tool.to_owned(),
            arguments,
            is_error: result.is_error == Some(true),
            result: result_value(&result),
        },
        // Don't ask the model to repeat a call whose effect is unknown or that
        // requires external input. Retain its observed Task in the CLI report.
        Err(error)
            if matches!(
                error.downcast_ref::<CallError>(),
                Some(CallError::Timeout(_) | CallError::Transport(_) | CallError::InputRequired)
            ) =>
        {
            return Err(error);
        }
        Err(error) => Step {
            tool: tool.to_owned(),
            arguments,
            is_error: true,
            result: json!({ "isError": true, "error": match error.downcast_ref::<CallError>() {
                Some(CallError::Rejected { .. }) => "the Hub rejected the tool request",
                Some(CallError::Refused { .. }) => "the Hub refused authorization for the tool",
                Some(CallError::Task { .. }) => "the Task ended without a successful result",
                _ => "the tool call did not return a usable result",
            } }),
        },
    })
}

async fn call(
    client: &HubClient,
    tool: &str,
    arguments: JsonObject,
    limits: Limits,
    observe_task: impl Fn(&str) + Clone + Send + 'static,
) -> Result<CallToolResult> {
    let name = HubToolName::parse(tool)?;
    let result = client
        .call_tool(name, arguments)
        .on_task(observe_task.clone())
        .timeout(limits.tool_deadline)
        .await?;
    if let Some(task) = related_task_id(&result) {
        observe_task(task);
    }
    Ok(result)
}

/// The canonical related Task ID a tool result names, when present.
pub fn related_task_id(result: &CallToolResult) -> Option<&str> {
    result
        .meta
        .as_ref()?
        .0
        .get(veoveo_hub_sdk::RELATED_TASK_META_KEY)?
        .get("taskId")?
        .as_str()
}

/// A tool result as the model reads it: its text, its structured content, and each
/// other block by kind and address.
pub fn result_value(result: &CallToolResult) -> Value {
    let content: Vec<Value> = result
        .content
        .iter()
        .map(|block| match block {
            ContentBlock::Text(text) => json!({ "type": "text", "text": text.text }),
            ContentBlock::ResourceLink(link) => json!({
                "type": "resource_link",
                "uri": link.uri,
                "name": link.name,
                "mimeType": link.mime_type,
            }),
            other => json!({ "type": "other", "description": format!("{other:?}").chars().take(200).collect::<String>() }),
        })
        .collect();
    let mut value = json!({ "isError": result.is_error == Some(true), "content": content });
    if let Some(structured) = &result.structured_content {
        value["structuredContent"] = structured.clone();
    }
    value
}

fn current_tool(offered: &[Tool], current: &[Tool], name: &str) -> bool {
    fn unique<'a>(tools: &'a [Tool], name: &str) -> Option<&'a Tool> {
        let mut matched = tools.iter().filter(|tool| tool.name == name);
        let first = matched.next()?;
        matched.next().is_none().then_some(first)
    }
    match (unique(offered, name), unique(current, name)) {
        (Some(before), Some(now)) => before == now,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_requires_the_same_unique_tool_before_dispatch() {
        let tool = |kind| {
            serde_json::from_value::<Tool>(json!({
            "name":"lab__measure","inputSchema":{"type":"object","properties":{"x":{"type":kind}}}
        })).unwrap()
        };
        let old = [tool("string")];
        let new = [tool("number")];
        assert!(current_tool(&old, &old, "lab__measure"));
        assert!(!current_tool(&old, &new, "lab__measure"));
        assert!(!current_tool(&old, &[], "lab__measure"));
        assert!(!current_tool(&[], &new, "lab__measure"));
        assert!(!current_tool(
            &old,
            &[tool("string"), tool("string")],
            "lab__measure"
        ));
    }
}
