//! A client-side conformance test for a provider's Rhai context and validator.
use serde_json::{Value, json};

use super::list;
use crate::{
    hosting::testing::TestHub,
    rhai::{EXTENSION_ID, RhaiContext, RhaiToolLink, ScriptValidation},
    tool_resource_links::{TOOL_RESOURCE_LINKS_META, ToolResourceLinks},
};

/// Exercise the provider's Rhai extension as a client that has the script tool,
/// context read and validation permissions. `valid_source` and `invalid_source`
/// are provider-specific validation inputs. Neither is executed by this test.
/// Returns the context decoded from its advertised resource.
pub async fn rhai(
    hub: &TestHub,
    script_tool: &str,
    valid_source: &str,
    invalid_source: &str,
) -> RhaiContext {
    let discovery = hub.rpc("server/discover", json!({})).await;
    assert_eq!(
        discovery["result"]["capabilities"]["extensions"][EXTENSION_ID],
        json!({}),
        "the provider declares the Rhai extension"
    );
    let tools = list(hub, "tools/list", "tools").await;
    let script = named_tool(&tools, script_tool);
    let metadata = &script["_meta"];
    let link: RhaiToolLink = serde_json::from_value(metadata[EXTENSION_ID].clone())
        .expect("the discovered script tool has a typed Rhai link");
    let marker: ToolResourceLinks =
        serde_json::from_value(metadata[TOOL_RESOURCE_LINKS_META].clone())
            .expect("the provider marks its Rhai resource link for projection");
    assert_eq!(
        marker
            .extensions
            .iter()
            .filter(|key| key.as_str() == EXTENSION_ID)
            .count(),
        1
    );
    assert_ne!(link.validation_tool.as_str(), script_tool);
    let validator = named_tool(&tools, link.validation_tool.as_str());

    let resources = list(hub, "resources/list", "resources").await;
    assert!(
        resources.iter().any(|resource| {
            resource["uri"] == link.resource_uri.as_str()
                && resource["mimeType"] == "application/json"
        }),
        "the script context is a listed JSON resource"
    );
    let reply = hub
        .rpc("resources/read", json!({"uri": link.resource_uri}))
        .await;
    let contents = reply["result"]["contents"]
        .as_array()
        .expect("the discovered context reads back");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["uri"], link.resource_uri.as_str());
    assert_eq!(contents[0]["mimeType"], "application/json");
    let context_value: Value = serde_json::from_str(
        contents[0]["text"]
            .as_str()
            .expect("a context JSON text resource"),
    )
    .expect("the context contains JSON");
    assert!(
        jsonschema::validator_for(&json!(schemars::schema_for!(RhaiContext)))
            .expect("a generated Rhai context schema")
            .is_valid(&context_value),
        "the context matches the shared schema"
    );
    let context: RhaiContext = serde_json::from_value(context_value).expect("a typed Rhai context");

    let input = jsonschema::validator_for(&validator["inputSchema"])
        .expect("the validator publishes its input schema");
    let output = jsonschema::validator_for(&validator["outputSchema"])
        .expect("the validator publishes its output schema");
    assert!(input.is_valid(&json!({"script":"", "modules":[]})));
    for malformed in [
        json!({}),
        json!({"script": true}),
        json!({"script": "", "extra": false}),
        json!({"script": "", "modules": [null]}),
    ] {
        assert!(
            !input.is_valid(&malformed),
            "the validator expects a closed script argument"
        );
    }
    for (source, expected) in [(valid_source, true), (invalid_source, false)] {
        let arguments = json!({"script": source});
        assert!(input.is_valid(&arguments));
        let reply = hub
            .rpc(
                "tools/call",
                json!({
                    "name": link.validation_tool,
                    "arguments": arguments
                }),
            )
            .await;
        let result = &reply["result"];
        assert!(
            result.is_object() && result["isError"] != true,
            "validator answers: {reply}"
        );
        let result = &result["structuredContent"];
        assert!(
            output.is_valid(result),
            "validator output matches its advertised schema"
        );
        let validation: ScriptValidation =
            serde_json::from_value(result.clone()).expect("a typed validation result");
        assert_eq!(validation.valid, expected, "{:?}", validation.diagnostics);
        assert_eq!(validation.diagnostics.is_empty(), expected);
        for diagnostic in &validation.diagnostics {
            assert!(!diagnostic.message.trim().is_empty());
            assert!(
                diagnostic
                    .phase
                    .as_ref()
                    .is_none_or(|phase| context.profile.phases.contains_key(phase))
            );
            assert!(diagnostic.line.is_none_or(|line| line > 0));
            assert!(diagnostic.column.is_none_or(|column| column > 0));
        }
    }
    context
}

fn named_tool<'a>(tools: &'a [Value], name: &str) -> &'a Value {
    let mut matches = tools.iter().filter(|tool| tool["name"] == name);
    let tool = matches
        .next()
        .unwrap_or_else(|| panic!("the provider lists {name}"));
    assert!(matches.next().is_none(), "the provider lists {name} once");
    tool
}
