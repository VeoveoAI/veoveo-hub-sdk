//! Follow the ordinary resource template's ontology link as a client.
use serde_json::{Value, json};
use veoveo_types::{ResourceTemplateUri, ResourceUri};

use super::list;
use crate::{
    hosting::testing::TestHub,
    hub::HubToolName,
    ontology::{
        EXTENSION_ID, MIME_TYPE, OntologyCapability, OntologyDescription, OntologyMarker,
        OntologyMetricLink, OntologyReadMarker, OntologyRole,
    },
};

/// Exercise discovery and read of the ontology description for a readable
/// fixture record. The caller holds the native record's read permission.
/// The helper follows the advertised pair rather than guessing its address.
pub async fn ontology(
    hub: &TestHub,
    record_template: &str,
    record_uri: &ResourceUri,
) -> OntologyDescription {
    let discovery = hub.rpc("server/discover", json!({})).await;
    let capability: OntologyCapability = serde_json::from_value(
        discovery["result"]["capabilities"]["extensions"][EXTENSION_ID].clone(),
    )
    .expect("the provider declares the description role");
    capability
        .validate()
        .expect("supported ontology capability");
    assert!(capability.roles.contains(&OntologyRole::Description));

    let record_template = ResourceTemplateUri::new(record_template).expect("native template");
    let templates = list(hub, "resources/templates/list", "resourceTemplates").await;
    let record = listed_template(&templates, &record_template);
    let marker: OntologyMarker = serde_json::from_value(record["_meta"][EXTENSION_ID].clone())
        .expect("the record has an ontology pair marker");
    marker
        .validate(&record_template)
        .expect("the pair has identity bindings");
    let description_template = listed_template(&templates, &marker.description_template);
    assert_eq!(description_template["mimeType"], MIME_TYPE);
    assert!(description_template["_meta"][EXTENSION_ID].is_null());
    let description_uri = marker
        .description_uri(&record_template, record_uri)
        .expect("expand pair");
    assert_eq!(
        marker
            .record_uri(&record_template, &description_uri)
            .unwrap(),
        *record_uri
    );

    let ordinary = hub.rpc("resources/read", json!({"uri":record_uri})).await;
    assert_eq!(
        ordinary["result"]["contents"][0]["uri"],
        record_uri.as_str()
    );
    assert!(ordinary["result"]["_meta"][EXTENSION_ID].is_null());

    let response = hub
        .rpc("resources/read", json!({"uri":description_uri}))
        .await;
    let result = &response["result"];
    let read_marker: OntologyReadMarker =
        serde_json::from_value(result["_meta"][EXTENSION_ID].clone())
            .expect("successful description has an explicit result marker");
    assert_eq!(read_marker, OntologyReadMarker::new());
    assert_eq!(result["ttlMs"], 0, "description is never reused");
    assert_eq!(result["cacheScope"], "private");
    let content = result["contents"]
        .as_array()
        .expect("description reads back");
    assert_eq!(content.len(), 1);
    assert_eq!(content[0]["uri"], description_uri.as_str());
    assert_eq!(content[0]["mimeType"], MIME_TYPE);
    let value: Value = serde_json::from_str(content[0]["text"].as_str().expect("JSON-LD text"))
        .expect("description JSON");
    let description: OntologyDescription =
        serde_json::from_value(value).expect("description has the shared JSON-LD shape");
    marker
        .check_description(&description, record_uri)
        .expect("description names its record and agrees with any declared shape");
    description
}

fn listed_template<'a>(templates: &'a [Value], uri: &ResourceTemplateUri) -> &'a Value {
    let mut matches = templates
        .iter()
        .filter(|entry| entry["uriTemplate"] == uri.as_str());
    let template = matches.next().expect("template is discoverable");
    assert!(matches.next().is_none(), "template is unique");
    template
}

/// Discover the metric runtime's three synchronous tools through ordinary
/// paged MCP discovery. Native provider tests supply their own valid parameters
/// and exercise the inputs and outputs through the returned tool links.
pub async fn ontology_metric(
    hub: &TestHub,
    computation_tool: &str,
    runtime: &str,
) -> OntologyMetricLink {
    let discovery = hub.rpc("server/discover", json!({})).await;
    let capability: OntologyCapability = serde_json::from_value(
        discovery["result"]["capabilities"]["extensions"][EXTENSION_ID].clone(),
    )
    .expect("the provider declares an ontology capability");
    capability
        .validate()
        .expect("supported ontology capability");
    assert!(capability.roles.contains(&OntologyRole::Metric));
    let tools = list(hub, "tools/list", "tools").await;
    let computation = named_metric_tool(&tools, computation_tool);
    let marker_value = &computation["_meta"][EXTENSION_ID];
    let checker = jsonschema::validator_for(&json!(schemars::schema_for!(OntologyMetricLink)))
        .expect("the metric link schema");
    assert!(checker.is_valid(marker_value));
    let marker: OntologyMetricLink = serde_json::from_value(marker_value.clone())
        .expect("the computation has a typed metric link");
    marker
        .validate(&HubToolName::parse(computation_tool).unwrap())
        .expect("three distinct tools");
    assert_eq!(marker.runtime, runtime);
    for tool in [
        computation,
        named_metric_tool(&tools, marker.definition_tool.as_str()),
        named_metric_tool(&tools, marker.evidence_tool.as_str()),
    ] {
        assert!(
            tool["execution"]["taskSupport"].is_null()
                || tool["execution"]["taskSupport"] == "forbidden"
        );
        for schema in ["inputSchema", "outputSchema"] {
            jsonschema::validator_for(&tool[schema]).expect("a published tool schema");
        }
    }
    marker
}

fn named_metric_tool<'a>(tools: &'a [Value], name: &str) -> &'a Value {
    let mut matches = tools.iter().filter(|tool| tool["name"] == name);
    let tool = matches.next().expect("metric tool is discoverable");
    assert!(matches.next().is_none(), "metric tool name is unique");
    tool
}
