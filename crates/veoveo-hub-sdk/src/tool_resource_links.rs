//! Fixed, declarative resource links in MCP tool extension metadata.
use serde::{Deserialize, Serialize};
use veoveo_types::ResourceUri;

pub const TOOL_RESOURCE_LINKS_META: &str = "ai.veoveo/tool-resource-links";

/// Identifies only the namespaced metadata entries whose URI the Hub projects.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolResourceLinks {
    pub extensions: Vec<String>,
}

/// A link to a fixed resource owned by the tool's provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolResourceLink {
    pub resource_uri: ResourceUri,
}

/// A named vendor extension, following MCP's `_meta` key rules.
pub fn valid_extension_key(key: &str) -> bool {
    let Some((prefix, name)) = key.split_once('/') else {
        return false;
    };
    let mut labels = prefix.split('.');
    let reserved = labels.clone().nth(1).is_some_and(|label| {
        label.eq_ignore_ascii_case("modelcontextprotocol") || label.eq_ignore_ascii_case("mcp")
    });
    let valid_prefix = labels.all(|label| {
        let label = label.as_bytes();
        label.first().is_some_and(u8::is_ascii_alphabetic)
            && label.last().is_some_and(u8::is_ascii_alphanumeric)
            && label
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    });
    let name = name.as_bytes();
    let named = name.first().is_some_and(u8::is_ascii_alphanumeric)
        && name.last().is_some_and(u8::is_ascii_alphanumeric)
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.'));
    !key.eq_ignore_ascii_case(TOOL_RESOURCE_LINKS_META) && !reserved && valid_prefix && named
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_namespaces_follow_mcp_metadata_grammar() {
        for good in [
            "ai.veoveo/rhai",
            "org.school.lab/Course.context_v1",
            "com.example.mcp/guide",
        ] {
            assert!(valid_extension_key(good), "{good}");
        }
        for bad in [
            TOOL_RESOURCE_LINKS_META,
            "ui",
            "traceparent",
            "io.modelcontextprotocol/context",
            "org.MCP.lab/context",
            "3org.school/context",
            "org..school/context",
            "org.school-/context",
            "org.school/_context",
            "org.school/",
            "org.school/context/course",
        ] {
            assert!(!valid_extension_key(bad), "{bad}");
        }
    }
}
