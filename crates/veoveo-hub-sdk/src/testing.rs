//! Checks a server runs as ordinary tests inside its Docker check.
//!
//! [`assert_sql_confined`] fails a server whose SQL names any schema but its own. A
//! server reaches core state, such as its Tasks, usage and audit, only through this SDK
//! and core's runtime API. [`knowledge`], [`ontology`] and [`rhai`] check, over a server's own fixture,
//! that the server expresses those contracts.
#[cfg(feature = "server")]
mod knowledge;
#[cfg(feature = "server")]
mod ontology;
#[cfg(feature = "server")]
mod rhai;
mod sql_confinement;

#[cfg(feature = "server")]
pub use knowledge::{SYNTHETIC_SIGNATURE, knowledge, synthetic_media};
#[cfg(feature = "server")]
pub use ontology::{ontology, ontology_metric};
#[cfg(feature = "server")]
pub use rhai::rhai;
pub use sql_confinement::{SqlFinding, SqlProblem, assert_sql_confined, check_sql_confined};

/// Every item of a paged list method.
#[cfg(feature = "server")]
async fn list(
    hub: &crate::hosting::testing::TestHub,
    method: &str,
    key: &str,
) -> Vec<serde_json::Value> {
    use serde_json::json;

    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..64 {
        let params = match &cursor {
            Some(cursor) => json!({"cursor": cursor}),
            None => json!({}),
        };
        let page = hub.rpc(method, params).await;
        let entries = page["result"][key]
            .as_array()
            .unwrap_or_else(|| panic!("{method} answers: {page}"));
        items.extend(entries.iter().cloned());
        match page["result"]["nextCursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => return items,
        }
    }
    panic!("{method} ends within 64 pages")
}
