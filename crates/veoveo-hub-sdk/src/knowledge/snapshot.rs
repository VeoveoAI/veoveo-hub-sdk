//! Finite ranking over an owner's complete caller-admitted snapshot. The
//! owner rechecks current authority and source pins before returning the hits.
use super::{
    ContentPart, ContentParts, Embedder, EmbeddingPurpose, INDEX_BATCH, KnowledgeHit,
    KnowledgeQuery, QueryEmbeddingError, embed_query, fuse, search::query_text,
};
use crate::client::HubClient;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SNAPSHOT_RECORDS: usize = 512;
pub const MAX_SNAPSHOT_DOCUMENT_BYTES: usize = 64 * 1024;
pub const MAX_SNAPSHOT_TEXT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SNAPSHOT_DIMENSIONS: u32 = 16_384;

/// One authorized record and the exact plain document text used for scoring.
/// This helper does not retain the text, or expose it in its errors.
pub struct SnapshotDocument {
    pub hit: KnowledgeHit,
    pub text: String,
}

#[derive(thiserror::Error)]
pub enum SnapshotError<E: std::error::Error + 'static> {
    #[error("the authorized knowledge snapshot exceeds its record or text bound")]
    Bound,
    #[error("the authorized knowledge snapshot repeats a record URI")]
    Duplicate,
    #[error("invalid plain snapshot document")]
    InvalidDocument,
    #[error("the snapshot query or documents were refused by the embedder")]
    Embedding(#[source] E),
    #[error("the embedder answered a different number of vectors than requested")]
    Cardinality,
    #[error("the snapshot embedding model or vector cannot be compared")]
    Incompatible,
}
impl<E: std::error::Error + 'static> std::fmt::Debug for SnapshotError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

fn eligible<E: std::error::Error + 'static>(
    query: &KnowledgeQuery,
    documents: Vec<SnapshotDocument>,
) -> Result<Vec<SnapshotDocument>, SnapshotError<E>> {
    if documents.len() > MAX_SNAPSHOT_RECORDS {
        return Err(SnapshotError::Bound);
    }
    let mut seen = BTreeSet::new();
    let mut bytes = 0usize;
    for document in &documents {
        if document.text.trim().is_empty()
            || document
                .text
                .chars()
                .any(|c| c.is_control() && !c.is_whitespace())
            || !document.hit.uri.components().is_ok_and(|parts| {
                parts.scheme() == document.hit.collection.server().as_str()
                    && crate::ontology::native_scheme(parts.scheme())
            })
        {
            return Err(SnapshotError::InvalidDocument);
        }
        if document.text.len() > MAX_SNAPSHOT_DOCUMENT_BYTES {
            return Err(SnapshotError::Bound);
        }
        bytes = bytes
            .checked_add(document.text.len())
            .filter(|bytes| *bytes <= MAX_SNAPSHOT_TEXT_BYTES)
            .ok_or(SnapshotError::Bound)?;
        if !seen.insert(&document.hit.uri) {
            return Err(SnapshotError::Duplicate);
        }
    }
    let mut selected = documents
        .into_iter()
        .filter(|document| {
            query.searches(&document.hit.collection) && query.matches_types(&document.hit.types)
        })
        .collect::<Vec<_>>();
    // Stable batch identities and tie breaking regardless of enumeration order.
    selected.sort_by(|left, right| left.hit.uri.cmp(&right.hit.uri));
    Ok(selected)
}

fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|character: char| !character.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
}
fn text_rank(
    query: &KnowledgeQuery,
    documents: &[SnapshotDocument],
) -> Vec<veoveo_types::ResourceUri> {
    let Some(text) = query_text(&query.parts) else {
        return Vec::new();
    };
    let query_words = words(&text).collect::<BTreeSet<_>>();
    let mut ranked = documents
        .iter()
        .filter_map(|document| {
            let matches = words(&document.text)
                .filter(|word| query_words.contains(word))
                .collect::<BTreeSet<_>>()
                .len();
            (matches > 0).then(|| (document.hit.uri.clone(), matches))
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    ranked.into_iter().map(|(uri, _)| uri).collect()
}
fn norm<E: std::error::Error + 'static>(vector: &[f32]) -> Result<f64, SnapshotError<E>> {
    let squared = vector
        .iter()
        .map(|value| f64::from(*value).powi(2))
        .sum::<f64>();
    if squared <= 0.0 || !squared.is_finite() {
        return Err(SnapshotError::Incompatible);
    }
    Ok(squared.sqrt())
}
fn cosine<E: std::error::Error + 'static>(
    query: &[f32],
    query_norm: f64,
    document: &[f32],
) -> Result<f64, SnapshotError<E>> {
    if query.len() != document.len() {
        return Err(SnapshotError::Incompatible);
    }
    let score = query
        .iter()
        .zip(document)
        .map(|(a, b)| f64::from(*a) * f64::from(*b))
        .sum::<f64>()
        / (query_norm * norm(document)?);
    if !score.is_finite() {
        return Err(SnapshotError::Incompatible);
    }
    Ok(score)
}

/// Search a complete authorized snapshot. This is a ranking helper, not an
/// access check, store, or index. The native owner binds/rechecks its sources
/// and passes the selected current caller's client for every embedding call.
pub async fn rank_snapshot<E: Embedder>(
    embedder: &E,
    client: &HubClient,
    query: &KnowledgeQuery,
    documents: Vec<SnapshotDocument>,
) -> Result<Vec<KnowledgeHit>, SnapshotError<E::Error>> {
    let documents = eligible(query, documents)?;
    if documents.is_empty() {
        return Ok(Vec::new());
    }
    let embedding = embed_query(embedder, client, query)
        .await
        .map_err(|error| match error {
            QueryEmbeddingError::Cardinality(_) => SnapshotError::Cardinality,
            QueryEmbeddingError::Embedder(error) => SnapshotError::Embedding(error),
        })?;
    if embedding.model.dimensions.get() > MAX_SNAPSHOT_DIMENSIONS {
        return Err(SnapshotError::Incompatible);
    }
    let query_norm = norm(&embedding.vector)?;
    let text = text_rank(query, &documents);
    let mut vectors = Vec::with_capacity(documents.len());
    let mut remaining = documents.as_slice();
    while !remaining.is_empty() {
        let mut count = 0;
        let mut bytes = 0;
        for document in remaining.iter().take(INDEX_BATCH) {
            if bytes + document.text.len() > MAX_SNAPSHOT_DOCUMENT_BYTES {
                break;
            }
            bytes += document.text.len();
            count += 1;
        }
        let (batch, rest) = remaining.split_at(count);
        remaining = rest;
        let items = batch
            .iter()
            .map(|document| {
                ContentParts::one(ContentPart::text(document.text.clone()))
                    .map_err(|_| SnapshotError::InvalidDocument)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let returned = embedder
            .embed(client, &items, EmbeddingPurpose::Document)
            .await
            .map_err(SnapshotError::Embedding)?;
        if returned.model() != &embedding.model {
            return Err(SnapshotError::Incompatible);
        }
        if returned.vectors().len() != batch.len() {
            return Err(SnapshotError::Cardinality);
        }
        for (document, vector) in batch.iter().zip(returned.vectors()) {
            vectors.push((
                document.hit.uri.clone(),
                cosine(&embedding.vector, query_norm, vector)?,
            ));
        }
    }
    vectors.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let ranked = fuse(&[text, vectors.into_iter().map(|(uri, _)| uri).collect()]);
    let mut hits = documents
        .into_iter()
        .map(|document| (document.hit.uri.clone(), document.hit))
        .collect::<BTreeMap<_, _>>();
    Ok(ranked
        .into_iter()
        .take(query.limit.get() as usize)
        .map(|uri| hits.remove(&uri).expect("ranked snapshot record"))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client::StaticBearer,
        knowledge::{
            EmbeddingDimensions, EmbeddingModel, Embeddings, KnowledgeCollection, KnowledgeLimit,
            KnowledgeTypes, ModelCheckpoint, Snippet,
        },
        ontology::VocabularyIri,
    };
    use std::sync::Mutex;
    use veoveo_types::ResourceUri;
    #[derive(Clone, Copy)]
    enum Mode {
        Good,
        WrongModel,
        WrongCount,
        Zero,
    }
    struct Synthetic {
        mode: Mode,
        calls: Mutex<Vec<(EmbeddingPurpose, Vec<String>)>>,
    }
    impl Synthetic {
        fn new(mode: Mode) -> Self {
            Self {
                mode,
                calls: Mutex::new(Vec::new()),
            }
        }
    }
    impl Embedder for Synthetic {
        type Error = std::io::Error;
        async fn embed(
            &self,
            _: &HubClient,
            items: &[ContentParts],
            purpose: EmbeddingPurpose,
        ) -> Result<Embeddings, Self::Error> {
            let texts = items
                .iter()
                .map(|item| match &item.as_slice()[0] {
                    ContentPart::Text { text } => text.clone(),
                    _ => panic!("synthetic text fixture"),
                })
                .collect::<Vec<_>>();
            self.calls.lock().unwrap().push((purpose, texts.clone()));
            let checkpoint =
                if matches!(self.mode, Mode::WrongModel) && purpose == EmbeddingPurpose::Document {
                    "other"
                } else {
                    "fixture"
                };
            let mut vectors = texts
                .iter()
                .map(|text| {
                    if matches!(self.mode, Mode::Zero) {
                        vec![0.0, 0.0]
                    } else if purpose == EmbeddingPurpose::Query || text.contains("preferred") {
                        vec![1.0, 0.0]
                    } else {
                        vec![0.0, 1.0]
                    }
                })
                .collect::<Vec<_>>();
            if matches!(self.mode, Mode::WrongCount) && purpose == EmbeddingPurpose::Document {
                vectors.pop();
            }
            Ok(Embeddings::new(
                EmbeddingModel {
                    checkpoint: ModelCheckpoint::parse(checkpoint).unwrap(),
                    dimensions: EmbeddingDimensions::new(2).unwrap(),
                },
                vectors,
            )
            .unwrap())
        }
    }
    fn client() -> HubClient {
        crate::tls::install().expect("test TLS provider");
        HubClient::new(
            "http://127.0.0.1:9/mcp/local".parse().unwrap(),
            reqwest::Client::new(),
            StaticBearer::new("synthetic-bearer"),
        )
    }
    fn types(value: &str) -> KnowledgeTypes {
        KnowledgeTypes::new(vec![
            VocabularyIri::new(format!("https://example.test/types/{value}")).unwrap(),
        ])
        .unwrap()
    }
    fn doc(id: usize, text: &str, kind: &str) -> SnapshotDocument {
        SnapshotDocument {
            hit: KnowledgeHit {
                uri: ResourceUri::new(format!("example://records/{id:04}")).unwrap(),
                collection: KnowledgeCollection::parse("example.records").unwrap(),
                types: types(kind),
                title: id.to_string(),
                snippet: Snippet::new("fixture record"),
                modified_at: None,
            },
            text: text.to_owned(),
        }
    }
    fn query() -> KnowledgeQuery {
        let mut query = KnowledgeQuery::new(ContentParts::one(ContentPart::text("match")).unwrap());
        query.types = types("selected");
        query
    }
    #[tokio::test]
    async fn selection_precedes_embedding_and_limit_follows_complete_ranking() {
        let embedder = Synthetic::new(Mode::Good);
        let mut query = query();
        query.limit = KnowledgeLimit::new(1).unwrap();
        let documents = vec![
            doc(9, "excluded preferred match", "other"),
            doc(2, "preferred match", "selected"),
            doc(1, "unrelated", "selected"),
        ];
        let result = rank_snapshot(&embedder, &client(), &query, documents)
            .await
            .unwrap();
        assert_eq!(result[0].uri.as_str(), "example://records/0002");
        assert_eq!(
            *embedder.calls.lock().unwrap(),
            [
                (EmbeddingPurpose::Query, vec!["match".to_owned()]),
                (
                    EmbeddingPurpose::Document,
                    vec!["unrelated".to_owned(), "preferred match".to_owned()]
                )
            ]
        );
        // Lexical and semantic ranking prefer opposite documents. Equal
        // reciprocal-rank scores are tied by the stable resource identity.
        let mut tied_query = query.clone();
        tied_query.limit = KnowledgeLimit::new(2).unwrap();
        let tied = rank_snapshot(
            &Synthetic::new(Mode::Good),
            &client(),
            &tied_query,
            vec![
                doc(2, "preferred match", "selected"),
                doc(1, "match", "selected"),
            ],
        )
        .await
        .unwrap();
        assert_eq!(
            tied.iter().map(|hit| hit.uri.as_str()).collect::<Vec<_>>(),
            ["example://records/0001", "example://records/0002"]
        );
        let none = Synthetic::new(Mode::Good);
        assert!(
            rank_snapshot(&none, &client(), &query, vec![doc(1, "excluded", "other")])
                .await
                .unwrap()
                .is_empty()
        );
        assert!(none.calls.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn complete_batches_have_stable_identity_ties() {
        let embedder = Synthetic::new(Mode::Good);
        let query = query();
        let documents = (0..17)
            .rev()
            .map(|id| doc(id, "match", "selected"))
            .collect();
        let hits = rank_snapshot(&embedder, &client(), &query, documents)
            .await
            .unwrap();
        assert_eq!(
            hits.iter()
                .map(|hit| hit.uri.to_string())
                .collect::<Vec<_>>(),
            (0..10)
                .map(|id| format!("example://records/{id:04}"))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            embedder
                .calls
                .lock()
                .unwrap()
                .iter()
                .map(|(_, items)| items.len())
                .collect::<Vec<_>>(),
            [1, 8, 8, 1]
        );
    }
    #[tokio::test]
    async fn batch_also_bounds_combined_document_text_without_truncation() {
        let embedder = Synthetic::new(Mode::Good);
        let query = query();
        let text = "x".repeat(33 * 1024);
        let docs = (0..3).rev().map(|id| doc(id, &text, "selected")).collect();
        let result = rank_snapshot(&embedder, &client(), &query, docs)
            .await
            .unwrap();
        assert_eq!(result.len(), 3);
        let calls = embedder.calls.lock().unwrap();
        assert_eq!(calls.len(), 4);
        assert!(calls[1..].iter().all(|(purpose, documents)| *purpose
            == EmbeddingPurpose::Document
            && documents == std::slice::from_ref(&text)));
    }
    #[tokio::test]
    async fn bad_snapshot_and_vectors_fail_without_partial_answers() {
        let good = Synthetic::new(Mode::Good);
        let query = query();
        assert!(matches!(
            rank_snapshot(
                &good,
                &client(),
                &query,
                vec![doc(0, "a", "selected"), doc(0, "b", "other")]
            )
            .await,
            Err(SnapshotError::Duplicate)
        ));
        assert!(matches!(
            rank_snapshot(&good, &client(), &query, vec![doc(0, " ", "selected")]).await,
            Err(SnapshotError::InvalidDocument)
        ));
        let too_many = (0..MAX_SNAPSHOT_RECORDS + 1)
            .map(|id| doc(id, "x", "other"))
            .collect();
        assert!(matches!(
            rank_snapshot(&good, &client(), &query, too_many).await,
            Err(SnapshotError::Bound)
        ));
        assert!(good.calls.lock().unwrap().is_empty());
        for mode in [Mode::WrongModel, Mode::WrongCount, Mode::Zero] {
            let error = rank_snapshot(
                &Synthetic::new(mode),
                &client(),
                &query,
                vec![doc(0, "match", "selected")],
            )
            .await
            .unwrap_err();
            assert!(match mode {
                Mode::WrongCount => matches!(error, SnapshotError::Cardinality),
                _ => matches!(error, SnapshotError::Incompatible),
            });
        }
    }
}
