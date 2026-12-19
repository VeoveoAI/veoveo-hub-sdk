//! Finite ranking over an owner's complete caller-admitted snapshot. The
//! owner rechecks current authority and source pins before returning the hits.
use super::{
    ContentPart, ContentParts, Embedder, EmbeddingModel, EmbeddingPurpose, Embeddings, INDEX_BATCH,
    KnowledgeHit, KnowledgeQuery, QueryEmbedding, QueryEmbeddingError, embed_query, fuse,
    search::query_text,
};
use crate::client::HubClient;
use sha2::{Digest as _, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
};
use tokio_util::sync::CancellationToken;
use veoveo_types::Sha384Digest;

pub const MAX_SNAPSHOT_RECORDS: usize = 512;
pub const MAX_SNAPSHOT_DOCUMENT_BYTES: usize = 64 * 1024;
pub const MAX_SNAPSHOT_TEXT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SNAPSHOT_DIMENSIONS: u32 = 16_384;
pub const MAX_PREPARED_RECORDS: usize = 4_096;
pub const MAX_PREPARED_COMPONENTS: usize = 4_194_304;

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
    #[error("the prepared index belongs to another read scope")]
    Scope,
    #[error("the prepared index does not match the complete authorized snapshot")]
    StaleIndex,
    #[error("document preparation was interrupted")]
    Interrupted,
}
impl<E: std::error::Error + 'static> std::fmt::Debug for SnapshotError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

fn checked_documents<E: std::error::Error + 'static>(
    mut documents: Vec<SnapshotDocument>,
    max_records: usize,
) -> Result<Vec<SnapshotDocument>, SnapshotError<E>> {
    if documents.len() > max_records {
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
    // Stable batch identities and tie breaking regardless of enumeration order.
    documents.sort_by(|left, right| left.hit.uri.cmp(&right.hit.uri));
    Ok(documents)
}

fn eligible(query: &KnowledgeQuery, document: &SnapshotDocument) -> bool {
    query.searches(&document.hit.collection) && query.matches_types(&document.hit.types)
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

fn batch_len(documents: &[&SnapshotDocument]) -> usize {
    let mut count = 0;
    let mut bytes = 0;
    for document in documents.iter().take(INDEX_BATCH) {
        if bytes + document.text.len() > MAX_SNAPSHOT_DOCUMENT_BYTES {
            break;
        }
        count += 1;
        bytes += document.text.len();
    }
    count
}

async fn embed_documents<E: Embedder>(
    embedder: &E,
    client: &HubClient,
    batch: &[&SnapshotDocument],
) -> Result<Embeddings, SnapshotError<E::Error>> {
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
    if returned.vectors().len() != batch.len() {
        return Err(SnapshotError::Cardinality);
    }
    Ok(returned)
}

async fn query_vector<E: Embedder>(
    embedder: &E,
    client: &HubClient,
    query: &KnowledgeQuery,
) -> Result<QueryEmbedding, SnapshotError<E::Error>> {
    let embedding = embed_query(embedder, client, query)
        .await
        .map_err(|error| match error {
            QueryEmbeddingError::Cardinality(_) => SnapshotError::Cardinality,
            QueryEmbeddingError::Embedder(error) => SnapshotError::Embedding(error),
        })?;
    if embedding.model.dimensions.get() > MAX_SNAPSHOT_DIMENSIONS {
        return Err(SnapshotError::Incompatible);
    }
    Ok(embedding)
}

fn finish_rank(
    query: &KnowledgeQuery,
    documents: Vec<SnapshotDocument>,
    mut vectors: Vec<(veoveo_types::ResourceUri, f64)>,
) -> Vec<KnowledgeHit> {
    let text = text_rank(query, &documents);
    vectors.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let ranked = fuse(&[text, vectors.into_iter().map(|(uri, _)| uri).collect()]);
    let mut hits = documents
        .into_iter()
        .map(|document| (document.hit.uri.clone(), document.hit))
        .collect::<BTreeMap<_, _>>();
    ranked
        .into_iter()
        .take(query.limit.get() as usize)
        .map(|uri| hits.remove(&uri).expect("ranked snapshot record"))
        .collect()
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
    let documents = checked_documents(documents, MAX_SNAPSHOT_RECORDS)?
        .into_iter()
        .filter(|document| eligible(query, document))
        .collect::<Vec<_>>();
    if documents.is_empty() {
        return Ok(vec![]);
    }
    let embedding = query_vector(embedder, client, query).await?;
    let query_norm = norm(&embedding.vector)?;
    let mut vectors = Vec::with_capacity(documents.len());
    let refs = documents.iter().collect::<Vec<_>>();
    let mut remaining = refs.as_slice();
    while !remaining.is_empty() {
        let (batch, rest) = remaining.split_at(batch_len(remaining));
        remaining = rest;
        let returned = embed_documents(embedder, client, batch).await?;
        if returned.model() != &embedding.model {
            return Err(SnapshotError::Incompatible);
        }
        for (document, vector) in batch.iter().zip(returned.vectors()) {
            vectors.push((
                document.hit.uri.clone(),
                cosine(&embedding.vector, query_norm, vector)?,
            ));
        }
    }
    Ok(finish_rank(query, documents, vectors))
}

#[derive(Clone)]
struct PreparedDocument {
    text: Sha384Digest,
    vector: Arc<[f32]>,
}

/// Complete derived vectors. The owner binds the scope to its current
/// authority and publishes this value atomically for the source it read.
/// Neither the document text nor the record metadata is retained.
pub struct PreparedSnapshot {
    scope: Sha384Digest,
    model: Option<EmbeddingModel>,
    rows: BTreeMap<Sha384Digest, PreparedDocument>,
}
impl PreparedSnapshot {
    pub fn model(&self) -> Option<&EmbeddingModel> {
        self.model.as_ref()
    }
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// The total number of records, completed records and vectors reused from
/// the earlier complete index. Progress reports no identities or content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparationProgress {
    pub total: usize,
    pub completed: usize,
    pub reused: usize,
}
fn digest(bytes: &[u8]) -> Sha384Digest {
    Sha384Digest::from_bytes(Sha384::digest(bytes).into())
}
fn record_key(document: &SnapshotDocument) -> Sha384Digest {
    digest(document.hit.uri.as_str().as_bytes())
}
fn text_key(document: &SnapshotDocument) -> Sha384Digest {
    digest(document.text.as_bytes())
}
fn check_capacity<E: std::error::Error + 'static>(
    count: usize,
    model: &EmbeddingModel,
) -> Result<(), SnapshotError<E>> {
    let dimensions = model.dimensions.get();
    if dimensions > MAX_SNAPSHOT_DIMENSIONS {
        return Err(SnapshotError::Incompatible);
    }
    if count
        .checked_mul(dimensions as usize)
        .is_none_or(|components| components > MAX_PREPARED_COMPONENTS)
    {
        return Err(SnapshotError::Bound);
    }
    Ok(())
}
fn insert_batch<E: std::error::Error + 'static>(
    index: &mut PreparedSnapshot,
    batch: &[&SnapshotDocument],
    returned: Embeddings,
) -> Result<(), SnapshotError<E>> {
    if index.model.as_ref() != Some(returned.model()) {
        return Err(SnapshotError::Incompatible);
    }
    for (document, vector) in batch.iter().zip(returned.into_vectors()) {
        norm(&vector)?;
        if index
            .rows
            .insert(
                record_key(document),
                PreparedDocument {
                    text: text_key(document),
                    vector: vector.into(),
                },
            )
            .is_some()
        {
            return Err(SnapshotError::Duplicate);
        }
    }
    Ok(())
}
async fn report<E, P, F>(
    index: &PreparedSnapshot,
    total: usize,
    reused: usize,
    cancel: &CancellationToken,
    progress: &mut P,
) -> Result<(), SnapshotError<E>>
where
    E: std::error::Error + 'static,
    P: FnMut(PreparationProgress) -> F,
    F: Future<Output = bool>,
{
    if cancel.is_cancelled()
        || !progress(PreparationProgress {
            total,
            completed: index.len(),
            reused,
        })
        .await
        || cancel.is_cancelled()
    {
        return Err(SnapshotError::Interrupted);
    }
    Ok(())
}

/// Prepare complete vectors for an explicit authorized indexing operation.
/// Callers supply their own stable scope digest, current complete documents,
/// optional previous complete index, and progress/cancellation from their
/// native Task. A callback returning false stops preparation. Nothing partial
/// can be published as an index.
pub async fn prepare_snapshot<E, P, F>(
    embedder: &E,
    client: &HubClient,
    scope: Sha384Digest,
    documents: Vec<SnapshotDocument>,
    previous: Option<&PreparedSnapshot>,
    cancel: &CancellationToken,
    mut progress: P,
) -> Result<PreparedSnapshot, SnapshotError<E::Error>>
where
    E: Embedder,
    P: FnMut(PreparationProgress) -> F + Send,
    F: Future<Output = bool> + Send,
{
    let documents = checked_documents(documents, MAX_PREPARED_RECORDS)?;
    if previous.is_some_and(|previous| previous.scope != scope) {
        return Err(SnapshotError::Scope);
    }
    let total = documents.len();
    let mut index = PreparedSnapshot {
        scope,
        model: None,
        rows: BTreeMap::new(),
    };
    report(&index, total, 0, cancel, &mut progress).await?;
    if documents.is_empty() {
        return Ok(index);
    }

    // A warm index still needs a fresh authorized embedding with the actual
    // current provider model. Probe one real document, never caller queries
    // or synthetic text. A cold preparation can fill its entire first batch.
    let refs = documents.iter().collect::<Vec<_>>();
    let first_count = if previous.is_some() {
        1
    } else {
        batch_len(&refs)
    };
    let (first, remaining) = refs.split_at(first_count);
    let returned = embed_documents(embedder, client, first).await?;
    if cancel.is_cancelled() {
        return Err(SnapshotError::Interrupted);
    }
    check_capacity(total, returned.model())?;
    index.model = Some(returned.model().clone());
    insert_batch(&mut index, first, returned)?;
    let previous = previous.filter(|previous| previous.model == index.model);
    let mut reused = 0;
    let mut missing = Vec::new();
    for document in remaining {
        let key = record_key(document);
        let cached = previous
            .and_then(|previous| previous.rows.get(&key))
            .filter(|cached| cached.text == text_key(document));
        if let Some(cached) = cached {
            if index.rows.insert(key, cached.clone()).is_some() {
                return Err(SnapshotError::Duplicate);
            }
            reused += 1;
        } else {
            missing.push(*document);
        }
    }
    report(&index, total, reused, cancel, &mut progress).await?;
    let mut missing = missing.as_slice();
    while !missing.is_empty() {
        let (batch, rest) = missing.split_at(batch_len(missing));
        missing = rest;
        if cancel.is_cancelled() {
            return Err(SnapshotError::Interrupted);
        }
        let returned = embed_documents(embedder, client, batch).await?;
        if cancel.is_cancelled() {
            return Err(SnapshotError::Interrupted);
        }
        insert_batch(&mut index, batch, returned)?;
        report(&index, total, reused, cancel, &mut progress).await?;
    }
    if index.len() != total {
        return Err(SnapshotError::StaleIndex);
    }
    Ok(index)
}

/// Rank only a complete index of the current caller's source. Apart from the
/// one current caller-bound query, this path embeds no documents. A scope,
/// record, text or checkpoint discrepancy refuses the search.
pub async fn rank_prepared<E: Embedder>(
    embedder: &E,
    client: &HubClient,
    query: &KnowledgeQuery,
    scope: &Sha384Digest,
    documents: Vec<SnapshotDocument>,
    prepared: &PreparedSnapshot,
) -> Result<Vec<KnowledgeHit>, SnapshotError<E::Error>> {
    let documents = checked_documents(documents, MAX_PREPARED_RECORDS)?;
    if &prepared.scope != scope {
        return Err(SnapshotError::Scope);
    }
    if documents.len() != prepared.len()
        || documents.iter().any(|document| {
            prepared
                .rows
                .get(&record_key(document))
                .is_none_or(|row| row.text != text_key(document))
        })
    {
        return Err(SnapshotError::StaleIndex);
    }
    let documents = documents
        .into_iter()
        .filter(|document| eligible(query, document))
        .collect::<Vec<_>>();
    if documents.is_empty() {
        return Ok(vec![]);
    }
    let embedding = query_vector(embedder, client, query).await?;
    if prepared.model.as_ref() != Some(&embedding.model) {
        return Err(SnapshotError::Incompatible);
    }
    let query_norm = norm(&embedding.vector)?;
    let vectors = documents
        .iter()
        .map(|document| {
            let row = prepared
                .rows
                .get(&record_key(document))
                .ok_or(SnapshotError::StaleIndex)?;
            Ok((
                document.hit.uri.clone(),
                cosine(&embedding.vector, query_norm, &row.vector)?,
            ))
        })
        .collect::<Result<Vec<_>, SnapshotError<E::Error>>>()?;
    Ok(finish_rank(query, documents, vectors))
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
        ChangedModel,
        ChangesDuringDocuments,
        HugeDimensions,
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
            let call_count = {
                let mut calls = self.calls.lock().unwrap();
                calls.push((purpose, texts.clone()));
                calls.len()
            };
            let checkpoint = if matches!(self.mode, Mode::ChangedModel)
                || matches!(self.mode, Mode::WrongModel) && purpose == EmbeddingPurpose::Document
                || matches!(self.mode, Mode::ChangesDuringDocuments) && call_count > 1
            {
                "other"
            } else {
                "fixture"
            };
            let dimensions = if matches!(self.mode, Mode::HugeDimensions) {
                MAX_SNAPSHOT_DIMENSIONS
            } else {
                2
            };
            let mut vectors = texts
                .iter()
                .map(|text| {
                    let mut vector = vec![0.0; dimensions as usize];
                    if !matches!(self.mode, Mode::Zero) {
                        let component = usize::from(
                            !(purpose == EmbeddingPurpose::Query || text.contains("preferred")),
                        );
                        vector[component] = 1.0;
                    }
                    vector
                })
                .collect::<Vec<_>>();
            if matches!(self.mode, Mode::WrongCount) && purpose == EmbeddingPurpose::Document {
                vectors.pop();
            }
            Ok(Embeddings::new(
                EmbeddingModel {
                    checkpoint: ModelCheckpoint::parse(checkpoint).unwrap(),
                    dimensions: EmbeddingDimensions::new(dimensions).unwrap(),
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
    fn scope() -> Sha384Digest {
        digest(b"synthetic uniform read scope")
    }
    fn keep_going(_: PreparationProgress) -> std::future::Ready<bool> {
        std::future::ready(true)
    }
    fn large_docs() -> Vec<SnapshotDocument> {
        (0..1261)
            .rev()
            .map(|id| {
                doc(
                    id,
                    if id == 1260 {
                        "preferred match"
                    } else {
                        "unrelated"
                    },
                    "selected",
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn complete_prepared_rank_reaches_last_of_1261_with_one_query_and_no_document_calls() {
        let embedder = Synthetic::new(Mode::Good);
        let client = client();
        let cancel = CancellationToken::new();
        let mut progress = Vec::new();
        let index = prepare_snapshot(
            &embedder,
            &client,
            scope(),
            large_docs(),
            None,
            &cancel,
            |step| {
                progress.push(step);
                std::future::ready(true)
            },
        )
        .await
        .unwrap();
        assert_eq!(index.len(), 1261);
        assert_eq!(embedder.calls.lock().unwrap().len(), 158);
        assert_eq!(progress.first().unwrap().completed, 0);
        assert_eq!(progress.last().unwrap().completed, 1261);
        assert_eq!(progress.last().unwrap().reused, 0);
        let mut query = query();
        query.limit = KnowledgeLimit::new(1).unwrap();
        let reader = Synthetic::new(Mode::Good);
        let hits = rank_prepared(&reader, &client, &query, &scope(), large_docs(), &index)
            .await
            .unwrap();
        assert_eq!(hits[0].uri.as_str(), "example://records/1260");
        assert_eq!(
            *reader.calls.lock().unwrap(),
            [(EmbeddingPurpose::Query, vec!["match".to_owned()])]
        );

        let warm = Synthetic::new(Mode::Good);
        let mut progress = Vec::new();
        let same = prepare_snapshot(
            &warm,
            &client,
            scope(),
            large_docs(),
            Some(&index),
            &cancel,
            |step| {
                progress.push(step);
                std::future::ready(true)
            },
        )
        .await
        .unwrap();
        assert_eq!(same.len(), 1261);
        assert_eq!(progress.last().unwrap().reused, 1260);
        assert_eq!(
            *warm.calls.lock().unwrap(),
            [(EmbeddingPurpose::Document, vec!["unrelated".to_owned()])]
        );
    }

    #[tokio::test]
    async fn preparation_reuses_only_matching_identity_text_scope_and_current_checkpoint() {
        let client = client();
        let cancel = CancellationToken::new();
        let first = Synthetic::new(Mode::Good);
        let make = || {
            vec![
                doc(1, "first", "selected"),
                doc(2, "second", "selected"),
                doc(3, "third", "selected"),
            ]
        };
        let index = prepare_snapshot(&first, &client, scope(), make(), None, &cancel, keep_going)
            .await
            .unwrap();
        let warm = Synthetic::new(Mode::Good);
        let mut steps = Vec::new();
        let changed = vec![
            doc(1, "first", "selected"),
            doc(2, "second changed", "selected"),
            doc(4, "third", "selected"),
        ];
        let next = prepare_snapshot(
            &warm,
            &client,
            scope(),
            changed,
            Some(&index),
            &cancel,
            |step| {
                steps.push(step);
                std::future::ready(true)
            },
        )
        .await
        .unwrap();
        assert_eq!(next.len(), 3);
        assert_eq!(steps.last().unwrap().reused, 0);
        assert_eq!(
            *warm.calls.lock().unwrap(),
            [
                (EmbeddingPurpose::Document, vec!["first".to_owned()]),
                (
                    EmbeddingPurpose::Document,
                    vec!["second changed".to_owned(), "third".to_owned()]
                ),
            ]
        );

        let rollover = Synthetic::new(Mode::ChangedModel);
        let replaced = prepare_snapshot(
            &rollover,
            &client,
            scope(),
            make(),
            Some(&index),
            &cancel,
            keep_going,
        )
        .await
        .unwrap();
        assert_ne!(index.model(), replaced.model());
        assert_eq!(
            rollover
                .calls
                .lock()
                .unwrap()
                .iter()
                .map(|(_, items)| items.len())
                .sum::<usize>(),
            3
        );
        let query = query();
        assert!(matches!(
            rank_prepared(&rollover, &client, &query, &scope(), make(), &index).await,
            Err(SnapshotError::Incompatible)
        ));
        assert!(
            rank_prepared(&rollover, &client, &query, &scope(), make(), &replaced)
                .await
                .is_ok()
        );

        let unused = Synthetic::new(Mode::Good);
        assert!(matches!(
            prepare_snapshot(
                &unused,
                &client,
                digest(b"other scope"),
                make(),
                Some(&index),
                &cancel,
                keep_going
            )
            .await,
            Err(SnapshotError::Scope)
        ));
        assert!(matches!(
            rank_prepared(
                &unused,
                &client,
                &query,
                &digest(b"other scope"),
                make(),
                &index
            )
            .await,
            Err(SnapshotError::Scope)
        ));
        assert!(unused.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalid_incomplete_or_oversized_preparation_never_returns_partial_index() {
        let client = client();
        let cancel = CancellationToken::new();
        let unused = Synthetic::new(Mode::Good);
        assert!(matches!(
            prepare_snapshot(
                &unused,
                &client,
                scope(),
                vec![doc(0, " ", "selected")],
                None,
                &cancel,
                keep_going
            )
            .await,
            Err(SnapshotError::InvalidDocument)
        ));
        assert!(matches!(
            prepare_snapshot(
                &unused,
                &client,
                scope(),
                vec![doc(0, "first", "selected"), doc(0, "duplicate", "other")],
                None,
                &cancel,
                keep_going
            )
            .await,
            Err(SnapshotError::Duplicate)
        ));
        let oversized = (0..=MAX_PREPARED_RECORDS)
            .map(|id| doc(id, "text", "selected"))
            .collect();
        assert!(matches!(
            prepare_snapshot(
                &unused,
                &client,
                scope(),
                oversized,
                None,
                &cancel,
                keep_going
            )
            .await,
            Err(SnapshotError::Bound)
        ));
        assert!(unused.calls.lock().unwrap().is_empty());

        let huge = Synthetic::new(Mode::HugeDimensions);
        let docs = (0..257).map(|id| doc(id, "text", "selected")).collect();
        assert!(matches!(
            prepare_snapshot(&huge, &client, scope(), docs, None, &cancel, keep_going).await,
            Err(SnapshotError::Bound)
        ));
        assert_eq!(huge.calls.lock().unwrap().len(), 1);

        for mode in [Mode::WrongCount, Mode::Zero, Mode::ChangesDuringDocuments] {
            let inconsistent = Synthetic::new(mode);
            let docs = (0..9).map(|id| doc(id, "text", "selected")).collect();
            let result = prepare_snapshot(
                &inconsistent,
                &client,
                scope(),
                docs,
                None,
                &cancel,
                keep_going,
            )
            .await;
            assert!(matches!(
                result,
                Err(SnapshotError::Cardinality | SnapshotError::Incompatible)
            ));
        }

        let one = prepare_snapshot(
            &unused,
            &client,
            scope(),
            vec![doc(1, "text", "selected")],
            None,
            &cancel,
            keep_going,
        )
        .await
        .unwrap();
        unused.calls.lock().unwrap().clear();
        for docs in [
            vec![],
            vec![doc(1, "changed", "selected")],
            vec![doc(2, "text", "selected")],
        ] {
            assert!(matches!(
                rank_prepared(&unused, &client, &query(), &scope(), docs, &one).await,
                Err(SnapshotError::StaleIndex)
            ));
        }
        assert!(unused.calls.lock().unwrap().is_empty());

        let disjoint = prepare_snapshot(
            &unused,
            &client,
            scope(),
            vec![doc(1, "text", "other")],
            None,
            &cancel,
            keep_going,
        )
        .await
        .unwrap();
        unused.calls.lock().unwrap().clear();
        assert!(
            rank_prepared(
                &unused,
                &client,
                &query(),
                &scope(),
                vec![doc(1, "text", "other")],
                &disjoint
            )
            .await
            .unwrap()
            .is_empty()
        );
        assert!(unused.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancellation_and_progress_refusal_stop_before_another_batch() {
        let client = client();
        let cancel = CancellationToken::new();
        let first = Synthetic::new(Mode::Good);
        let documents = || (0..17).map(|id| doc(id, "text", "selected")).collect();
        let result = prepare_snapshot(
            &first,
            &client,
            scope(),
            documents(),
            None,
            &cancel,
            |step| std::future::ready(step.completed == 0),
        )
        .await;
        assert!(matches!(result, Err(SnapshotError::Interrupted)));
        assert_eq!(first.calls.lock().unwrap().len(), 1);
        let second = Synthetic::new(Mode::Good);
        let result = prepare_snapshot(
            &second,
            &client,
            scope(),
            documents(),
            None,
            &cancel,
            |step| {
                if step.completed > 0 {
                    cancel.cancel();
                }
                std::future::ready(true)
            },
        )
        .await;
        assert!(matches!(result, Err(SnapshotError::Interrupted)));
        assert_eq!(second.calls.lock().unwrap().len(), 1);
        let stopped = Synthetic::new(Mode::Good);
        assert!(matches!(
            prepare_snapshot(
                &stopped,
                &client,
                scope(),
                documents(),
                None,
                &cancel,
                keep_going
            )
            .await,
            Err(SnapshotError::Interrupted)
        ));
        assert!(stopped.calls.lock().unwrap().is_empty());
    }
}
