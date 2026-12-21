//! Independent collections share one checked MCP search tool.
use super::{
    CollectionSelection, KnowledgeCollection, KnowledgeHit, KnowledgeQuery, KnowledgeSearch,
    SearchContext,
};
use crate::hosting::{DomainServer, ToolError};
use futures::future::BoxFuture;
use std::sync::Arc;

type Handler<D> = Box<
    dyn Fn(
            SearchContext<D>,
            KnowledgeQuery,
        ) -> BoxFuture<'static, Result<Vec<KnowledgeHit>, ToolError>>
        + Send
        + Sync,
>;

/// Search each requested collection once. Interleave equal ranks in declaration
/// order so a large collection cannot hide another collection's first hit.
pub struct SearchProviders<D>(Vec<(KnowledgeCollection, Handler<D>)>);
impl<D: DomainServer> SearchProviders<D> {
    pub fn new(collection: KnowledgeCollection, search: impl KnowledgeSearch<D>) -> Self {
        Self(Vec::new()).with(collection, search)
    }
    pub fn with(
        mut self,
        collection: KnowledgeCollection,
        search: impl KnowledgeSearch<D>,
    ) -> Self {
        assert!(
            !self.0.iter().any(|(key, _)| key == &collection),
            "duplicate knowledge provider"
        );
        let search = Arc::new(search);
        self.0.push((
            collection,
            Box::new(move |context, query| {
                let search = search.clone();
                Box::pin(async move { search.search(context, query).await })
            }),
        ));
        self
    }
}

impl<D: DomainServer> KnowledgeSearch<D> for SearchProviders<D> {
    async fn search(
        &self,
        context: SearchContext<D>,
        query: KnowledgeQuery,
    ) -> Result<Vec<KnowledgeHit>, ToolError> {
        let marked: Vec<_> = D::routes().marked_templates().collect();
        if marked
            .iter()
            .any(|m| !self.0.iter().any(|(key, _)| key == m.collection()))
            || self
                .0
                .iter()
                .any(|(key, _)| !marked.iter().any(|m| key == m.collection()))
        {
            return Err(ToolError::Rejected(
                "search providers and collection templates disagree".into(),
            ));
        }
        let searches = self
            .0
            .iter()
            .filter(|(key, _)| query.searches(key))
            .map(|(key, search)| {
                let mut request = query.clone();
                request.collections = CollectionSelection::one(key.clone());
                let admitted = super::search::Admitted {
                    collections: request.collections.clone(),
                    types: request.types.clone(),
                    limit: request.limit,
                };
                let future = search(
                    SearchContext {
                        domain: context.domain.clone(),
                        request: context.request.clone(),
                    },
                    request,
                );
                let marked = &marked;
                async move {
                    let hits = future.await?;
                    let checked =
                        super::search::checked(marked, &admitted, hits).map_err(|_| {
                            ToolError::Rejected("invalid knowledge provider response".into())
                        })?;
                    Ok::<_, ToolError>(checked.into_hits().into_iter())
                }
            });
        let mut pages = futures::future::try_join_all(searches).await?;
        let mut hits = Vec::new();
        for _ in 0..query.limit.get() {
            for page in &mut pages {
                if let Some(hit) = page.next() {
                    hits.push(hit);
                    if hits.len() == query.limit.get() as usize {
                        return Ok(hits);
                    }
                }
            }
        }
        Ok(hits)
    }
}
