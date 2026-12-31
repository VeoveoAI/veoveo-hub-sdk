use super::*;
use crate::publication::{Publication, SOURCE};
use veoveo_types::ResourceUri;

#[derive(PartialEq, Eq)]
struct Address(ResourceUri);
impl ResourceAddress for Address {
    type Error = veoveo_types::ResourceUriError;
    fn parse(uri: &ResourceUri) -> Result<Self, Self::Error> {
        uri.components()?;
        Ok(Self(uri.clone()))
    }
    fn to_uri(&self) -> Result<ResourceUri, Self::Error> {
        Ok(self.0.clone())
    }
}

impl<D: DomainServer> RoutesBuilder<D> {
    /// Add a typed, authenticated fixed resource requesting Hub provenance.
    pub fn publication<P: Publication>(mut self, declaration: P) -> Self {
        use veoveo_types::{ResourceUriBuilder, UriAuthority, UriSegment};
        let key = P::EXTENSION;
        assert!(
            key.split_once('/')
                .is_some_and(|(prefix, name)| prefix.contains('.') && !name.is_empty())
                && !matches!(
                    key,
                    SOURCE
                        | crate::hub::HUB_META_KEY
                        | crate::rhai::EXTENSION_ID
                        | crate::knowledge::EXTENSION_ID
                )
                && P::DEFINITIONS == (key == crate::ontology::EXTENSION_ID),
            "invalid or reserved publication key"
        );
        let value = serde_json::to_value(&declaration).expect("publication payload");
        let checked =
            serde_json::from_value::<P>(value.clone()).expect("invalid publication declaration");
        assert_eq!(
            checked.path(),
            declaration.path(),
            "publication must round trip"
        );
        let mut address = ResourceUriBuilder::from_components(
            &D::Contract::scheme(),
            UriAuthority::new(P::AUTHORITY).expect("publication authority"),
        )
        .expect("provider scheme");
        if !checked.path().is_empty() {
            for part in checked.path().split('/') {
                address = address.segment(UriSegment::new(part).expect("publication path"));
            }
        }
        let uri = address.build().expect("publication address");
        let body = serde_json::to_string(&value).expect("publication JSON");
        let fixed = McpResource::new(Address(uri.clone()), |address| {
            let mut descriptor =
                Resource::new(address, format!("{} · {}", P::AUTHORITY, checked.path()))
                    .with_mime_type("application/json");
            let mut meta = rmcp::model::MetaObject::new();
            meta.insert(key.into(), value);
            meta.insert(SOURCE.into(), serde_json::Value::Bool(true));
            descriptor.meta = Some(meta);
            descriptor
        })
        .expect("publication descriptor");
        self.definitions |= P::DEFINITIONS;
        let policy = RoutePolicy::Authenticated;
        let access = policy.clone();
        let invoke: ReadHandler<D> = Arc::new(move |_, requested, context| {
            if requested != uri {
                return None;
            }
            let access = access.clone();
            let body = body.clone();
            Some(Box::pin(async move {
                access.check(&context)?;
                let contents = rmcp::model::ResourceContents::text(body, requested.as_str())
                    .with_mime_type("application/json");
                Ok((ReadResourceResult::new(vec![contents]), ReadCache::NoStore))
            }))
        });
        self.insert_resource(ResourceRoute {
            fixed: Some(fixed),
            template: None,
            policy,
            invoke,
            singleton_type: None,
            template_type: None,
            knowledge: None,
        });
        self
    }
}
