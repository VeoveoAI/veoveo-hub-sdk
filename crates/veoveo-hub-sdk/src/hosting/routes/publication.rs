use super::*;
use crate::publication::{Directory, Okf, Profile, Scenarios};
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
    /// Publish one authored definition source alongside native ontology descriptions.
    pub fn ontology_provider(self, provider: Okf) -> Self {
        self.directory(Profile::Okf, provider.0)
    }
    /// Publish a set of simulation entry points. Execution is a separate operation.
    pub fn rhai_scenarios(self, provider: Scenarios) -> Self {
        self.directory(Profile::Scenarios, provider.0)
    }
    fn directory(mut self, profile: Profile, root: String) -> Self {
        let directory = Directory::new(profile, root);
        let uri = ResourceUri::new(format!(
            "{}://{}/{}",
            D::Contract::scheme().as_str(),
            profile.name(),
            directory.root
        ))
        .expect("provider address");
        let fixed = McpResource::new(Address(uri.clone()), |address| {
            let mut descriptor =
                Resource::new(address, format!("{} · {}", profile.name(), directory.root))
                    .with_mime_type("application/json");
            descriptor.meta = Some(directory.metadata(profile));
            descriptor
        })
        .expect("directory descriptor");
        let policy = RoutePolicy::Authenticated;
        let access = policy.clone();
        let body = serde_json::to_string(&directory).expect("directory JSON");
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
