//! Checked MCP setup from domain-owned contracts. No domain registry lives here.
use std::{collections::BTreeSet, fmt, marker::PhantomData};

use rmcp::model::{Resource, ResourceTemplate, ServerConfig};
use veoveo_types::{
    ResourceAddress, ResourceScheme, ResourceTemplateUri, ResourceUriBuilder, ScopeDefinition,
    ScopeName, UriAuthority, UriSegment,
};

use crate::{
    docs::{DOC_ID_AGENTS, DOC_ID_DESIGN, ServerDocs},
    skills::ServerSkills,
};

/// MCP associations implemented in a server's MCP feature, above its pure contract.
/// An empty scope vocabulary is valid. This trait establishes API structure, not
/// authentication, domain authorization, recovery, or behavioral compliance.
pub trait McpServerContract: Sized + 'static {
    type Server: crate::hosting::DomainServer<Contract = Self>;
    type Provider: crate::calls::ProviderContract;
    type Scope: ScopeDefinition + 'static;

    fn scheme() -> ResourceScheme;
    fn scopes() -> &'static [Self::Scope];
    fn documents() -> &'static ServerDocs;
    /// The skills the server serves, embedded with
    /// [`server_skills!`](crate::server_skills); none by default.
    fn skills() -> &'static ServerSkills {
        static NONE: ServerSkills = ServerSkills::none();
        &NONE
    }
    fn server_config() -> ServerConfig;
}

/// The provider identity shared by typed requests and their hosted routes.
pub fn provider_slug<C: McpServerContract>() -> veoveo_types::ServerSlug {
    <C::Provider as crate::calls::ProviderContract>::slug()
}

/// One protocol descriptor bound to its domain address. The builder can reuse
/// ordinary RMCP and App-extension metadata helpers but cannot change the URI.
/// ```compile_fail
/// use veoveo_hub_sdk::server_contract::McpResource;
/// use rmcp::model::Resource;
/// McpResource::new("example://items", |uri| Resource::new(uri, "items"));
/// ```
#[derive(Debug, Clone)]
pub struct McpResource {
    address: veoveo_types::ResourceUri,
    descriptor: Resource,
}

impl McpResource {
    pub(crate) fn new<A: ResourceAddress + Eq>(
        address: A,
        describe: impl FnOnce(&str) -> Resource,
    ) -> Result<Self, McpSetupError> {
        let uri = address
            .to_uri()
            .map_err(|_| McpSetupError::InvalidResource)?;
        uri.components()
            .map_err(|_| McpSetupError::InvalidResource)?;
        if A::parse(&uri).map_err(|_| McpSetupError::InvalidResource)? != address {
            return Err(McpSetupError::ResourceRoundTrip);
        }
        let descriptor = describe(uri.as_str());
        if descriptor.uri != uri.as_str() {
            return Err(McpSetupError::DescriptorAddressMismatch);
        }
        if descriptor.name.trim().is_empty() {
            return Err(McpSetupError::MissingResourceName);
        }
        Ok(Self {
            address: uri,
            descriptor,
        })
    }

    fn host(address: veoveo_types::ResourceUri, name: &str) -> Result<Self, McpSetupError> {
        address
            .components()
            .map_err(|_| McpSetupError::InvalidResource)?;
        Ok(Self {
            descriptor: Resource::new(address.as_str(), name.to_owned()),
            address,
        })
    }
    pub fn address(&self) -> &veoveo_types::ResourceUri {
        &self.address
    }

    pub fn descriptor(&self) -> &Resource {
        &self.descriptor
    }
}

/// A descriptor whose template has passed RFC 6570 admission.
/// ```compile_fail
/// use veoveo_hub_sdk::server_contract::McpResourceTemplate;
/// use veoveo_types::ResourceUri;
/// use rmcp::model::ResourceTemplate;
/// McpResourceTemplate::new(ResourceUri::new("example://items/one").unwrap(),
///     |uri| ResourceTemplate::new(uri, "Items"));
/// ```
#[derive(Debug, Clone)]
pub struct McpResourceTemplate {
    template: ResourceTemplateUri,
    descriptor: ResourceTemplate,
}

impl McpResourceTemplate {
    pub(crate) fn new(
        template: ResourceTemplateUri,
        describe: impl FnOnce(&str) -> ResourceTemplate,
    ) -> Result<Self, McpSetupError> {
        let descriptor = describe(template.as_str());
        if descriptor.uri_template != template.as_str() {
            return Err(McpSetupError::DescriptorTemplateMismatch);
        }
        if descriptor.name.trim().is_empty() {
            return Err(McpSetupError::InvalidTemplate);
        }
        Ok(Self {
            template,
            descriptor,
        })
    }
    pub fn template(&self) -> &ResourceTemplateUri {
        &self.template
    }
    pub fn descriptor(&self) -> &ResourceTemplate {
        &self.descriptor
    }
    pub(crate) fn descriptor_mut(&mut self) -> &mut ResourceTemplate {
        &mut self.descriptor
    }
}

/// A validated setup consumed by hosted handlers for initialization and discovery.
/// Construction requires typed resources and verifies the well-known documents.
/// Resource reads and tool handlers still enforce the caller's current policy.
pub struct McpServerSetup<C: McpServerContract> {
    info: ServerConfig,
    resources: Vec<McpResource>,
    templates: Vec<McpResourceTemplate>,
    scopes: BTreeSet<ScopeName>,
    documents: &'static ServerDocs,
    skills: &'static ServerSkills,
    contract: PhantomData<fn() -> C>,
}

impl<C: McpServerContract> McpServerSetup<C> {
    pub fn new() -> Result<Self, McpSetupError> {
        let slug = provider_slug::<C>();
        let scheme = C::scheme();
        let mut info = C::server_config();
        let documents = C::documents();
        let skills = C::skills();
        if info.server_info.name != slug.as_str()
            || documents.server() != slug.as_str()
            || skills.server().is_some_and(|server| *server != slug)
        {
            return Err(McpSetupError::IdentityMismatch);
        }
        let native = rmcp::model::ServerCapabilities::builder()
            .enable_resources()
            .enable_completions()
            .enable_tools()
            .enable_prompts()
            .build();
        if info.capabilities.resources.is_none() {
            info.capabilities.resources = native.resources;
        }
        if info.capabilities.completions.is_none() {
            info.capabilities.completions = native.completions;
        }
        use crate::hosting::DomainServer;
        if C::Server::routes().has_tools() {
            if info.capabilities.tools.is_none() {
                info.capabilities.tools = native.tools;
            }
            // Descriptions that change while the server runs change its tool list.
            if C::Server::routes().descriptions().is_some()
                && let Some(tools) = info.capabilities.tools.as_mut()
            {
                tools.list_changed = Some(true);
            }
        } else {
            info.capabilities.tools = None;
        }
        if C::Server::routes().has_prompts() {
            if info.capabilities.prompts.is_none() {
                info.capabilities.prompts = native.prompts;
            }
        } else {
            info.capabilities.prompts = None;
        }
        if C::Server::routes().has_tasks() {
            info.capabilities.extensions.get_or_insert_default().insert(
                rmcp::model::TASKS_EXTENSION_ID.to_owned(),
                rmcp::model::JsonObject::new(),
            );
        }
        // The UI extension names the App MIME type exactly when the routes hold an App.
        if C::Server::routes().has_apps() {
            crate::apps::extend_capabilities(&mut info.capabilities);
        } else if let Some(extensions) = info.capabilities.extensions.as_mut() {
            extensions.remove(crate::apps::EXTENSION_ID);
        }
        let extensions = info.capabilities.extensions.get_or_insert_default();
        // The knowledge extension is declared exactly when the routes search the
        // collections they mark, each its own and marked once.
        if knowledge::<C>(&slug)? {
            extensions.insert(
                crate::knowledge::EXTENSION_ID.to_owned(),
                rmcp::model::JsonObject::new(),
            );
        } else {
            extensions.remove(crate::knowledge::EXTENSION_ID);
        }
        // A Rhai host advertises the extension only through typed route links.
        if C::Server::routes().has_rhai() {
            extensions.insert(
                crate::rhai::EXTENSION_ID.to_owned(),
                rmcp::model::JsonObject::new(),
            );
        } else {
            extensions.remove(crate::rhai::EXTENSION_ID);
        }
        if C::Server::routes().has_ontology() {
            let serde_json::Value::Object(settings) =
                serde_json::to_value(crate::ontology::OntologyCapability::description())
                    .expect("ontology capability serializes")
            else {
                unreachable!("ontology capability is an object");
            };
            extensions.insert(crate::ontology::EXTENSION_ID.to_owned(), settings);
        } else {
            extensions.remove(crate::ontology::EXTENSION_ID);
        }
        // The skills extension is declared exactly when the server embeds a skill, without
        // `resources/directory/read`: every manifest is complete.
        if skills.is_empty() && C::Server::routes().scoped_skills().is_none() {
            extensions.remove(rmcp::model::SKILLS_EXTENSION_ID);
        } else {
            extensions.insert(
                rmcp::model::SKILLS_EXTENSION_ID.to_owned(),
                match serde_json::to_value(rmcp::model::SkillsCapability::new())
                    .expect("the skills capability serializes")
                {
                    serde_json::Value::Object(object) => object,
                    _ => unreachable!("the skills capability is an object"),
                },
            );
        }
        extensions.remove(crate::registration::AUTHORIZATION_EXTENSION_ID);
        // The registration's surfaces derive from the routes, as its authorization does.
        if let Some(registration) =
            extensions.get_mut(crate::registration::REGISTRATION_EXTENSION_ID)
        {
            match C::Server::routes().surfaces() {
                Some(surfaces) => {
                    registration.insert(
                        "surfaces".to_owned(),
                        serde_json::to_value(surfaces).expect("typed route surfaces serialize"),
                    );
                }
                None => {
                    registration.remove("surfaces");
                }
            }
        }
        if extensions.contains_key(crate::registration::REGISTRATION_EXTENSION_ID) {
            extensions.insert(
                crate::registration::AUTHORIZATION_EXTENSION_ID.to_owned(),
                match serde_json::to_value(C::Server::routes().authorization())
                    .expect("typed route authorization serializes")
                {
                    serde_json::Value::Object(object) => object,
                    _ => unreachable!("authorization is an object"),
                },
            );
        }
        let mut scopes = BTreeSet::new();
        for scope in C::scopes() {
            if !scopes.insert(scope.name().clone()) {
                return Err(McpSetupError::DuplicateScope);
            }
        }
        let mut resources = C::Server::routes().resources();
        for (root, name) in [("docs", "Documents"), ("contract", "Contract")] {
            let uri = well_known_builder(&scheme, root)?
                .build()
                .map_err(|_| McpSetupError::InvalidDocument)?;
            resources.push(McpResource::host(uri, name)?);
        }
        for doc in documents.iter() {
            let uri = well_known_builder(&scheme, "docs")?
                .segment(UriSegment::new(doc.id).map_err(|_| McpSetupError::InvalidDocument)?)
                .build()
                .map_err(|_| McpSetupError::InvalidDocument)?;
            resources.push(McpResource::host(uri, doc.title)?);
        }
        resources.sort_by(|a, b| a.descriptor.uri.cmp(&b.descriptor.uri));
        let mut addresses = BTreeSet::new();
        for resource in &resources {
            if !addresses.insert(resource.descriptor.uri.as_str()) {
                return Err(McpSetupError::DuplicateResource);
            }
        }
        for id in [DOC_ID_AGENTS, DOC_ID_DESIGN] {
            if documents
                .doc(id)
                .is_none_or(|doc| doc.body.trim().is_empty())
            {
                return Err(McpSetupError::MissingDocument);
            }
        }
        let mut document_ids = BTreeSet::new();
        for doc in documents.iter() {
            if doc.body.trim().is_empty() {
                return Err(McpSetupError::MissingDocument);
            }
            if !document_ids.insert(doc.id) {
                return Err(McpSetupError::InvalidDocument);
            }
        }
        let mut templates = C::Server::routes().templates();
        templates.push(McpResourceTemplate::new(
            crate::docs::docs_member_template(&scheme),
            |uri| ResourceTemplate::new(uri, "Document"),
        )?);
        templates.sort_by(|a, b| a.template.cmp(&b.template));
        let mut declared_templates = BTreeSet::new();
        for template in &templates {
            if !declared_templates.insert(template.template.as_str()) {
                return Err(McpSetupError::DuplicateTemplate);
            }
        }
        Ok(Self {
            info,
            resources,
            templates,
            scopes,
            documents,
            skills,
            contract: PhantomData,
        })
    }

    pub fn server_config(&self) -> &ServerConfig {
        &self.info
    }
    pub fn resources(&self) -> &[McpResource] {
        &self.resources
    }
    pub fn resource_templates(&self) -> &[McpResourceTemplate] {
        &self.templates
    }
    pub fn documents(&self) -> &'static ServerDocs {
        self.documents
    }
    pub fn skills(&self) -> &'static ServerSkills {
        self.skills
    }

    /// Serves the well-known `{scheme}://docs` routes and `{scheme}://contract`.
    /// Returns `None` for every other address, which the domain then reads.
    pub fn read_documents(
        &self,
        request: &rmcp::model::ReadResourceRequestParams,
        context: &rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<Option<rmcp::model::ReadResourceResponse>, rmcp::ErrorData> {
        if let Some(result) = self.read_contract(request, context)? {
            return Ok(Some(result));
        }
        self.documents.read_docs(&C::scheme(), request, context)
    }

    fn read_contract(
        &self,
        request: &rmcp::model::ReadResourceRequestParams,
        context: &rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<Option<rmcp::model::ReadResourceResponse>, rmcp::ErrorData> {
        let contract = well_known_builder(&C::scheme(), "contract")
            .and_then(|builder| builder.build().map_err(|_| McpSetupError::InvalidDocument))
            .map_err(|_| rmcp::ErrorData::internal_error("invalid contract address", None))?;
        if request.uri != contract.as_str() {
            return Ok(None);
        }
        crate::hosting::hub_identity(context)?;
        let text = serde_json::to_string(&self.documents.contract_declaration()).map_err(|_| {
            rmcp::ErrorData::internal_error("contract declaration serialization failed", None)
        })?;
        let result = rmcp::model::ReadResourceResult::new(vec![
            rmcp::model::ResourceContents::text(text, &request.uri)
                .with_mime_type("application/json"),
        ]);
        let cacheable = request.request_state.is_none() && request.input_responses.is_none();
        Ok(Some(crate::private_resource_response(result, cacheable)))
    }
    pub fn scope_names(&self) -> &BTreeSet<ScopeName> {
        &self.scopes
    }

    /// Compares a domain scope with an already authenticated grant set. This
    /// membership test does not authenticate the set or authorize a resource.
    /// ```compile_fail
    /// use veoveo_hub_sdk::server_contract::{McpServerContract, McpServerSetup};
    /// use std::collections::BTreeSet;
    /// fn check<C: McpServerContract>(setup: &McpServerSetup<C>) {
    ///     setup.has_scope(&BTreeSet::new(), "example:read");
    /// }
    /// ```
    /// A different server's enum cannot be used as this server's permission.
    /// ```compile_fail
    /// use veoveo_hub_sdk::server_contract::{McpServerContract, McpServerSetup};
    /// use std::collections::BTreeSet;
    /// #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
    /// #[vocabulary(scope)]
    /// enum ForeignScope { #[vocabulary(rename = "foreign:read")]
    /// Read
    /// }
    /// fn check<C: McpServerContract>(setup: &McpServerSetup<C>) {
    ///     setup.has_scope(&BTreeSet::new(), ForeignScope::Read);
    /// }
    /// ```
    pub fn has_scope(&self, grants: &BTreeSet<ScopeName>, required: C::Scope) -> bool {
        self.scopes.contains(required.name()) && grants.contains(required.name())
    }
}

/// Whether `C`'s routes express the knowledge contract: they register a search and mark
/// at least one template. One without the other, a collection outside `slug` and a
/// collection marked twice are refused.
fn knowledge<C: McpServerContract>(slug: &veoveo_types::ServerSlug) -> Result<bool, McpSetupError> {
    use crate::hosting::DomainServer;
    let routes = C::Server::routes();
    let mut collections = BTreeSet::new();
    for marked in routes.marked_templates() {
        if !marked.collection().is_owned_by(slug) {
            return Err(McpSetupError::ForeignKnowledgeCollection);
        }
        if !collections.insert(marked.collection()) {
            return Err(McpSetupError::DuplicateKnowledgeCollection);
        }
    }
    match (routes.has_knowledge(), collections.is_empty()) {
        (true, true) => Err(McpSetupError::KnowledgeSearchWithoutCollection),
        (false, false) => Err(McpSetupError::KnowledgeCollectionWithoutSearch),
        (searches, _) => Ok(searches),
    }
}

fn well_known_builder(
    scheme: &ResourceScheme,
    authority: &str,
) -> Result<ResourceUriBuilder, McpSetupError> {
    ResourceUriBuilder::from_components(
        scheme,
        UriAuthority::new(authority).map_err(|_| McpSetupError::InvalidDocument)?,
    )
    .map_err(|_| McpSetupError::InvalidDocument)
}

/// Errors describe setup invariants without copying resource identities or values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSetupError {
    IdentityMismatch,
    InvalidResource,
    ResourceRoundTrip,
    DescriptorAddressMismatch,
    MissingResourceName,
    DuplicateResource,
    DuplicateScope,
    MissingDocument,
    InvalidDocument,
    InvalidTemplate,
    DescriptorTemplateMismatch,
    DuplicateTemplate,
    KnowledgeSearchWithoutCollection,
    KnowledgeCollectionWithoutSearch,
    ForeignKnowledgeCollection,
    DuplicateKnowledgeCollection,
}

impl fmt::Display for McpSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::IdentityMismatch => {
                "server slug, implementation name and document owner must agree"
            }
            Self::InvalidResource => "resource address must build and parse as a concrete URI",
            Self::ResourceRoundTrip => {
                "resource address does not round-trip through its owning parser"
            }
            Self::DescriptorAddressMismatch => {
                "resource metadata builder changed the typed address"
            }
            Self::MissingResourceName => "resource descriptor requires a nonblank name",
            Self::DuplicateResource => "resource discovery contains a duplicate address",
            Self::DuplicateScope => "scope vocabulary contains duplicate names",
            Self::MissingDocument => {
                "hosted server requires agent and design documents and nonempty document bodies"
            }
            Self::InvalidDocument => "document identifiers must be unique valid URI path segments",
            Self::InvalidTemplate => {
                "resource template requires valid absolute RFC 6570 syntax and a nonblank name"
            }
            Self::DescriptorTemplateMismatch => {
                "resource metadata builder changed the typed template"
            }
            Self::DuplicateTemplate => "resource discovery contains a duplicate template",
            Self::KnowledgeSearchWithoutCollection => {
                "a knowledge search requires a template marked as a knowledge collection"
            }
            Self::KnowledgeCollectionWithoutSearch => {
                "a template marked as a knowledge collection requires the routes' knowledge search"
            }
            Self::ForeignKnowledgeCollection => {
                "a knowledge collection is named {slug}.{plural} under the server's own slug"
            }
            Self::DuplicateKnowledgeCollection => {
                "a knowledge collection marks exactly one template"
            }
        })
    }
}
impl std::error::Error for McpSetupError {}
