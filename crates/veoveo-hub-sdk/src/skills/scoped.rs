//! Runtime skill packages with the same integrity rules as embedded skills.
use std::{future::Future, pin::Pin, sync::Arc};

use base64::Engine as _;
use rmcp::{
    ErrorData, RoleServer,
    model::{
        ReadResourceResponse, ReadResourceResult, ResourceContents, Skill, SkillFrontmatter,
        SkillResource, SkillResources,
    },
    service::RequestContext,
};
use veoveo_skills::load::{LoadedSkill, skill};
use veoveo_types::ServerSlug;

use super::{SKILL_MD, ServerSkillsError, SkillPackageId, SkillUri, media_type};
use crate::{hosting::RoutePolicy, private_resource_response};

/// A caller-authorized package's checked bytes. Construct this only after admitting
/// the caller to every file. The provider runs that check again on an exact load.
pub struct ScopedSkill {
    package: SkillPackageId,
    loaded: LoadedSkill,
}

impl ScopedSkill {
    /// Parses the verbatim Agent Skills frontmatter and computes every file's digest.
    pub fn from_files(
        package: SkillPackageId,
        name: &str,
        files: impl IntoIterator<Item = (String, Vec<u8>)>,
    ) -> Result<Self, veoveo_skills::SkillsError> {
        Ok(Self {
            package,
            loaded: skill(name, files)?,
        })
    }

    /// Prepare the listing entry without retaining file contents.
    pub fn manifest(&self) -> ScopedSkillManifest {
        ScopedSkillManifest {
            package: self.package.clone(),
            name: self.loaded.name.clone(),
            frontmatter: self.loaded.frontmatter.clone(),
            files: self
                .loaded
                .files
                .iter()
                .map(|file| (file.path.clone(), file.digest.to_string(), file.size))
                .collect(),
        }
    }

    fn file(&self, address: &SkillUri) -> Result<ReadResourceResponse, ErrorData> {
        let file = self
            .loaded
            .files
            .iter()
            .find(|file| file.path == address.path())
            .ok_or_else(|| ErrorData::resource_not_found("no skill file at this address", None))?;
        let contents = match std::str::from_utf8(&file.bytes) {
            Ok(text) => ResourceContents::text(text, address.as_str())
                .with_mime_type(media_type(address.path())),
            Err(_) => ResourceContents::blob(
                base64::engine::general_purpose::STANDARD.encode(&file.bytes),
                address.as_str(),
            )
            .with_mime_type("application/octet-stream"),
        };
        Ok(private_resource_response(
            ReadResourceResult::new(vec![contents]),
            false,
        ))
    }
}

/// Complete digest manifest derived from a checked skill's bytes.
pub struct ScopedSkillManifest {
    package: SkillPackageId,
    name: String,
    frontmatter: serde_json::Map<String, serde_json::Value>,
    files: Vec<(String, String, u64)>,
}

impl ScopedSkillManifest {
    fn entry(self, server: &ServerSlug) -> Result<Skill, ServerSkillsError> {
        let invalid = |reason: String| ServerSkillsError::Invalid {
            skill: self.name.clone(),
            reason,
        };
        let frontmatter: SkillFrontmatter =
            serde_json::from_value(serde_json::Value::Object(self.frontmatter))
                .map_err(|error| invalid(error.to_string()))?;
        let files = self
            .files
            .into_iter()
            .map(|(path, digest, size)| {
                let uri = SkillUri::of_package(server, &self.package, &self.name, &path)
                    .map_err(|error| invalid(error.to_string()))?;
                Ok(SkillResource::new(uri.as_str(), digest, size))
            })
            .collect::<Result<_, ServerSkillsError>>()?;
        let address = SkillUri::of_package(server, &self.package, &self.name, SKILL_MD)
            .map_err(|error| invalid(error.to_string()))?;
        let skill = Skill::new(address.as_str(), frontmatter, SkillResources::Files(files));
        skill
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        Ok(skill)
    }
}

type Call<T> = Pin<Box<dyn Future<Output = Result<T, ErrorData>> + Send>>;
type List<D> =
    Arc<dyn Fn(D, RequestContext<RoleServer>) -> Call<Vec<ScopedSkillManifest>> + Send + Sync>;
type Load<D> =
    Arc<dyn Fn(D, SkillUri, RequestContext<RoleServer>) -> Call<Option<ScopedSkill>> + Send + Sync>;

pub(crate) struct ScopedSkills<D> {
    server: ServerSlug,
    pub(crate) policy: RoutePolicy,
    list: List<D>,
    load: Load<D>,
}

impl<D> ScopedSkills<D> {
    pub(crate) fn new<L, LF, G, GF>(
        server: ServerSlug,
        policy: RoutePolicy,
        list: L,
        load: G,
    ) -> Self
    where
        L: Fn(D, RequestContext<RoleServer>) -> LF + Send + Sync + 'static,
        LF: Future<Output = Result<Vec<ScopedSkillManifest>, ErrorData>> + Send + 'static,
        G: Fn(D, SkillUri, RequestContext<RoleServer>) -> GF + Send + Sync + 'static,
        GF: Future<Output = Result<Option<ScopedSkill>, ErrorData>> + Send + 'static,
    {
        Self {
            server,
            policy,
            list: Arc::new(move |domain, context| Box::pin(list(domain, context))),
            load: Arc::new(move |domain, uri, context| Box::pin(load(domain, uri, context))),
        }
    }

    pub(crate) fn owns(&self, uri: &SkillUri) -> bool {
        uri.package().is_some() && uri.server().as_ref() == Some(&self.server)
    }

    pub(crate) async fn list(
        &self,
        domain: D,
        context: RequestContext<RoleServer>,
    ) -> Result<Vec<Skill>, ErrorData> {
        if self.policy.check(&context).is_err() {
            return Ok(Vec::new());
        }
        let manifests = (self.list)(domain, context).await?;
        let mut names = std::collections::BTreeSet::new();
        manifests
            .into_iter()
            .map(|manifest| {
                if !names.insert((manifest.package.clone(), manifest.name.clone())) {
                    return Err(ErrorData::internal_error(
                        "scoped skill provider listed a package skill twice",
                        None,
                    ));
                }
                manifest.entry(&self.server).map_err(invalid_manifest)
            })
            .collect()
    }

    pub(crate) async fn get(
        &self,
        domain: D,
        address: SkillUri,
        context: RequestContext<RoleServer>,
    ) -> Result<Skill, ErrorData> {
        let skill = self
            .load(domain, address, context)
            .await?
            .ok_or_else(|| ErrorData::invalid_params("no skill at this address", None))?;
        skill
            .manifest()
            .entry(&self.server)
            .map_err(invalid_manifest)
    }

    pub(crate) async fn read(
        &self,
        domain: D,
        address: SkillUri,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        let package = address
            .package()
            .expect("the scoped route admitted a package");
        let root = SkillUri::of_package(&self.server, package, address.name(), SKILL_MD)
            .map_err(|_| ErrorData::invalid_params("invalid skill address", None))?;
        let skill = self
            .load(domain, root, context)
            .await?
            .ok_or_else(|| ErrorData::resource_not_found("no skill file at this address", None))?;
        skill.file(&address)
    }

    async fn load(
        &self,
        domain: D,
        root: SkillUri,
        context: RequestContext<RoleServer>,
    ) -> Result<Option<ScopedSkill>, ErrorData> {
        self.policy.check(&context)?;
        let loaded = (self.load)(domain, root.clone(), context).await?;
        if loaded.as_ref().is_some_and(|skill| {
            skill.loaded.name != root.name() || Some(&skill.package) != root.package()
        }) {
            return Err(ErrorData::internal_error(
                "scoped skill provider returned a different address",
                None,
            ));
        }
        Ok(loaded)
    }
}

fn invalid_manifest(_: ServerSkillsError) -> ErrorData {
    ErrorData::internal_error("scoped skill provider returned an invalid manifest", None)
}
