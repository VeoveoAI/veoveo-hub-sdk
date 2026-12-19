//! The typed MCP contract for an embedded Rhai host. The provider owns the
//! engine and the admission and execution of its scripts. The SDK shares the
//! runtime's data-only profile, limits, pins and diagnostics.
use crate::{SingleOutput, hub::HubToolName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use veoveo_types::{Check, Checked, ResourceUri, Sha384Digest};

pub use veoveo_rhai::{
    Callable, Diagnostic, DiagnosticStage, DynamicDispatch, Effect, EntryPoint, Function,
    ImportMode, Limits, ModuleLimits, ModulePin, Phase, Profile,
};

pub const EXTENSION_ID: &str = "ai.veoveo/rhai";
pub const REVISION: u32 = 1;

fn deserialize_revision<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u32, D::Error> {
    let revision = u32::deserialize(deserializer)?;
    if revision == REVISION {
        Ok(revision)
    } else {
        Err(serde::de::Error::custom(RhaiContractError::Revision))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum RhaiConvention {
    #[serde(rename = "ai.veoveo/rhai")]
    Rhai,
}

/// An entry description refers to the actual profile entry, without repeating
/// its optional flag or its phase's limits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntryIdentity {
    ScriptBody,
    Function { function: Function },
}
impl From<&EntryPoint> for EntryIdentity {
    fn from(entry: &EntryPoint) -> Self {
        match entry {
            EntryPoint::ScriptBody => Self::ScriptBody,
            EntryPoint::Function { function, .. } => Self::Function {
                function: function.clone(),
            },
        }
    }
}
impl EntryIdentity {
    fn arity(&self) -> usize {
        match self {
            Self::ScriptBody => 0,
            Self::Function { function } => function.arity,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReturnedEffect {
    pub operation: String,
    pub description: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryDescription {
    pub entry: EntryIdentity,
    pub parameters: Vec<String>,
    pub result: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returned_effects: Vec<ReturnedEffect>,
}
impl EntryDescription {
    pub fn new(entry: &EntryPoint, parameters: Vec<String>, result: impl Into<String>) -> Self {
        Self {
            entry: EntryIdentity::from(entry),
            parameters,
            result: result.into(),
            returned_effects: Vec::new(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhaseDescription {
    pub entries: Vec<EntryDescription>,
    /// The native engine's generated function and type metadata for this phase.
    pub bindings: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, SingleOutput)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schemars(rename = "RhaiContext")]
pub struct RhaiContextDeclaration {
    pub convention: RhaiConvention,
    #[serde(deserialize_with = "deserialize_revision")]
    #[schemars(range(min = 1, max = 1))]
    pub revision: u32,
    pub profile: Profile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_limits: Option<ModuleLimits>,
    pub phases: BTreeMap<String, PhaseDescription>,
}
/// Checked once at construction and on every decode, including resource reads.
pub type RhaiContext = Checked<RhaiContextDeclaration>;

pub fn rhai_context(
    profile: Profile,
    module_limits: Option<ModuleLimits>,
    phases: BTreeMap<String, PhaseDescription>,
) -> Result<RhaiContext, RhaiContractError> {
    RhaiContext::new(RhaiContextDeclaration {
        convention: RhaiConvention::Rhai,
        revision: REVISION,
        profile,
        module_limits,
        phases,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RhaiContractError {
    #[error("unsupported Rhai context revision")]
    Revision,
    #[error("Rhai profile declaration is inconsistent")]
    Profile,
    #[error("Rhai phase or entry descriptions differ from the profile")]
    Entries,
    #[error("Rhai phase binding metadata differs from the profile")]
    Bindings,
    #[error("Rhai module limits differ from the profile import policy")]
    Imports,
    #[error("Rhai validation result is inconsistent")]
    Validation,
}
fn nonblank(value: &str) -> bool {
    !value.trim().is_empty()
}

impl Check for RhaiContextDeclaration {
    type Error = RhaiContractError;
    fn check(&self) -> Result<(), Self::Error> {
        if self.revision != REVISION {
            return Err(RhaiContractError::Revision);
        }
        self.profile
            .validate()
            .map_err(|_| RhaiContractError::Profile)?;
        if (self.profile.imports == ImportMode::Pinned) != self.module_limits.is_some() {
            return Err(RhaiContractError::Imports);
        }
        if self.phases.len() != self.profile.phases.len() {
            return Err(RhaiContractError::Entries);
        }
        for (name, phase) in &self.profile.phases {
            let declared = self.phases.get(name).ok_or(RhaiContractError::Entries)?;
            let expected = phase
                .entries
                .iter()
                .map(EntryIdentity::from)
                .collect::<BTreeSet<_>>();
            let mut described = BTreeSet::new();
            for entry in &declared.entries {
                if !expected.contains(&entry.entry)
                    || !described.insert(entry.entry.clone())
                    || entry.parameters.len() != entry.entry.arity()
                    || entry
                        .parameters
                        .iter()
                        .any(|parameter| !nonblank(parameter))
                    || !nonblank(&entry.result)
                {
                    return Err(RhaiContractError::Entries);
                }
                let mut effects = BTreeSet::new();
                for effect in &entry.returned_effects {
                    if !nonblank(&effect.operation)
                        || !nonblank(&effect.description)
                        || !effects.insert(&effect.operation)
                    {
                        return Err(RhaiContractError::Entries);
                    }
                }
            }
            if expected != described {
                return Err(RhaiContractError::Entries);
            }
            let bindings = veoveo_rhai::binding_calls(&declared.bindings)
                .map_err(|_| RhaiContractError::Bindings)?;
            for effect in &self.profile.effects {
                if bindings.contains(&effect.callable) != effect.phases.contains(name) {
                    return Err(RhaiContractError::Bindings);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScriptModule {
    pub pin: ModulePin,
    pub source: String,
}
impl std::fmt::Debug for ScriptModule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptModule")
            .field("pin", &self.pin)
            .field("source_bytes", &self.source.len())
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScriptSource {
    pub script: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<ScriptModule>,
}
impl std::fmt::Debug for ScriptSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptSource")
            .field("source_bytes", &self.script.len())
            .field("module_count", &self.modules.len())
            .finish()
    }
}
impl ScriptSource {
    pub fn new(script: impl Into<String>) -> Self {
        Self {
            script: script.into(),
            modules: Vec::new(),
        }
    }
    /// Shared, non-evaluating preflight for source bounds and supplied pins.
    /// The native engine checks the actual module closure, entry points and
    /// phase-specific calls. Authorization is still an admission decision.
    pub fn check(&self, context: &RhaiContext) -> Result<(), Diagnostic> {
        let error = |stage, message: &str| Diagnostic {
            stage,
            phase: None,
            message: message.to_owned(),
            line: None,
            column: None,
        };
        let bytes = context
            .profile
            .phases
            .values()
            .map(|phase| u64::from(phase.limits.source_bytes.get()))
            .min()
            .expect("checked profile has phases");
        if u64::try_from(self.script.len()).map_or(true, |length| length > bytes) {
            return Err(error(
                DiagnosticStage::Compile,
                "source exceeds the profile byte limit",
            ));
        }
        let Some(limits) = context.module_limits else {
            if self.modules.is_empty() {
                return Ok(());
            }
            return Err(error(
                DiagnosticStage::Import,
                "modules are disabled for this profile",
            ));
        };
        if u64::try_from(self.modules.len())
            .map_or(true, |length| length > u64::from(limits.count.get()))
        {
            return Err(error(
                DiagnosticStage::Import,
                "module count exceeds the profile limit",
            ));
        }
        let mut paths = BTreeSet::new();
        let mut identities = BTreeSet::new();
        let mut total = 0u64;
        for module in &self.modules {
            if module.pin.validate().is_err()
                || !paths.insert(&module.pin.import_path)
                || !identities.insert(&module.pin.identity)
            {
                return Err(error(
                    DiagnosticStage::Import,
                    "invalid or duplicate pinned module",
                ));
            }
            total = total
                .checked_add(u64::try_from(module.source.len()).map_err(|_| {
                    error(
                        DiagnosticStage::Import,
                        "module source exceeds the profile byte limit",
                    )
                })?)
                .filter(|bytes| *bytes <= u64::from(limits.bytes.get()))
                .ok_or_else(|| {
                    error(
                        DiagnosticStage::Import,
                        "module source exceeds the profile byte limit",
                    )
                })?;
            if Sha384Digest::from_bytes(Sha384::digest(module.source.as_bytes()).into())
                != module.pin.digest
            {
                return Err(error(
                    DiagnosticStage::Import,
                    "module bytes do not match the pin",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, SingleOutput)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schemars(rename = "ScriptValidation")]
pub struct ScriptValidationDeclaration {
    pub valid: bool,
    pub diagnostics: Vec<Diagnostic>,
}
impl Check for ScriptValidationDeclaration {
    type Error = RhaiContractError;
    fn check(&self) -> Result<(), Self::Error> {
        if self.valid != self.diagnostics.is_empty()
            || self.diagnostics.iter().any(|diagnostic| {
                !nonblank(&diagnostic.message)
                    || diagnostic
                        .phase
                        .as_ref()
                        .is_some_and(|phase| !nonblank(phase))
                    || diagnostic.line == Some(0)
                    || diagnostic.column == Some(0)
                    || diagnostic.column.is_some() && diagnostic.line.is_none()
            })
        {
            return Err(RhaiContractError::Validation);
        }
        Ok(())
    }
}
pub type ScriptValidation = Checked<ScriptValidationDeclaration>;
pub fn script_validation(
    diagnostics: Vec<Diagnostic>,
) -> Result<ScriptValidation, RhaiContractError> {
    ScriptValidation::new(ScriptValidationDeclaration {
        valid: diagnostics.is_empty(),
        diagnostics,
    })
}

/// The extension metadata of a script tool. The provider lists a local tool
/// name and URI. The Hub projects both names into the caller's catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RhaiToolLink {
    pub resource_uri: ResourceUri,
    pub validation_tool: HubToolName,
}
