//! ML-DSA-87 verification keys as RFC 9964 `AKP` JSON Web Keys. Every key, a server's or
//! the Hub's, is identified by its RFC 7638 thumbprint.
use std::{collections::BTreeSet, fmt, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::registration::DeclarationError;

/// The length of a raw ML-DSA-87 public key (FIPS 204).
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;

/// A raw ML-DSA-87 public key. Its length is checked here; the signing and verifying
/// code parses it.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerPublicKey(Arc<[u8]>);

impl ServerPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DeclarationError> {
        if bytes.len() != ML_DSA_87_PUBLIC_KEY_LEN {
            return Err(DeclarationError::invalid(
                "jwk",
                "pub must be a 2,592-byte ML-DSA-87 public key",
            ));
        }
        Ok(Self(bytes.into()))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// The JWK `pub` member: the key in base64url without padding.
    pub fn public(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.0)
    }
    /// The RFC 7638 thumbprint: base64url SHA-256 over `alg`, `kty` and `pub` in that
    /// order (RFC 9964 section 6).
    pub fn thumbprint(&self) -> JwkKeyId {
        let canonical = format!(
            r#"{{"alg":"ML-DSA-87","kty":"AKP","pub":"{}"}}"#,
            self.public()
        );
        JwkKeyId(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())))
    }
}

impl fmt::Debug for ServerPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ServerPublicKey")
            .field(&self.thumbprint().as_str())
            .finish()
    }
}

/// A JWK `kid`: 1..=128 ASCII letters, digits, dot, underscore or hyphen.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
pub struct JwkKeyId(String);

impl JwkKeyId {
    pub fn new(value: impl Into<String>) -> Result<Self, DeclarationError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(DeclarationError::invalid(
                "kid",
                "1..=128 ASCII letters, digits, dot, underscore or hyphen",
            ));
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for JwkKeyId {
    type Error = DeclarationError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}
impl From<JwkKeyId> for String {
    fn from(value: JwkKeyId) -> Self {
        value.0
    }
}
impl fmt::Display for JwkKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
enum KeyType {
    #[vocabulary(rename = "AKP")]
    Akp,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
enum SigningAlgorithm {
    #[vocabulary(rename = "ML-DSA-87")]
    MlDsa87,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
enum KeyUse {
    #[vocabulary(rename = "sig")]
    Signature,
}

/// One ML-DSA-87 signature verification key. Every member is required, `kid` is the
/// key's RFC 7638 thumbprint, and private or unknown members are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "JwkWire", into = "JwkWire")]
#[schemars(with = "JwkWire")]
pub struct MlDsa87Jwk(ServerPublicKey);

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "MlDsa87Jwk")]
struct JwkWire {
    kty: KeyType,
    /// The 2,592-byte public key in base64url without padding.
    #[serde(rename = "pub")]
    #[schemars(length(min = 3456, max = 3456))]
    public: String,
    /// The key's RFC 7638 thumbprint.
    kid: JwkKeyId,
    alg: SigningAlgorithm,
    #[serde(rename = "use")]
    key_use: KeyUse,
}

impl MlDsa87Jwk {
    pub fn new(key: ServerPublicKey) -> Self {
        Self(key)
    }
    pub fn key(&self) -> &ServerPublicKey {
        &self.0
    }
    pub fn kid(&self) -> JwkKeyId {
        self.0.thumbprint()
    }
}

impl TryFrom<JwkWire> for MlDsa87Jwk {
    type Error = DeclarationError;
    fn try_from(wire: JwkWire) -> Result<Self, Self::Error> {
        let key = URL_SAFE_NO_PAD
            .decode(&wire.public)
            .map_err(|_| DeclarationError::invalid("jwk", "pub must be base64url without padding"))
            .and_then(|bytes| ServerPublicKey::from_bytes(&bytes))?;
        if wire.kid != key.thumbprint() {
            return Err(DeclarationError::invalid(
                "jwk",
                "kid must be the key's RFC 7638 thumbprint",
            ));
        }
        Ok(Self(key))
    }
}
impl From<MlDsa87Jwk> for JwkWire {
    fn from(jwk: MlDsa87Jwk) -> Self {
        Self {
            kty: KeyType::Akp,
            public: jwk.0.public(),
            kid: jwk.kid(),
            alg: SigningAlgorithm::MlDsa87,
            key_use: KeyUse::Signature,
        }
    }
}

/// A JWK Set of ML-DSA-87 verification keys: at least one key, without repeats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "JwkSetWire", into = "JwkSetWire")]
#[schemars(with = "JwkSetWire")]
pub struct MlDsa87JwkSet(Vec<MlDsa87Jwk>);

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "MlDsa87JwkSet")]
struct JwkSetWire {
    #[schemars(length(min = 1))]
    keys: Vec<MlDsa87Jwk>,
}

impl MlDsa87JwkSet {
    pub fn new(keys: Vec<MlDsa87Jwk>) -> Result<Self, DeclarationError> {
        if keys.is_empty() {
            return Err(DeclarationError::invalid("jwks", "must contain a key"));
        }
        let mut distinct = BTreeSet::new();
        if !keys.iter().all(|jwk| distinct.insert(jwk.0.clone())) {
            return Err(DeclarationError::invalid("jwks", "keys must be distinct"));
        }
        Ok(Self(keys))
    }
    pub fn keys(&self) -> &[MlDsa87Jwk] {
        &self.0
    }
    pub fn get(&self, kid: &JwkKeyId) -> Option<&ServerPublicKey> {
        self.0
            .iter()
            .find(|jwk| &jwk.kid() == kid)
            .map(MlDsa87Jwk::key)
    }
}
impl TryFrom<JwkSetWire> for MlDsa87JwkSet {
    type Error = DeclarationError;
    fn try_from(wire: JwkSetWire) -> Result<Self, Self::Error> {
        Self::new(wire.keys)
    }
}
impl From<MlDsa87JwkSet> for JwkSetWire {
    fn from(set: MlDsa87JwkSet) -> Self {
        Self { keys: set.0 }
    }
}

/// The `jwks` client metadata of a registering server: exactly one key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "MlDsa87JwkSet", into = "MlDsa87JwkSet")]
#[schemars(with = "MlDsa87JwkSet")]
pub struct ServerKeySet(ServerPublicKey);

impl ServerKeySet {
    pub fn new(key: ServerPublicKey) -> Self {
        Self(key)
    }
    pub fn key(&self) -> &ServerPublicKey {
        &self.0
    }
}
impl TryFrom<MlDsa87JwkSet> for ServerKeySet {
    type Error = DeclarationError;
    fn try_from(set: MlDsa87JwkSet) -> Result<Self, Self::Error> {
        match set.keys() {
            [jwk] => Ok(Self(jwk.key().clone())),
            _ => Err(DeclarationError::invalid(
                "jwks",
                "must contain exactly one key",
            )),
        }
    }
}
impl From<ServerKeySet> for MlDsa87JwkSet {
    fn from(set: ServerKeySet) -> Self {
        Self(vec![MlDsa87Jwk(set.0)])
    }
}
