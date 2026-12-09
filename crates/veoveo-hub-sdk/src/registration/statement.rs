//! Server keys and the RFC 7591 software statement that proves a registering server
//! holds the key in its `jwks`.
//!
//! The statement is a JWT signed with the server's ML-DSA-87 key. Its claims are the
//! request's client metadata, including the deployment identity, together with the RFC 7523 §3 assertion claims: issuer and
//! subject name the server's slug, the audience is the URL the request is sent to, the
//! `jti` is a UUIDv7, and it lives at most 60 seconds. The Hub rejects a statement
//! whose metadata differs from the request's, so the signature covers every declaration.
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use veoveo_jose::{Jws, SigningKey, Validation, VerifyingKey};
use veoveo_types::ServerSlug;
use zeroize::Zeroizing;

use crate::registration::{
    ClientMetadata, RegistrationErrorCode, ServerPublicKey, SoftwareStatement,
};

/// The longest statement lifetime the Hub admits.
pub const MAX_STATEMENT_LIFETIME: TimeDelta = TimeDelta::seconds(60);
/// Tolerated clock difference between server and Hub.
pub const CLOCK_SKEW: TimeDelta = TimeDelta::seconds(5);

#[derive(Debug, thiserror::Error)]
pub enum StatementError {
    #[error("server key generation failed")]
    KeyGeneration,
    #[error("server key is not an ML-DSA-87 PKCS#8 document")]
    InvalidKey,
    #[error("software statement signing failed")]
    Signing,
    #[error("the namespace is pinned to another key")]
    UnpinnedKey,
    #[error("software statement is not a JWT signed by the key in jwks")]
    InvalidSignature,
    #[error("software statement {0}")]
    Rejected(&'static str),
}

impl StatementError {
    /// The RFC 7591 error code a Hub answers with.
    pub fn error_code(&self) -> RegistrationErrorCode {
        match self {
            Self::UnpinnedKey => RegistrationErrorCode::UnapprovedSoftwareStatement,
            _ => RegistrationErrorCode::InvalidSoftwareStatement,
        }
    }
}

/// A server's private key. The registration client's key directory persists it inside
/// the server's environment; the public half is pinned to the server's namespace.
pub struct ServerKeyPair {
    key: SigningKey,
    pkcs8: Zeroizing<Vec<u8>>,
    public: ServerPublicKey,
}

impl std::fmt::Debug for ServerKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerKeyPair")
            .field("public", &self.public)
            .field("pkcs8", &"[REDACTED]")
            .finish()
    }
}

impl ServerKeyPair {
    pub fn generate() -> Result<Self, StatementError> {
        let (_, pkcs8) = SigningKey::generate().map_err(|_| StatementError::KeyGeneration)?;
        Self::from_pkcs8_der(&pkcs8)
    }

    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, StatementError> {
        let key = SigningKey::from_pkcs8(der).map_err(|_| StatementError::InvalidKey)?;
        let public = ServerPublicKey::from_bytes(key.public_key())
            .map_err(|_| StatementError::InvalidKey)?;
        Ok(Self {
            key,
            pkcs8: Zeroizing::new(der.to_vec()),
            public,
        })
    }

    /// Sign `claims` as a JWT whose header names this key.
    pub(crate) fn sign_jwt(&self, claims: &impl Serialize) -> Result<String, StatementError> {
        self.key
            .sign(Some("JWT"), claims)
            .map_err(|_| StatementError::Signing)
    }

    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8
    }

    pub fn public_key(&self) -> &ServerPublicKey {
        &self.public
    }

    /// Sign the software statement for one request to `audience`.
    pub fn sign_statement(
        &self,
        metadata: &ClientMetadata,
        audience: &url::Url,
        now: DateTime<Utc>,
    ) -> Result<SoftwareStatement, StatementError> {
        if metadata.key() != &self.public {
            return Err(StatementError::Rejected(
                "metadata names another key than the signer",
            ));
        }
        let claims = StatementClaims {
            iss: metadata.slug().clone(),
            sub: metadata.slug().clone(),
            aud: audience.as_str().to_owned(),
            iat: now.timestamp(),
            exp: (now + MAX_STATEMENT_LIFETIME).timestamp(),
            jti: uuid::Uuid::now_v7().to_string(),
            metadata: metadata.clone(),
        };
        SoftwareStatement::new(self.sign_jwt(&claims)?).map_err(|_| StatementError::Signing)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StatementClaims {
    iss: ServerSlug,
    sub: ServerSlug,
    aud: String,
    iat: i64,
    exp: i64,
    jti: String,
    #[serde(flatten)]
    metadata: ClientMetadata,
}

/// Verify a software statement against the request's metadata and the URL the request
/// was sent to. `pinned` is the key the namespace is already pinned to, if any.
pub fn verify_statement(
    statement: &SoftwareStatement,
    metadata: &ClientMetadata,
    pinned: Option<&ServerPublicKey>,
    audience: &url::Url,
    now: DateTime<Utc>,
) -> Result<(), StatementError> {
    let key = metadata.key();
    if pinned.is_some_and(|pinned| pinned != key) {
        return Err(StatementError::UnpinnedKey);
    }
    let slug = metadata.slug().as_str();
    let claims: StatementClaims = verify_jwt(statement.as_str(), key, slug, audience)?;
    if claims.sub.as_str() != slug {
        return Err(StatementError::Rejected(
            "subject is not the registering server",
        ));
    }
    let issued = DateTime::from_timestamp(claims.iat, 0)
        .ok_or(StatementError::Rejected("has an invalid issue time"))?;
    let expires = DateTime::from_timestamp(claims.exp, 0)
        .ok_or(StatementError::Rejected("has an invalid expiry"))?;
    if issued > now + CLOCK_SKEW {
        return Err(StatementError::Rejected("was issued in the future"));
    }
    if expires <= now - CLOCK_SKEW {
        return Err(StatementError::Rejected("has expired"));
    }
    if expires - issued > MAX_STATEMENT_LIFETIME {
        return Err(StatementError::Rejected("lives longer than 60 seconds"));
    }
    if uuid::Uuid::parse_str(&claims.jti)
        .ok()
        .is_none_or(|jti| jti.get_version_num() != 7)
    {
        return Err(StatementError::Rejected("jti must be a UUIDv7"));
    }
    if &claims.metadata != metadata {
        return Err(StatementError::Rejected(
            "metadata differs from the request",
        ));
    }
    Ok(())
}

/// Verify a JWT signed by `key` whose header names it, issued by `issuer` to `audience`.
/// Its times are the caller's to check, against [`CLOCK_SKEW`].
pub(crate) fn verify_jwt<T: DeserializeOwned>(
    token: &str,
    key: &ServerPublicKey,
    issuer: &str,
    audience: &url::Url,
) -> Result<T, StatementError> {
    let jws = Jws::parse(token).map_err(|_| StatementError::InvalidSignature)?;
    if jws.header().kid.as_deref() != Some(key.thumbprint().as_str()) {
        return Err(StatementError::Rejected("header must name the key"));
    }
    let verifying =
        VerifyingKey::new(key.as_bytes()).map_err(|_| StatementError::InvalidSignature)?;
    let claims = jws
        .verify_claims(&verifying)
        .map_err(|_| StatementError::InvalidSignature)?;
    Validation {
        issuer: Some(issuer),
        audience: Some(audience.as_str()),
        required: &["exp", "iss", "aud", "sub"],
        now: None,
    }
    .check(&claims)
    .map_err(|_| StatementError::InvalidSignature)?;
    serde_json::from_value(serde_json::Value::Object(claims))
        .map_err(|_| StatementError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registration::{
        AuthorizationDeclaration, RegistrationDeclaration, Requirements, ServerEndpoint,
        ServerVersion,
    };
    use veoveo_types::ResourceScheme;

    fn metadata(key: &ServerKeyPair) -> ClientMetadata {
        ClientMetadata::new(
            key.public_key().clone(),
            RegistrationDeclaration {
                deployment: crate::hosting::testing::deployment_id(),
                slug: ServerSlug::parse("time").unwrap(),
                uri_scheme: ResourceScheme::parse("time").unwrap(),
                version: ServerVersion::new("0.1.0").unwrap(),
                endpoint: ServerEndpoint::new(url::Url::parse("https://time.example/mcp").unwrap())
                    .unwrap(),
                surfaces: None,
            },
            AuthorizationDeclaration {
                permissions: Vec::new(),
                requirements: Requirements::default(),
                uses: Vec::new(),
                calls_hub: false,
            },
        )
        .unwrap()
    }

    fn audience() -> url::Url {
        url::Url::parse("https://hub.example/oauth/register").unwrap()
    }

    #[test]
    fn statements_verify_against_the_jwks_key_and_metadata() {
        let pair = ServerKeyPair::generate().unwrap();
        let metadata = metadata(&pair);
        let now = Utc::now();
        let statement = pair.sign_statement(&metadata, &audience(), now).unwrap();
        verify_statement(&statement, &metadata, None, &audience(), now).unwrap();
        verify_statement(
            &statement,
            &metadata,
            Some(pair.public_key()),
            &audience(),
            now,
        )
        .unwrap();
        let restored = ServerKeyPair::from_pkcs8_der(pair.pkcs8_der()).unwrap();
        assert_eq!(restored.public_key(), pair.public_key());
    }

    #[test]
    fn statements_bind_key_pin_metadata_audience_and_time() {
        let pair = ServerKeyPair::generate().unwrap();
        let metadata = metadata(&pair);
        let now = Utc::now();
        let statement = pair.sign_statement(&metadata, &audience(), now).unwrap();

        let other = ServerKeyPair::generate().unwrap();
        let pinned = verify_statement(
            &statement,
            &metadata,
            Some(other.public_key()),
            &audience(),
            now,
        )
        .unwrap_err();
        assert_eq!(
            pinned.error_code(),
            RegistrationErrorCode::UnapprovedSoftwareStatement
        );

        // A statement signed by another key than the one in jwks.
        let mut claimed = metadata.clone();
        claimed.jwks = crate::registration::ServerKeySet::new(other.public_key().clone());
        assert!(verify_statement(&statement, &claimed, None, &audience(), now).is_err());
        assert!(other.sign_statement(&metadata, &audience(), now).is_err());

        let mut changed = metadata.clone();
        changed.registration.version = ServerVersion::new("0.2.0").unwrap();
        assert!(verify_statement(&statement, &changed, None, &audience(), now).is_err());

        let mut replacement = metadata.clone();
        replacement.registration.deployment = crate::DeploymentId::new();
        assert!(verify_statement(&statement, &replacement, None, &audience(), now).is_err());

        let elsewhere = url::Url::parse("https://other.example/oauth/register").unwrap();
        assert!(verify_statement(&statement, &metadata, None, &elsewhere, now).is_err());

        let later = now + TimeDelta::seconds(120);
        assert!(verify_statement(&statement, &metadata, None, &audience(), later).is_err());
        let earlier = now - TimeDelta::seconds(30);
        assert!(verify_statement(&statement, &metadata, None, &audience(), earlier).is_err());
    }

    #[test]
    fn debug_output_redacts_the_private_key() {
        let pair = ServerKeyPair::generate().unwrap();
        assert!(format!("{pair:?}").contains("[REDACTED]"));
    }
}
