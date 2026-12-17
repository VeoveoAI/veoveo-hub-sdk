mod exchange;
mod forwarded;
mod recipient;
mod request;
pub use exchange::{
    DelegatedCaller, DelegatingTask, DelegationContext, ExchangeGrant, ExchangedIdentity,
    ExchangedTokenVerifier, IssuedExchangedToken, MAX_DELEGATION_DEPTH,
};
pub use forwarded::{
    ForwardedTokenVerifier, KEY_DOCUMENT_LIMIT, KEY_FETCH_TIMEOUT, KEY_REFRESH_INTERVAL,
};
pub use request::HubRequestContext;
#[cfg(test)]
#[path = "internal_auth/forwarded_tests.rs"]
pub(crate) mod forwarded_tests;
#[cfg(test)]
#[path = "internal_auth/request_tests.rs"]
mod request_tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use veoveo_jose::{JoseError, Jws, SigningKey, Validation, VerifyingKey};
use zeroize::Zeroizing;

use crate::registration::{
    AccessTokenTrust, MlDsa87Jwk, MlDsa87JwkSet, PermissionsDetail, RepositoryDetail,
    RepositoryGrant, ResourceIndicator, ServerPublicKey, issuer_url,
};
use crate::{
    DeploymentId, HubProfileId, JwtId, OAuthClientId, OpaqueTaskId, Principal, ServerSlug,
    TokenIssuer,
};
use veoveo_types::{
    GroupId, IdentifierError, InvocationAuthority, PermissionName, PrincipalId, RoleId,
};

/// The JOSE `typ` of every token the Hub forwards: an RFC 9068 JWT access token.
pub const ACCESS_TOKEN_TYPE: &str = "at+jwt";
/// Public claim, under a collision-resistant URI name (RFC 7519 §4.2), carrying the
/// profile, actor, authority and request context.
pub const INVOCATION_CLAIM: &str = "https://veoveo.ai/claims/invocation";

/// Error text for a hosted-server request that arrived without the hub's
/// internal identity, forwarded bearer, or authenticated HTTP context.
pub const HUB_ROUTING_REQUIRED: &str =
    "This server only accepts requests routed through the Veoveo hub.";

/// The Hub's ML-DSA-87 signing key. Its `kid` is the RFC 7638 thumbprint of its
/// public half.
#[derive(Clone)]
pub struct HubInternalSigningKey {
    key: Arc<SigningKey>,
    public_key: ServerPublicKey,
}

impl HubInternalSigningKey {
    /// Admit an ML-DSA-87 PKCS#8 private key.
    pub fn new(private_key_der: impl Into<Vec<u8>>) -> Result<Self, InternalTokenError> {
        let private_key_der = Zeroizing::new(private_key_der.into());
        if private_key_der.is_empty() {
            return Err(InternalTokenError::EmptyPrivateKey);
        }
        let key = SigningKey::from_pkcs8(&private_key_der)
            .map_err(|_| InternalTokenError::InvalidSigningKey)?;
        let public_key = ServerPublicKey::from_bytes(key.public_key())
            .map_err(|_| InternalTokenError::InvalidSigningKey)?;
        Ok(Self {
            key: Arc::new(key),
            public_key,
        })
    }

    pub fn key_id(&self) -> &str {
        self.key.key_id()
    }

    /// The verification key servers receive in `veoveo_access_tokens`.
    pub fn verification_key(&self) -> MlDsa87Jwk {
        MlDsa87Jwk::new(self.public_key.clone())
    }
}

impl PartialEq for HubInternalSigningKey {
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key
    }
}

impl Eq for HubInternalSigningKey {}

impl fmt::Debug for HubInternalSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubInternalSigningKey")
            .field("key_id", &self.key_id())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// The keys a server trusts for the Hub's tokens, by `kid`.
#[derive(Debug, Clone)]
pub struct HubInternalTrustBundle {
    keys: Arc<BTreeMap<String, VerifyingKey>>,
}

impl HubInternalTrustBundle {
    /// Trust every key of an RFC 9964 JWK Set, as `veoveo_access_tokens` carries it.
    pub fn from_key_set(keys: &MlDsa87JwkSet) -> Result<Self, InternalTokenError> {
        let mut trusted = BTreeMap::new();
        for jwk in keys.keys() {
            let key = VerifyingKey::new(jwk.key().as_bytes())
                .map_err(|_| InternalTokenError::UnsupportedTrustKey)?;
            trusted.insert(key.key_id().to_owned(), key);
        }
        if trusted.is_empty() {
            return Err(InternalTokenError::EmptyTrustBundle);
        }
        Ok(Self {
            keys: Arc::new(trusted),
        })
    }

    pub fn from_json(value: &str) -> Result<Self, InternalTokenError> {
        let keys = serde_json::from_str(value).map_err(InternalTokenError::TrustBundleJson)?;
        Self::from_key_set(&keys)
    }

    pub fn key_ids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HubInternalIdentity {
    pub issuer: TokenIssuer,
    pub profile: HubProfileId,
    pub server: ServerSlug,
    /// Exact admitted recipient deployment; does not change inherited execution selection.
    pub deployment: DeploymentId,
    /// The token's `aud`: the server's resource URL.
    #[schemars(with = "String")]
    pub audience: ResourceIndicator,
    /// The OAuth client the caller used to reach the Hub.
    pub client: OAuthClientId,
    pub actor: Principal,
    pub authority: InvocationAuthority,
    /// The permissions the caller holds in this server's namespace, as the Hub
    /// granted them for this request. The server checks them again.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub permissions: BTreeSet<PermissionName>,
    /// The caller's grant on the linked repository, when this server is a runner that
    /// serves one link of a linked repository: the caller's Lore actions on it, as a Lore
    /// token for it would carry them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepositoryGrant>,
    /// Required by consumers that admit renewable grants or recheck accepted work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_context: Option<HubRequestContext>,
    /// The registered server that made this call for the caller through the Hub,
    /// absent when the caller called directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_server: Option<ActingServer>,
    /// The acting server's Task the call came from, when that server called from one of
    /// its Tasks: the Task's identifier as the acting server issued it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_task: Option<OpaqueTaskId>,
    /// Earlier registered actors and constraints inherited by a nested request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_context: Option<DelegationContext>,
    pub jwt_id: JwtId,
    pub issued_at: DateTime<Utc>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl HubInternalIdentity {
    /// Whether the Hub granted `permission` for this request.
    pub fn grants(&self, permission: &PermissionName) -> bool {
        self.permissions.contains(permission)
    }

    /// The caller's grant on the linked repository this runner serves, absent for a
    /// server that serves no link.
    pub fn repository_grant(&self) -> Option<&RepositoryGrant> {
        self.repository.as_ref()
    }

    /// The server that called for the caller, when another server made this call.
    pub fn acting_server(&self) -> Option<&ServerSlug> {
        self.acting_server.as_ref().map(|acting| &acting.server)
    }

    /// The acting server's Task the call came from, when that server called from one of
    /// its Tasks.
    pub fn acting_task(&self) -> Option<&OpaqueTaskId> {
        self.acting_task.as_ref()
    }

    /// Originating Task constraint, which can belong to an earlier actor.
    pub fn delegating_task(&self) -> Option<DelegatingTask> {
        self.delegation_context
            .as_ref()
            .and_then(|context| context.task.clone())
            .or_else(|| {
                self.acting_server
                    .as_ref()
                    .zip(self.acting_task.as_ref())
                    .map(|(acting, task)| DelegatingTask {
                        server: acting.server.clone(),
                        deployment: acting.deployment,
                        task: task.clone(),
                    })
            })
    }
}

/// A registered server that calls another server through the Hub for its own
/// caller. `client` is the registration the server authenticated with; the forwarded
/// token names it as the prior actor of RFC 8693 §4.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActingServer {
    pub server: ServerSlug,
    pub deployment: DeploymentId,
    pub client: OAuthClientId,
}

#[derive(Clone, PartialEq, Eq)]
pub struct IssuedHubInternalToken {
    pub bearer_token: String,
    pub identity: HubInternalIdentity,
}

impl fmt::Debug for IssuedHubInternalToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedHubInternalToken")
            .field("bearer_token", &"<redacted>")
            .field("identity", &self.identity)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct HubInternalTokenIssuer {
    issuer: TokenIssuer,
    signing_key: HubInternalSigningKey,
}

impl HubInternalTokenIssuer {
    /// `issuer` is the Hub's HTTPS issuer URL, the value its RFC 8414 metadata
    /// announces.
    pub fn new(
        issuer: TokenIssuer,
        signing_key: HubInternalSigningKey,
    ) -> Result<Self, InternalTokenError> {
        issuer_url(&issuer).map_err(|_| InternalTokenError::InvalidIssuer)?;
        Ok(Self {
            issuer,
            signing_key,
        })
    }

    /// Issue the access token for one forwarded request. Every granted permission
    /// must belong to the audience server's namespace, and a request context must name
    /// the same OAuth client.
    pub fn issue(
        &self,
        request: ForwardedRequest,
    ) -> Result<IssuedHubInternalToken, InternalTokenError> {
        self.issue_with_repository(request, None)
    }

    /// [`Self::issue`] for a runner, the instance that serves one link of a linked
    /// repository: the token also carries the caller's grant on that repository as an
    /// RFC 9396 repository entry.
    pub fn issue_with_repository(
        &self,
        request: ForwardedRequest,
        repository: Option<RepositoryGrant>,
    ) -> Result<IssuedHubInternalToken, InternalTokenError> {
        if let Some(foreign) = request
            .permissions
            .iter()
            .find(|permission| !permission.is_owned_by(&request.server))
        {
            return Err(InternalTokenError::PermissionOutsideAudience(
                foreign.clone(),
            ));
        }
        let mut identity = self.create_identity(request)?;
        identity.repository = repository;
        let bearer_token = self.sign_forwarded(&AccessTokenClaims::from_identity(&identity))?;
        Ok(IssuedHubInternalToken {
            bearer_token,
            identity,
        })
    }

    /// Sign the exact claims assembled for one forwarded request.
    fn sign_forwarded(&self, claims: &AccessTokenClaims) -> Result<String, InternalTokenError> {
        self.sign(claims)
    }

    /// Sign claims as an RFC 9068 access token.
    fn sign(&self, claims: &impl Serialize) -> Result<String, InternalTokenError> {
        self.signing_key
            .key
            .sign(Some(ACCESS_TOKEN_TYPE), claims)
            .map_err(InternalTokenError::Jose)
    }

    fn create_identity(
        &self,
        request: ForwardedRequest,
    ) -> Result<HubInternalIdentity, InternalTokenError> {
        let ForwardedRequest {
            profile,
            server,
            deployment,
            audience,
            client,
            actor,
            authority,
            permissions,
            request_context,
            acting_server,
            acting_task,
            delegation_context,
            expires_at,
        } = request;
        // Only a call another server made comes from that server's Task.
        let expires_at = delegation_context
            .as_ref()
            .map_or(expires_at, |context| expires_at.min(context.expires_at));
        exchange::validate_delegation(
            acting_server.as_ref(),
            acting_task.as_ref(),
            delegation_context.as_ref(),
            expires_at,
        )?;
        let now = Utc::now();
        let expires_at = if let Some(context) = &request_context {
            context.validate_for(&actor, &authority)?;
            context.validate_app_owner(&server, acting_server.is_none())?;
            if context.access_token.oauth_client_id != client {
                return Err(InternalTokenError::InvalidRequestContext);
            }
            // A delegated call lives as long as the exchanged token that carried it,
            // which the Hub bounds by the subject token or the live Task.
            if acting_server.is_some() {
                expires_at
            } else {
                expires_at.min(context.access_token.expires_at)
            }
        } else {
            expires_at
        };
        if expires_at <= now {
            return Err(InternalTokenError::ExpiredDelegation);
        }
        Ok(HubInternalIdentity {
            issuer: self.issuer.clone(),
            profile,
            server,
            deployment,
            audience,
            client,
            actor,
            authority,
            permissions,
            repository: None,
            request_context,
            acting_server,
            acting_task,
            delegation_context,
            jwt_id: fresh_jwt_id()?,
            issued_at: now,
            not_before: now,
            expires_at,
        })
    }
}

/// What the Hub forwards for one admitted request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedRequest {
    pub profile: HubProfileId,
    /// The registered server that receives the request.
    pub server: ServerSlug,
    /// Exact admitted recipient deployment; does not change inherited execution selection.
    pub deployment: DeploymentId,
    /// The token's `aud`: that server's resource URL, its registered MCP endpoint.
    pub audience: ResourceIndicator,
    /// The OAuth client the caller used to reach the Hub.
    pub client: OAuthClientId,
    pub actor: Principal,
    pub authority: InvocationAuthority,
    /// The permissions the Hub granted in `server`'s namespace.
    pub permissions: BTreeSet<PermissionName>,
    pub request_context: Option<HubRequestContext>,
    /// The registered server that made the call for the caller, for a call that
    /// arrived with an exchanged token.
    pub acting_server: Option<ActingServer>,
    /// The acting server's Task the exchanged token was issued for, when its subject was
    /// one of that server's Tasks. It requires `acting_server`.
    pub acting_task: Option<OpaqueTaskId>,
    pub delegation_context: Option<DelegationContext>,
    pub expires_at: DateTime<Utc>,
}

/// One server a verifier admits tokens for, and the resource URL its tokens name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenAudience {
    pub server: ServerSlug,
    /// Exact admitted recipient deployment; does not change inherited execution selection.
    pub deployment: DeploymentId,
    pub resource: ResourceIndicator,
}

#[derive(Debug, Clone)]
pub struct HubInternalTokenVerifier {
    issuer: TokenIssuer,
    audience: TokenAudience,
    trust_bundle: HubInternalTrustBundle,
}

impl HubInternalTokenVerifier {
    /// Verify tokens addressed to one server, at its resource URL.
    pub fn new(
        issuer: TokenIssuer,
        audience: TokenAudience,
        trust_bundle: HubInternalTrustBundle,
    ) -> Self {
        Self {
            issuer,
            audience,
            trust_bundle,
        }
    }

    /// Verify the tokens a registration response's `veoveo_access_tokens` describes,
    /// addressed to `server`.
    pub fn from_access_tokens(
        trust: &AccessTokenTrust,
        server: ServerSlug,
    ) -> Result<Self, InternalTokenError> {
        Ok(Self::new(
            trust.issuer.clone(),
            TokenAudience {
                server,
                deployment: trust.deployment,
                resource: trust.resource.clone(),
            },
            HubInternalTrustBundle::from_key_set(&trust.jwks)?,
        ))
    }

    pub fn verify(&self, bearer_token: &str) -> Result<HubInternalIdentity, InternalTokenError> {
        let claims = self.decode_claims::<AccessTokenClaims>(bearer_token)?;
        self.identity_from_claims(claims)
    }

    /// The same issuer and audience with other keys.
    pub(crate) fn with_trust_bundle(&self, trust_bundle: HubInternalTrustBundle) -> Self {
        Self {
            issuer: self.issuer.clone(),
            audience: self.audience.clone(),
            trust_bundle,
        }
    }

    fn decode_claims<T: serde::de::DeserializeOwned>(
        &self,
        bearer_token: &str,
    ) -> Result<T, InternalTokenError> {
        decode_access_token(
            bearer_token,
            &self.issuer,
            self.audience.resource.as_str(),
            &self.trust_bundle,
        )
    }

    fn identity_from_claims(
        &self,
        claims: AccessTokenClaims,
    ) -> Result<HubInternalIdentity, InternalTokenError> {
        let bound = recipient::bind(
            recipient::Recipient {
                server: &self.audience.server,
                deployment: self.audience.deployment,
                resource: self.audience.resource.as_str(),
            },
            recipient::Recipient {
                server: &claims.invocation.server,
                deployment: claims.invocation.deployment,
                resource: claims.standard.aud.as_str(),
            },
        )
        .map_err(|mismatch| match mismatch {
            recipient::Mismatch::Audience => InternalTokenError::AudienceMismatch {
                expected: self.audience.server.clone(),
                actual: claims.invocation.server.clone(),
            },
            recipient::Mismatch::Deployment => InternalTokenError::DeploymentMismatch,
        })?;
        let server = bound.server.clone();
        let deployment = bound.deployment;
        let audience = self.audience.resource.clone();
        let invocation = claims.invocation;
        claims.standard.check_actor(&invocation.actor)?;
        // At most one permissions entry and one repository entry; an entry of another
        // type does not deserialize.
        let mut permissions = None;
        let mut repository = None;
        for detail in &claims.authorization_details {
            match detail {
                AuthorizationDetail::Permissions(detail) => {
                    if permissions.replace(detail).is_some() {
                        return Err(InternalTokenError::InconsistentClaims);
                    }
                }
                AuthorizationDetail::Repository(detail) => {
                    if repository.replace(detail.grant()).is_some() {
                        return Err(InternalTokenError::InconsistentClaims);
                    }
                }
            }
        }
        let permissions = match permissions {
            None => BTreeSet::new(),
            Some(detail) => {
                if let Some(foreign) = detail
                    .actions
                    .iter()
                    .find(|permission| !permission.is_owned_by(&server))
                {
                    return Err(InternalTokenError::PermissionOutsideAudience(
                        foreign.clone(),
                    ));
                }
                detail.actions.clone()
            }
        };
        let acting_server = match (
            claims.standard.act.act.as_ref(),
            invocation.acting_server,
            invocation.acting_deployment,
        ) {
            (None, None, None) => None,
            (Some(prior), Some(server), Some(deployment)) => Some(ActingServer {
                server,
                deployment,
                client: prior.sub.clone(),
            }),
            _ => return Err(InternalTokenError::InconsistentClaims),
        };
        exchange::validate_delegation(
            acting_server.as_ref(),
            invocation.acting_task.as_ref(),
            invocation.delegation_context.as_ref(),
            timestamp_to_datetime(claims.standard.exp, "exp")?,
        )?;
        if claims.standard.act.act
            != exchange::forwarded_actors(
                invocation.delegation_context.as_ref(),
                acting_server.as_ref(),
            )
        {
            return Err(InternalTokenError::InconsistentClaims);
        }
        if let Some(context) = &invocation.request_context {
            context.validate_for(&invocation.actor, &invocation.authority)?;
            context.validate_app_owner(&server, acting_server.is_none())?;
            if (acting_server.is_none()
                && claims.standard.exp > context.access_token.expires_at.timestamp())
                || context.access_token.oauth_client_id != claims.standard.client_id
            {
                return Err(InternalTokenError::InvalidRequestContext);
            }
        }
        Ok(HubInternalIdentity {
            issuer: claims.standard.iss,
            profile: invocation.profile,
            server,
            deployment,
            audience,
            client: claims.standard.client_id,
            actor: invocation.actor,
            authority: invocation.authority,
            permissions,
            repository,
            request_context: invocation.request_context,
            acting_server,
            acting_task: invocation.acting_task,
            delegation_context: invocation.delegation_context,
            jwt_id: claims.standard.jti,
            issued_at: timestamp_to_datetime(claims.standard.iat, "iat")?,
            not_before: timestamp_to_datetime(claims.standard.nbf, "nbf")?,
            expires_at: timestamp_to_datetime(claims.standard.exp, "exp")?,
        })
    }
}

/// Verify an RFC 9068 access token's header, signature and registered claims.
fn decode_access_token<T: serde::de::DeserializeOwned>(
    bearer_token: &str,
    issuer: &TokenIssuer,
    audience: &str,
    trust_bundle: &HubInternalTrustBundle,
) -> Result<T, InternalTokenError> {
    let jws = Jws::parse(bearer_token).map_err(InternalTokenError::Jose)?;
    let header = jws.header();
    // RFC 9068 §4: reject any type other than `at+jwt` or `application/at+jwt`.
    if !header.typ.as_deref().is_some_and(|typ| {
        typ.eq_ignore_ascii_case(ACCESS_TOKEN_TYPE)
            || typ.eq_ignore_ascii_case("application/at+jwt")
    }) {
        return Err(InternalTokenError::UnsupportedTokenType);
    }
    let key_id = header
        .kid
        .as_deref()
        .ok_or(InternalTokenError::MissingKeyId)?;
    let key = trust_bundle
        .keys
        .get(key_id)
        .ok_or_else(|| InternalTokenError::UnknownKeyId(key_id.to_owned()))?;
    let claims = jws.verify_claims(key).map_err(InternalTokenError::Jose)?;
    Validation {
        issuer: Some(issuer.as_str()),
        audience: Some(audience),
        required: &["exp", "iat", "iss", "aud", "sub", "nbf"],
        now: Some(Utc::now().timestamp()),
    }
    .check(&claims)
    .map_err(InternalTokenError::Jose)?;
    serde_json::from_value(serde_json::Value::Object(claims))
        .map_err(|_| InternalTokenError::Jose(JoseError::Claims))
}

/// A fresh `jti`: a UUIDv7.
fn fresh_jwt_id() -> Result<JwtId, InternalTokenError> {
    match JwtId::parse(uuid::Uuid::now_v7().to_string()) {
        Ok(id) => Ok(id),
        Err(error) => Err(InternalTokenError::Identifier(error)),
    }
}

/// RFC 9068 §2.2 claims of every token the Hub forwards. `iss` is the Hub's
/// issuer URL, `client_id` the OAuth client the caller used, and `act` (RFC 8693 §4.1)
/// names the Hub as the party acting for the caller, with the calling server as the
/// prior actor of a call between servers. `sub`, `groups`, `roles` and
/// `scope` restate the embedded actor for standard resource-server libraries; a
/// verifier rejects a token in which they disagree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StandardClaims {
    iss: TokenIssuer,
    sub: String,
    aud: String,
    client_id: OAuthClientId,
    exp: i64,
    nbf: i64,
    iat: i64,
    jti: JwtId,
    act: ActingParty,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    groups: BTreeSet<GroupId>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    roles: BTreeSet<RoleId>,
}

/// RFC 8693 `act`: the Hub, identified by its issuer URL. In a call between
/// servers its own nested `act` preserves the complete bounded registered actor chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActingParty {
    sub: TokenIssuer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    act: Option<PriorActor>,
}

/// RFC 8693 prior actor, recursively nested with newest actor outermost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PriorActor {
    sub: OAuthClientId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    act: Option<Box<PriorActor>>,
}

impl StandardClaims {
    #[allow(clippy::too_many_arguments)]
    fn new(
        issuer: &TokenIssuer,
        client: &OAuthClientId,
        actor: &Principal,
        audience: &str,
        acting_server: Option<&ActingServer>,
        delegation_context: Option<&DelegationContext>,
        jwt_id: &JwtId,
        issued_at: DateTime<Utc>,
        not_before: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            iss: issuer.clone(),
            sub: actor.id.as_str().to_owned(),
            aud: audience.to_owned(),
            client_id: client.clone(),
            exp: expires_at.timestamp(),
            nbf: not_before.timestamp(),
            iat: issued_at.timestamp(),
            jti: jwt_id.clone(),
            act: ActingParty {
                sub: issuer.clone(),
                act: exchange::forwarded_actors(delegation_context, acting_server),
            },
            scope: scope_claim(actor),
            groups: actor.groups.clone(),
            roles: actor.roles.clone(),
        }
    }

    fn check_actor(&self, actor: &Principal) -> Result<(), InternalTokenError> {
        if uuid::Uuid::parse_str(self.jti.as_str())
            .ok()
            .is_none_or(|jti| jti.get_version_num() != 7)
        {
            return Err(InternalTokenError::InvalidTokenId);
        }
        if PrincipalId::parse(self.sub.clone()).map_err(InternalTokenError::Identifier)? != actor.id
        {
            return Err(InternalTokenError::SubjectPrincipalMismatch);
        }
        if self.act.sub != self.iss
            || self.groups != actor.groups
            || self.roles != actor.roles
            || self.scope != scope_claim(actor)
        {
            return Err(InternalTokenError::InconsistentClaims);
        }
        Ok(())
    }
}

/// RFC 9068 `scope`: the actor's scopes, space-delimited, or absent when it has none.
fn scope_claim(actor: &Principal) -> Option<String> {
    if actor.scopes.is_empty() {
        return None;
    }
    let mut value = String::new();
    let mut first = true;
    for scope in &actor.scopes {
        if !first {
            value.push(' ');
        }
        first = false;
        value.push_str(scope.as_str());
    }
    Some(value)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AccessTokenClaims {
    #[serde(flatten)]
    standard: StandardClaims,
    /// RFC 9396: at most one [`PermissionsDetail`], absent when nothing is granted, and
    /// for a runner one [`RepositoryDetail`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    authorization_details: Vec<AuthorizationDetail>,
    #[serde(rename = "https://veoveo.ai/claims/invocation")]
    invocation: Invocation,
}

/// One RFC 9396 entry of a forwarded token, told apart by its `type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum AuthorizationDetail {
    Permissions(PermissionsDetail),
    Repository(RepositoryDetail),
}

/// The [`INVOCATION_CLAIM`]: who acts, under which authority and request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invocation {
    profile: HubProfileId,
    server: ServerSlug,
    deployment: DeploymentId,
    actor: Principal,
    authority: InvocationAuthority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_context: Option<HubRequestContext>,
    /// The calling server's slug, present exactly when `act` names a prior actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acting_server: Option<ServerSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acting_deployment: Option<DeploymentId>,
    /// The calling server's Task the call came from, only beside `acting_server`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acting_task: Option<OpaqueTaskId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegation_context: Option<DelegationContext>,
}

impl AccessTokenClaims {
    fn from_identity(identity: &HubInternalIdentity) -> Self {
        Self {
            standard: StandardClaims::new(
                &identity.issuer,
                &identity.client,
                &identity.actor,
                identity.audience.as_str(),
                identity.acting_server.as_ref(),
                identity.delegation_context.as_ref(),
                &identity.jwt_id,
                identity.issued_at,
                identity.not_before,
                identity.expires_at,
            ),
            authorization_details: (!identity.permissions.is_empty())
                .then(|| {
                    AuthorizationDetail::Permissions(PermissionsDetail::new(
                        identity.permissions.clone(),
                    ))
                })
                .into_iter()
                .chain(
                    identity
                        .repository
                        .clone()
                        .map(|grant| AuthorizationDetail::Repository(RepositoryDetail::new(grant))),
                )
                .collect(),
            invocation: Invocation {
                profile: identity.profile.clone(),
                server: identity.server.clone(),
                deployment: identity.deployment,
                actor: identity.actor.clone(),
                authority: identity.authority.clone(),
                request_context: identity.request_context.clone(),
                acting_server: identity
                    .acting_server
                    .as_ref()
                    .map(|acting| acting.server.clone()),
                acting_deployment: identity
                    .acting_server
                    .as_ref()
                    .map(|acting| acting.deployment),
                acting_task: identity.acting_task.clone(),
                delegation_context: identity.delegation_context.clone(),
            },
        }
    }
}

#[derive(Debug)]
pub enum InternalTokenError {
    DeploymentMismatch,
    EmptyPrivateKey,
    /// The signing key is not an ML-DSA-87 PKCS#8 document.
    InvalidSigningKey,
    /// The issuer is not an HTTPS URL without credentials, query or fragment.
    InvalidIssuer,
    /// The token's `jti` is not a UUIDv7.
    InvalidTokenId,
    EmptyTrustBundle,
    MissingKeyId,
    UnknownKeyId(String),
    UnsupportedTrustKey,
    /// The JOSE header `typ` is not `at+jwt` (RFC 9068 §4).
    UnsupportedTokenType,
    ExpiredDelegation,
    /// A token would carry more than eight registered server actors.
    DelegationDepthExceeded,
    AudienceMismatch {
        expected: ServerSlug,
        actual: ServerSlug,
    },
    SubjectPrincipalMismatch,
    /// Standard claims disagree with the embedded actor, `act` does not name the
    /// issuer, or the token carries more than one permissions detail.
    InconsistentClaims,
    /// A granted permission names another server's namespace.
    PermissionOutsideAudience(PermissionName),
    InvalidRequestContext,
    InvalidTimestamp {
        claim: &'static str,
        value: i64,
    },
    Identifier(IdentifierError),
    TrustBundleJson(serde_json::Error),
    /// The token is not an ML-DSA-87 JWS that verifies, or its registered claims fail.
    Jose(JoseError),
}

impl fmt::Display for InternalTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeploymentMismatch => f.write_str("internal token targets another deployment"),
            Self::EmptyPrivateKey => f.write_str("internal signing private key is empty"),
            Self::InvalidSigningKey => {
                f.write_str("internal signing key is not an ML-DSA-87 PKCS#8 document")
            }
            Self::InvalidIssuer => f.write_str("token issuer must be an https URL"),
            Self::InvalidTokenId => f.write_str("token jti must be a UUIDv7"),
            Self::EmptyTrustBundle => f.write_str("internal trust JWKS contains no keys"),
            Self::MissingKeyId => f.write_str("internal token or trust key is missing kid"),
            Self::UnknownKeyId(key_id) => {
                write!(f, "internal token references unknown kid `{key_id}`")
            }
            Self::UnsupportedTrustKey => {
                f.write_str("internal trust JWKS must contain ML-DSA-87 verification keys")
            }
            Self::UnsupportedTokenType => {
                f.write_str("forwarded token type must be at+jwt (RFC 9068)")
            }
            Self::ExpiredDelegation => {
                f.write_str("internal token expiration is not in the future")
            }
            Self::DelegationDepthExceeded => {
                f.write_str("delegation exceeds the maximum of eight registered server actors")
            }
            Self::AudienceMismatch { expected, actual } => write!(
                f,
                "internal token audience mismatch: expected `{expected}`, got `{actual}`"
            ),
            Self::PermissionOutsideAudience(permission) => write!(
                f,
                "internal token grants `{permission}` outside its audience server"
            ),
            Self::SubjectPrincipalMismatch => {
                f.write_str("internal token subject does not match embedded principal")
            }
            Self::InconsistentClaims => {
                f.write_str("internal token standard claims disagree with its invocation or grants")
            }
            Self::InvalidRequestContext => {
                f.write_str("internal token request context does not match its actor and authority")
            }
            Self::InvalidTimestamp { claim, value } => {
                write!(
                    f,
                    "internal token claim `{claim}` has invalid timestamp `{value}`"
                )
            }
            Self::Identifier(err) => write!(f, "invalid internal token identifier: {err}"),
            Self::TrustBundleJson(err) => write!(f, "invalid internal trust JWKS: {err}"),
            Self::Jose(err) => write!(f, "internal token validation failed: {err}"),
        }
    }
}

impl std::error::Error for InternalTokenError {}

fn timestamp_to_datetime(
    value: i64,
    claim: &'static str,
) -> Result<DateTime<Utc>, InternalTokenError> {
    DateTime::from_timestamp(value, 0).ok_or(InternalTokenError::InvalidTimestamp { claim, value })
}

#[cfg(test)]
pub(crate) mod tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use chrono::TimeDelta;

    use super::*;

    pub(crate) use crate::hosting::testing::{
        TEST_CLIENT, TEST_ISSUER, authority, principal, signing_key, trust_bundle,
    };

    pub(crate) fn deployment_id() -> DeploymentId {
        DeploymentId::parse("019a05cb-6c00-7000-8712-3456789abcde").unwrap()
    }

    /// The resource URL of test server `server`.
    pub(crate) fn resource(server: &str) -> ResourceIndicator {
        ResourceIndicator::parse(&format!("https://{server}.veoveo.test/mcp")).unwrap()
    }

    /// The test Hub's token issuer.
    pub(crate) fn issuer() -> HubInternalTokenIssuer {
        HubInternalTokenIssuer::new(TokenIssuer::parse(TEST_ISSUER).unwrap(), signing_key())
            .unwrap()
    }

    /// A verifier for tokens addressed to test server `server`.
    pub(crate) fn verifier(server: &str) -> HubInternalTokenVerifier {
        HubInternalTokenVerifier::new(
            TokenIssuer::parse(TEST_ISSUER).unwrap(),
            TokenAudience {
                deployment: deployment_id(),
                server: ServerSlug::parse(server).unwrap(),
                resource: resource(server),
            },
            trust_bundle(),
        )
    }

    /// A request from the test user through the test client, granting `permissions`.
    pub(crate) fn forwarded(server: &str, permissions: &[&str]) -> ForwardedRequest {
        ForwardedRequest {
            deployment: deployment_id(),
            profile: HubProfileId::parse("default").unwrap(),
            server: ServerSlug::parse(server).unwrap(),
            audience: resource(server),
            client: OAuthClientId::parse(TEST_CLIENT).unwrap(),
            actor: principal(),
            authority: authority(),
            permissions: permissions
                .iter()
                .map(|permission| PermissionName::parse(*permission).unwrap())
                .collect(),
            request_context: None,
            acting_server: None,
            acting_task: None,
            delegation_context: None,
            expires_at: Utc::now() + TimeDelta::minutes(5),
        }
    }

    #[test]
    fn scope_claim_is_absent_for_no_scopes_and_space_delimited_in_set_order() {
        let issuer = issuer();
        let verifier = verifier("recipient");
        for (scopes, expected) in [
            (vec![], None),
            (vec!["single"], Some("single")),
            (vec!["zulu", "alpha", "middle"], Some("alpha middle zulu")),
        ] {
            let mut request = forwarded("recipient", &[]);
            request.actor.scopes = scopes
                .into_iter()
                .map(|scope| veoveo_types::ScopeName::parse(scope).unwrap())
                .collect();
            let issued = issuer.issue(request).unwrap();
            let claims: serde_json::Value = verifier.decode_claims(&issued.bearer_token).unwrap();
            match expected {
                None => assert!(claims.get("scope").is_none()),
                Some(expected) => assert_eq!(claims["scope"], expected),
            }
            verifier.verify(&issued.bearer_token).unwrap();
        }
    }

    #[test]
    fn identities_carry_only_the_audience_servers_granted_permissions() {
        let issuer = issuer();
        let verifier = verifier("time");
        let read = PermissionName::parse("time.read").unwrap();
        let issued = issuer.issue(forwarded("time", &["time.read"])).unwrap();
        let identity = verifier.verify(&issued.bearer_token).unwrap();
        assert!(identity.grants(&read));
        assert!(!identity.grants(&PermissionName::parse("time.admin").unwrap()));
        assert_eq!(identity.client.as_str(), TEST_CLIENT);

        assert!(matches!(
            issuer.issue(forwarded("time", &["map.read"])),
            Err(InternalTokenError::PermissionOutsideAudience(_))
        ));

        // A correctly signed token that grants another server's permission is refused.
        let identity = issuer
            .create_identity(forwarded("time", &["map.read"]))
            .unwrap();
        let sign = |claims: &serde_json::Value| {
            signing_key()
                .key
                .sign(Some(ACCESS_TOKEN_TYPE), claims)
                .unwrap()
        };
        let forged = serde_json::to_value(AccessTokenClaims::from_identity(&identity)).unwrap();
        assert!(matches!(
            verifier.verify(&sign(&forged)),
            Err(InternalTokenError::PermissionOutsideAudience(_))
        ));

        // The grant travels as one RFC 9396 detail; a second detail is refused.
        let granted: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(issued.bearer_token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            granted["authorization_details"],
            serde_json::json!([{
                "type": crate::registration::PERMISSIONS_DETAIL_TYPE,
                "actions": ["time.read"]
            }])
        );
        assert_eq!(granted["aud"], resource("time").as_str());
        assert_eq!(granted[INVOCATION_CLAIM]["server"], "time");
        assert_eq!(
            uuid::Uuid::parse_str(granted["jti"].as_str().unwrap())
                .unwrap()
                .get_version_num(),
            7
        );
        assert_eq!(granted["iss"], TEST_ISSUER);
        assert_eq!(granted["client_id"], TEST_CLIENT);
        assert_eq!(granted["act"], serde_json::json!({"sub": TEST_ISSUER}));
        assert!(granted[INVOCATION_CLAIM].is_object());
        let mut doubled = granted.clone();
        let detail = doubled["authorization_details"][0].clone();
        doubled["authorization_details"]
            .as_array_mut()
            .unwrap()
            .push(detail);
        assert!(matches!(
            verifier.verify(&sign(&doubled)),
            Err(InternalTokenError::InconsistentClaims)
        ));

        // RFC 8693: `act` names the issuing Hub, and a prior actor only with the
        // acting server it names.
        for act in [
            serde_json::json!({"sub": "https://other.example"}),
            serde_json::json!({"sub": TEST_ISSUER, "act": {"sub": "agent"}}),
            serde_json::json!({"sub": TEST_ISSUER, "client_id": "agent"}),
        ] {
            let mut acting = granted.clone();
            acting["act"] = act;
            assert!(verifier.verify(&sign(&acting)).is_err());
        }
        let mut unacted = granted.clone();
        unacted.as_object_mut().unwrap().remove("act");
        assert!(verifier.verify(&sign(&unacted)).is_err());

        // `jti` is a UUIDv7.
        let mut random = granted.clone();
        random["jti"] = serde_json::json!(uuid::Uuid::new_v4().to_string());
        assert!(matches!(
            verifier.verify(&sign(&random)),
            Err(InternalTokenError::InvalidTokenId)
        ));
        // The audience is the server's resource URL, not its slug.
        let mut slugged = granted.clone();
        slugged["aud"] = serde_json::json!("time");
        assert!(verifier.verify(&sign(&slugged)).is_err());
    }

    #[test]
    fn a_runners_token_carries_the_callers_grant_on_its_linked_repository() {
        use crate::registration::{
            REPOSITORY_DETAIL_TYPE, RepositoryAction, RepositoryGrant, RepositoryId,
        };
        let issuer = issuer();
        let verifier = verifier("time");
        let grant = RepositoryGrant {
            repository: RepositoryId::parse("0123456789abcdef0123456789abcdef").unwrap(),
            actions: ["write", "push-protected"]
                .into_iter()
                .map(|action| RepositoryAction::parse(action).unwrap())
                .collect(),
        };
        let issued = issuer
            .issue_with_repository(forwarded("time", &["time.read"]), Some(grant.clone()))
            .unwrap();
        let identity = verifier.verify(&issued.bearer_token).unwrap();
        assert_eq!(identity.repository_grant(), Some(&grant));
        assert!(identity.grants(&PermissionName::parse("time.read").unwrap()));
        assert!(
            identity
                .repository_grant()
                .unwrap()
                .allows(&RepositoryAction::parse("write").unwrap())
        );
        let claims: serde_json::Value = verifier.decode_claims(&issued.bearer_token).unwrap();
        assert_eq!(
            claims["authorization_details"],
            serde_json::json!([
                {"type": crate::registration::PERMISSIONS_DETAIL_TYPE, "actions": ["time.read"]},
                {"type": REPOSITORY_DETAIL_TYPE, "identifier": "0123456789abcdef0123456789abcdef",
                 "actions": ["push-protected", "write"]}
            ])
        );

        // A reader's grant is an empty set, and stands without permissions.
        let reader = RepositoryGrant {
            actions: BTreeSet::new(),
            ..grant.clone()
        };
        let issued = issuer
            .issue_with_repository(forwarded("time", &[]), Some(reader.clone()))
            .unwrap();
        let identity = verifier.verify(&issued.bearer_token).unwrap();
        assert_eq!(identity.repository_grant(), Some(&reader));
        assert!(identity.permissions.is_empty());
        // A server that serves no link gets none.
        let issued = issuer.issue(forwarded("time", &["time.read"])).unwrap();
        assert_eq!(
            verifier.verify(&issued.bearer_token).unwrap().repository,
            None
        );

        // A second repository entry, an entry of another type and a malformed repository
        // entry are refused.
        let identity = issuer
            .create_identity(forwarded("time", &["time.read"]))
            .map(|mut identity| {
                identity.repository = Some(grant.clone());
                identity
            })
            .unwrap();
        let sign = |claims: &serde_json::Value| {
            signing_key()
                .key
                .sign(Some(ACCESS_TOKEN_TYPE), claims)
                .unwrap()
        };
        let claims = serde_json::to_value(AccessTokenClaims::from_identity(&identity)).unwrap();
        assert!(verifier.verify(&sign(&claims)).is_ok());
        let repository = claims["authorization_details"][1].clone();
        for (case, details) in [
            (
                "two repository entries",
                serde_json::json!([claims["authorization_details"][0], repository, repository]),
            ),
            (
                "another type",
                serde_json::json!([{"type": "https://example.test/other", "actions": []}]),
            ),
            (
                "a repository entry without its identifier",
                serde_json::json!([{"type": REPOSITORY_DETAIL_TYPE, "actions": []}]),
            ),
            (
                "an identifier that is no repository ID",
                serde_json::json!([{"type": REPOSITORY_DETAIL_TYPE, "identifier": "team-a",
                    "actions": []}]),
            ),
            (
                "an extra member",
                serde_json::json!([{"type": REPOSITORY_DETAIL_TYPE,
                    "identifier": "0123456789abcdef0123456789abcdef", "actions": [],
                    "locations": []}]),
            ),
        ] {
            let mut forged = claims.clone();
            forged["authorization_details"] = details;
            assert!(verifier.verify(&sign(&forged)).is_err(), "{case}");
        }
    }

    #[test]
    fn delegated_calls_name_the_acting_server_as_the_prior_actor() {
        let acting = ActingServer {
            deployment: DeploymentId::parse("019a5b30-0000-7000-8000-00000000bcde").unwrap(),
            server: ServerSlug::parse("media").unwrap(),
            client: OAuthClientId::parse("media-0123456789abcd").unwrap(),
        };
        let mut request = forwarded("time", &["time.read"]);
        request.acting_server = Some(acting.clone());
        let issued = issuer().issue(request).unwrap();
        let identity = verifier("time").verify(&issued.bearer_token).unwrap();
        assert_eq!(identity.acting_server.as_ref(), Some(&acting));
        assert_eq!(
            identity.acting_server().map(ServerSlug::as_str),
            Some("media")
        );
        // The caller stays the caller: the subject and client are the original ones.
        assert_eq!(identity.client.as_str(), TEST_CLIENT);
        assert_eq!(identity.actor.id, principal().id);

        let claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(issued.bearer_token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            claims["act"],
            serde_json::json!({"sub": TEST_ISSUER, "act": {"sub": "media-0123456789abcd"}})
        );
        assert_eq!(claims[INVOCATION_CLAIM]["acting_server"], "media");

        let sign = |claims: &serde_json::Value| {
            signing_key()
                .key
                .sign(Some(ACCESS_TOKEN_TYPE), claims)
                .unwrap()
        };
        // The prior actor and the acting server travel together.
        let mut unnamed = claims.clone();
        unnamed[INVOCATION_CLAIM]
            .as_object_mut()
            .unwrap()
            .remove("acting_server");
        assert!(matches!(
            verifier("time").verify(&sign(&unnamed)),
            Err(InternalTokenError::InconsistentClaims)
        ));
        let mut unacted = claims.clone();
        unacted["act"] = serde_json::json!({"sub": TEST_ISSUER});
        assert!(matches!(
            verifier("time").verify(&sign(&unacted)),
            Err(InternalTokenError::InconsistentClaims)
        ));
        // One prior actor at most.
        let mut chained = claims;
        chained["act"]["act"]["act"] = serde_json::json!({"sub": "agent"});
        assert!(verifier("time").verify(&sign(&chained)).is_err());
    }

    #[test]
    fn delegated_calls_from_a_task_name_the_acting_task() {
        let acting = ActingServer {
            deployment: DeploymentId::parse("019a5b30-0000-7000-8000-00000000bcde").unwrap(),
            server: ServerSlug::parse("media").unwrap(),
            client: OAuthClientId::parse("media-0123456789abcd").unwrap(),
        };
        let task = OpaqueTaskId::parse("0199d4a1-7c00-7b3e-9f2a-6c1d2e3f4a5b").unwrap();
        let mut request = forwarded("time", &["time.read"]);
        request.acting_server = Some(acting.clone());
        request.acting_task = Some(task.clone());
        let issued = issuer().issue(request).unwrap();
        let identity = verifier("time").verify(&issued.bearer_token).unwrap();
        assert_eq!(identity.acting_task(), Some(&task));
        assert_eq!(identity.acting_task, issued.identity.acting_task);
        let claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(issued.bearer_token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims[INVOCATION_CLAIM]["acting_task"], task.as_str());

        // A Task without an acting server is no delegated call.
        let mut direct = forwarded("time", &["time.read"]);
        direct.acting_task = Some(task.clone());
        assert!(matches!(
            issuer().issue(direct),
            Err(InternalTokenError::InconsistentClaims)
        ));
        let mut orphaned = claims;
        orphaned["act"] = serde_json::json!({"sub": TEST_ISSUER});
        orphaned[INVOCATION_CLAIM]
            .as_object_mut()
            .unwrap()
            .remove("acting_server");
        let token = signing_key()
            .key
            .sign(Some(ACCESS_TOKEN_TYPE), &orphaned)
            .unwrap();
        assert!(matches!(
            verifier("time").verify(&token),
            Err(InternalTokenError::InconsistentClaims)
        ));
        // An undelegated call names no Task.
        let plain = issuer().issue(forwarded("time", &["time.read"])).unwrap();
        assert_eq!(
            verifier("time")
                .verify(&plain.bearer_token)
                .unwrap()
                .acting_task(),
            None
        );
    }

    #[test]
    fn trust_bundles_hold_only_ml_dsa_87_keys() {
        for other in [
            r#"{"keys":[{"kty":"oct","k":"c2VjcmV0","alg":"HS256","kid":"bad"}]}"#,
            r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","alg":"EdDSA","use":"sig","kid":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"}]}"#,
        ] {
            assert!(matches!(
                HubInternalTrustBundle::from_json(other),
                Err(InternalTokenError::TrustBundleJson(_))
            ));
        }
    }

    #[test]
    fn tokens_of_other_algorithms_are_refused() {
        let issued = issuer().issue(forwarded("media", &[])).unwrap();
        let (_, rest) = issued.bearer_token.split_once('.').unwrap();
        for alg in ["EdDSA", "ES256", "none"] {
            let header = URL_SAFE_NO_PAD.encode(
                serde_json::json!({"alg": alg, "typ": ACCESS_TOKEN_TYPE, "kid": signing_key().key_id()})
                    .to_string(),
            );
            assert!(matches!(
                verifier("media").verify(&format!("{header}.{rest}")),
                Err(InternalTokenError::Jose(JoseError::UnsupportedHeader))
            ));
        }
    }

    #[test]
    fn internal_token_round_trips_typed_identity() {
        let issued = issuer().issue(forwarded("media", &[])).unwrap();
        assert!(!format!("{issued:?}").contains(&issued.bearer_token));
        let verified = verifier("media").verify(&issued.bearer_token).unwrap();
        assert_eq!(verified.profile.as_str(), "default");
        assert_eq!(verified.server.as_str(), "media");
        assert_eq!(verified.audience, resource("media"));
        assert_eq!(verified.actor.id.as_str(), "https://idp.example.com#user-1");
    }

    #[test]
    fn issuers_are_https_urls() {
        for issuer in ["veoveo-internal", "http://hub.example"] {
            assert!(matches!(
                HubInternalTokenIssuer::new(TokenIssuer::parse(issuer).unwrap(), signing_key()),
                Err(InternalTokenError::InvalidIssuer)
            ));
        }
    }

    #[test]
    fn internal_token_rejects_wrong_server_audience() {
        let issued = issuer().issue(forwarded("media", &[])).unwrap();
        let err = verifier("simulation")
            .verify(&issued.bearer_token)
            .expect_err("wrong server audience should be rejected");
        assert!(matches!(
            err,
            InternalTokenError::Jose(JoseError::Claim("aud"))
        ));
        // The right resource URL with another server's name is refused too.
        let crossed = HubInternalTokenVerifier::new(
            TokenIssuer::parse(TEST_ISSUER).unwrap(),
            TokenAudience {
                deployment: deployment_id(),
                server: ServerSlug::parse("simulation").unwrap(),
                resource: resource("media"),
            },
            trust_bundle(),
        );
        assert!(matches!(
            crossed.verify(&issued.bearer_token),
            Err(InternalTokenError::AudienceMismatch { .. })
        ));
    }

    fn generated_key() -> HubInternalSigningKey {
        HubInternalSigningKey::new(SigningKey::generate().unwrap().1.to_vec()).unwrap()
    }

    #[test]
    fn internal_token_rejects_unknown_key_id() {
        let retired = generated_key();
        let issued =
            HubInternalTokenIssuer::new(TokenIssuer::parse(TEST_ISSUER).unwrap(), retired.clone())
                .unwrap()
                .issue(forwarded("media", &[]))
                .unwrap();
        let err = verifier("media")
            .verify(&issued.bearer_token)
            .expect_err("unknown kid should be rejected");
        assert!(matches!(err, InternalTokenError::UnknownKeyId(key) if key == retired.key_id()));
    }

    #[test]
    fn signing_keys_are_named_by_their_thumbprint() {
        let key = signing_key();
        assert_eq!(key.key_id(), key.verification_key().kid().as_str());
        let rotation = MlDsa87JwkSet::new(vec![
            key.verification_key(),
            generated_key().verification_key(),
        ])
        .unwrap();
        let bundle = HubInternalTrustBundle::from_key_set(&rotation).unwrap();
        assert_eq!(bundle.key_ids().count(), 2);
        assert!(bundle.key_ids().any(|kid| kid == key.key_id()));
        // A trust key named by anything but its thumbprint is refused.
        let public = key.verification_key().key().public();
        assert!(matches!(
            HubInternalTrustBundle::from_json(&format!(
                r#"{{"keys":[{{"kty":"AKP","pub":"{public}","alg":"ML-DSA-87","use":"sig","kid":"key-1"}}]}}"#
            )),
            Err(InternalTokenError::TrustBundleJson(_))
        ));
    }

    #[test]
    fn registration_key_sets_become_trust_bundles() {
        let trust = AccessTokenTrust {
            deployment: deployment_id(),
            issuer: TokenIssuer::parse(TEST_ISSUER).unwrap(),
            jwks: MlDsa87JwkSet::new(vec![signing_key().verification_key()]).unwrap(),
            resource: resource("time"),
        };
        let issued = issuer().issue(forwarded("time", &[])).unwrap();
        HubInternalTokenVerifier::from_access_tokens(&trust, ServerSlug::parse("time").unwrap())
            .unwrap()
            .verify(&issued.bearer_token)
            .unwrap();
    }

    #[test]
    fn trust_bundle_rejects_malformed_public_key() {
        assert!(matches!(
            HubInternalTrustBundle::from_json(
                r#"{"keys":[{"kty":"AKP","pub":"eA","alg":"ML-DSA-87","use":"sig","kid":"key-1"}]}"#
            ),
            Err(InternalTokenError::TrustBundleJson(_))
        ));
    }
}
