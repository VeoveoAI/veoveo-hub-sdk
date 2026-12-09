//! The contract between a registering server and the Veoveo Hub, described
//! normatively in `DESIGN.md` beside this crate.
//!
//! A server registers as an OAuth 2.0 dynamic client (RFC 7591, RFC 7592) whose client
//! metadata carries its identity and authorization declaration, and advertises the same
//! declarations in MCP Discover as the `ai.veoveo/registration` and
//! `ai.veoveo/authorization` extensions. The Hub forwards the permissions it grants
//! as an RFC 9396 authorization details entry. Servers build every declaration from their
//! own typed vocabularies; the Hub checks them against the namespace pinned to the
//! server's key.
mod access;
pub mod authorization;
mod authorization_decision;
pub(crate) mod authorization_template;
pub mod declaration;
mod error;
pub mod grants;
pub mod jwk;
pub mod oauth;
pub mod surfaces;

#[cfg(feature = "server")]
pub mod assertion;
#[cfg(feature = "server")]
pub mod client;
#[cfg(feature = "server")]
pub mod mcp;
#[cfg(feature = "server")]
pub mod statement;

pub use access::{Access, Risk};
pub use authorization::{
    AuthorizationDeclaration, PermissionDeclaration, PermissionDefinition, RequirementTarget,
    Requirements, RouteAccess,
};
pub use declaration::{RegistrationDeclaration, ResourceIndicator, ServerEndpoint, ServerVersion};
pub use error::DeclarationError;
pub use grants::{
    PERMISSIONS_DETAIL_TYPE, PermissionsDetail, PermissionsDetailType, REPOSITORY_DETAIL_TYPE,
    RepositoryAction, RepositoryDetail, RepositoryDetailType, RepositoryGrant, RepositoryId,
};
pub use jwk::{
    JwkKeyId, ML_DSA_87_PUBLIC_KEY_LEN, MlDsa87Jwk, MlDsa87JwkSet, ServerKeySet, ServerPublicKey,
};
pub use oauth::{
    AccessTokenTrust, AppOrigin, AuthorizationServerMetadata, ClientInformation, ClientMetadata,
    ClientRegistrationRequest, ClientUpdateRequest, ContentOrigin, DatabaseGrant,
    DatabaseIdentifier, DatabaseUrl, GrantType, PublicBase, RegistrationAccessToken,
    RegistrationErrorCode, RegistrationErrorResponse, ResponseType, SoftwareStatement,
    StorageBinding, TokenEndpointAuthMethod, issuer_url,
};
pub use surfaces::{
    BodyLimit, ContentDeclaration, ContentLinkLabel, ContentLinkToken, FileExtension,
    MAX_PUBLIC_BODY_BYTES, MAX_PUBLIC_REQUESTS_PER_MINUTE, PublicRouteDeclaration,
    PublicRoutePrefix, RequestRate, SurfacesDeclaration, ViewerDeclaration,
};

/// MCP extension advertising [`RegistrationDeclaration`].
pub const REGISTRATION_EXTENSION_ID: &str = "ai.veoveo/registration";
/// MCP extension advertising [`AuthorizationDeclaration`].
pub const AUTHORIZATION_EXTENSION_ID: &str = "ai.veoveo/authorization";
