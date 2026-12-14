//! The application's hooks, as the provider registers them in the container.
//!
//! The provider builds one `Hooks<P::User>` from its builder methods and registers it as a singleton,
//! so the endpoints and the middleware resolve it with `Inject<Hooks<User>>`.

use std::{future::Future, pin::Pin, sync::Arc};

use crate::{protocol::secret::Secret, store::Grant};

/// A stored async hook.
pub(crate) type Hook<T, R> =
    Arc<dyn Fn(T) -> Pin<Box<dyn Future<Output = laravel::Result<R>> + Send>> + Send + Sync>;

/// A personal access token that an application has verified for this MCP resource.
///
/// ```
/// use laravel_rust_mcp_oauth::PersonalAccessToken;
///
/// let verified = PersonalAccessToken::new("token-record-42", "account-7", ["mcp"]);
/// ```
pub struct PersonalAccessToken<U> {
    pub(crate) id: String,
    pub(crate) user: U,
    pub(crate) scopes: Vec<String>,
}

impl<U> PersonalAccessToken<U> {
    /// Return the authenticated user, the token's stable non-secret ID and its scopes.
    ///
    /// Pass each case-sensitive OAuth scope token separately. An empty list grants no
    /// scopes. The guard removes duplicates and rejects malformed scope tokens.
    /// Use a record ID or other non-secret identifier, never the bearer credential.
    pub fn new(id: impl Into<String>, user: U, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            id: id.into(),
            user,
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }
}

pub(crate) type PersonalAccessTokenResolver<U> = Hook<Secret, Option<PersonalAccessToken<U>>>;

pub(crate) struct PersonalAccessTokens<U> {
    pub(crate) prefix: String,
    pub(crate) resolve: PersonalAccessTokenResolver<U>,
}

/// The hooks an application passed to `McpOAuthServiceProvider`.
pub struct Hooks<U> {
    pub(crate) can_approve: Option<Hook<U, bool>>,
    pub(crate) can_use: Option<Hook<U, bool>>,
    pub(crate) on_grant: Option<Hook<Grant, ()>>,
    pub(crate) resolve_personal_access_token: Option<PersonalAccessTokenResolver<U>>,
    pub(crate) register_url: Option<String>,
}

impl<U> Clone for Hooks<U> {
    fn clone(&self) -> Self {
        Self {
            can_approve: self.can_approve.clone(),
            can_use: self.can_use.clone(),
            on_grant: self.on_grant.clone(),
            resolve_personal_access_token: self.resolve_personal_access_token.clone(),
            register_url: self.register_url.clone(),
        }
    }
}

impl<U> Default for Hooks<U> {
    fn default() -> Self {
        Self {
            can_approve: None,
            can_use: None,
            on_grant: None,
            resolve_personal_access_token: None,
            register_url: None,
        }
    }
}

impl<U> Hooks<U> {
    /// Whether `user` may approve a connection. Everyone may when the app set no hook.
    pub async fn can_approve(&self, user: U) -> laravel::Result<bool> {
        match &self.can_approve {
            Some(hook) => hook(user).await,
            None => Ok(true),
        }
    }

    /// Whether `user`'s tokens work right now. Checked on every protected request.
    pub async fn can_use(&self, user: U) -> laravel::Result<bool> {
        match &self.can_use {
            Some(hook) => hook(user).await,
            None => Ok(true),
        }
    }

    /// Runs the app's `on_grant` hook after an approval.
    pub async fn granted(&self, grant: Grant) -> laravel::Result<()> {
        match &self.on_grant {
            Some(hook) => hook(grant).await,
            None => Ok(()),
        }
    }

    /// Where a guest creates an account, if the app has a register page.
    pub fn register_url(&self) -> Option<&str> {
        self.register_url.as_deref()
    }
}
