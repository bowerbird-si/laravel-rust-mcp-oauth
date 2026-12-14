//! Laravel package registration and hooks for the OAuth flow.

use std::{future::Future, marker::PhantomData, sync::Arc};

use laravel::auth::UserProvider;
use laravel::config::{Config, Env, Section};
use laravel::console::{Console, clap, command};
use laravel::container::{Container, Inject, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::{McpOAuthConfig, safe_prefix};
use crate::error::Error;
use crate::store::{Grant, Store};

laravel::db::migrations!(pub(crate) fn migrations = "database/migrations");

use crate::hooks::{Hook, Hooks, PersonalAccessToken, PersonalAccessTokens};
use crate::protocol::{known_clients::KnownClient, secret::Secret};
use crate::{
    clients::ClientRegistry,
    fetch::FakeDocuments,
    http::{PageSettings, UserDisplay},
};

/// Registers configuration, storage, commands and the daily prune schedule.
///
/// ```ignore
/// Application::configure().with_providers(|providers| {
///     providers.add(McpOAuthServiceProvider::<model::Users<User>>::new());
/// });
/// ```
pub struct McpOAuthServiceProvider<P: UserProvider> {
    provider: PhantomData<fn() -> P>,
    can_approve: Option<Hook<P::User, bool>>,
    can_use: Option<Hook<P::User, bool>>,
    register_url: Option<String>,
    on_grant: Option<Hook<Grant, ()>>,
    personal_access_tokens: Option<PersonalAccessTokens<P::User>>,
    known_clients: Vec<KnownClient>,
    documents: Option<FakeDocuments>,
    page: PageSettings<P::User>,
    integer_user_ids: bool,
}

impl<P: UserProvider> Default for McpOAuthServiceProvider<P> {
    fn default() -> Self {
        Self {
            provider: PhantomData,
            can_approve: None,
            can_use: None,
            register_url: None,
            on_grant: None,
            personal_access_tokens: None,
            known_clients: Vec::new(),
            documents: None,
            page: PageSettings {
                display_account: None,
                scope_labels: Default::default(),
                protected_names: Vec::new(),
            },
            integer_user_ids: false,
        }
    }
}

impl<P: UserProvider> McpOAuthServiceProvider<P> {
    /// Register the foundation with environment-derived defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the account eligibility check for approving a connection.
    #[must_use]
    pub fn can_approve<F, Fut>(mut self, check: F) -> Self
    where
        F: Fn(P::User) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<bool>> + Send + 'static,
    {
        self.can_approve = Some(Arc::new(move |user| Box::pin(check(user))));
        self
    }

    /// Set the account eligibility check for every protected request.
    #[must_use]
    pub fn can_use<F, Fut>(mut self, check: F) -> Self
    where
        F: Fn(P::User) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<bool>> + Send + 'static,
    {
        self.can_use = Some(Arc::new(move |user| Box::pin(check(user))));
        self
    }

    /// Set the registration link on the approval page.
    #[must_use]
    pub fn register_url(mut self, url: impl Into<String>) -> Self {
        self.register_url = Some(url.into());
        self
    }

    /// Set the hook to call after an approval commits.
    #[must_use]
    pub fn on_grant<F, Fut>(mut self, notify: F) -> Self
    where
        F: Fn(Grant) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<()>> + Send + 'static,
    {
        self.on_grant = Some(Arc::new(move |grant| Box::pin(notify(grant))));
        self
    }

    /// Accept application-managed personal access tokens on protected MCP routes.
    ///
    /// The prefix must be nonempty ASCII letters, digits, underscores or hyphens, and
    /// neither it nor the OAuth token prefix may start with the other. Invalid prefixes
    /// stop application boot. Matching credentials only go to this resolver.
    ///
    /// The resolver verifies the full token for this MCP resource and returns its current
    /// user and scopes. Return `Ok(None)` for unknown, expired or revoked tokens. Return
    /// an error if verification is unavailable. The package checks `can_use` and any
    /// route scopes after verification.
    ///
    /// ```ignore
    /// McpOAuthServiceProvider::<Users>::new()
    ///     .personal_access_tokens("pat_", |token| async move {
    ///         verify_mcp_token(token.expose()).await
    ///     });
    /// ```
    #[must_use]
    pub fn personal_access_tokens<F, Fut>(mut self, prefix: impl Into<String>, resolve: F) -> Self
    where
        F: Fn(Secret) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<PersonalAccessToken<P::User>>>> + Send + 'static,
    {
        self.personal_access_tokens = Some(PersonalAccessTokens {
            prefix: prefix.into(),
            resolve: Arc::new(move |token| Box::pin(resolve(token))),
        });
        self
    }

    /// Add a trusted client registration.
    #[must_use]
    pub fn known_client(mut self, client: KnownClient) -> Self {
        self.known_clients.push(client);
        self
    }

    /// Use a fake CIMD backend for this application.
    ///
    /// ```ignore
    /// let provider = McpOAuthServiceProvider::<Users>::new()
    ///     .with_documents(FakeDocuments::default());
    /// ```
    #[must_use]
    pub fn with_documents(mut self, documents: FakeDocuments) -> Self {
        self.documents = Some(documents);
        self
    }

    /// Supply the account name and email shown on the approval page.
    ///
    /// ```ignore
    /// provider.user_display(|user| UserDisplay { name: user.name.clone(), email: user.email.clone() });
    /// ```
    #[must_use]
    pub fn user_display(mut self, display: impl Fn(&P::User) -> UserDisplay + Send + Sync + 'static) -> Self {
        self.page.display_account = Some(Arc::new(display));
        self
    }

    /// Set the wording displayed for a scope on the approval page.
    #[must_use]
    pub fn scope_label(mut self, scope: impl Into<String>, label: impl Into<String>) -> Self {
        self.page.scope_labels.insert(scope.into(), label.into());
        self
    }

    /// Include an application-specific brand in lookalike detection.
    #[must_use]
    pub fn protect_name(mut self, name: impl Into<String>) -> Self {
        self.page.protected_names.push(name.into());
        self
    }

    /// Bind account IDs as signed integers in application-owned grant tables.
    #[must_use]
    pub fn with_integer_user_ids(mut self) -> Self {
        self.integer_user_ids = true;
        self
    }
}

impl<P: UserProvider> ServiceProvider for McpOAuthServiceProvider<P> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<McpOAuthConfig>();
        let migrate = config.migrations;
        let schedule = config.schedule_prune;
        let config = config.clone();
        let integers = self.integer_user_ids;
        let hooks = Hooks::<P::User> {
            can_approve: self.can_approve.clone(),
            can_use: self.can_use.clone(),
            on_grant: self.on_grant.clone(),
            resolve_personal_access_token: self
                .personal_access_tokens
                .as_ref()
                .map(|tokens| tokens.resolve.clone()),
            register_url: self.register_url.clone(),
        };
        app.singleton(move |_: Container| {
            let hooks = hooks.clone();
            async move { Ok(hooks) }
        });
        app.singleton(move |app: Container| async move {
            let store = Store::new(app.config().section::<McpOAuthConfig>()).map_err(framework_error)?;
            Ok(if integers {
                store.with_integer_user_ids()
            } else {
                store
            })
        });
        let personal_access_token_prefix = self
            .personal_access_tokens
            .as_ref()
            .map(|tokens| tokens.prefix.clone());
        app.singleton(move |_: Container| {
            let personal_access_token_prefix = personal_access_token_prefix.clone();
            async move {
                let mut guard = crate::guard::McpTokens::<P::User>::for_provider::<P>();
                guard.personal_access_token_prefix = personal_access_token_prefix;
                Ok(guard)
            }
        });
        {
            let known = self.known_clients.clone();
            let documents = self.documents.clone();
            app.singleton(move |app: Container| {
                let known = known.clone();
                let documents = documents.clone().or_else(|| {
                    matches!(app.config().app.env, laravel::config::app::Environment::Testing)
                        .then(FakeDocuments::default)
                });
                async move {
                    ClientRegistry::new(known, documents)
                        .map_err(|error| laravel::Error::msg(error.to_string()))
                }
            });
            let page = self.page.clone();
            app.singleton(move |_: Container| {
                let page = page.clone();
                async move { Ok(page) }
            });
            app.views()
                .namespace("mcp-oauth", laravel::embed!("resources/views"));
            crate::http::register::<P::User>(app, &config);
        }
        if migrate {
            app.migrations().add(migrations());
        }
        app.commands().add::<Prune>().add::<Clients>();
        if schedule {
            app.schedule().command("mcp-oauth:prune").daily();
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<McpOAuthConfig>();
        config.validate(&app.config().app).map_err(framework_error)?;
        if let Some(tokens) = &self.personal_access_tokens
            && (!safe_prefix(&tokens.prefix, b"_-")
                || tokens.prefix.starts_with(&config.token_prefix)
                || config.token_prefix.starts_with(&tokens.prefix))
        {
            return Err(laravel::Error::msg(
                "the personal access token prefix must use ASCII letters, digits, underscores or hyphens and be disjoint from MCP_OAUTH_TOKEN_PREFIX",
            ));
        }
        if self.integer_user_ids && config.migrations {
            return Err(laravel::Error::msg(
                "integer OAuth user IDs require application-owned migrations",
            ));
        }
        Ok(())
    }
}

fn framework_error(error: Error) -> laravel::Error {
    laravel::Error::msg(error.to_string())
}

#[derive(clap::Parser)]
#[command(name = "mcp-oauth:prune", about = "Remove expired OAuth records")]
struct Prune;

#[command]
impl Prune {
    async fn handle(
        self,
        store: Inject<Store>,
        config: Section<McpOAuthConfig>,
        console: &mut Console,
    ) -> laravel::Result<()> {
        let result = store
            .prune(laravel::now().timestamp(), config.retention_days)
            .await
            .map_err(framework_error)?;
        console.line(format!(
            "Removed {} pending requests, {} codes, {} tokens, {} grants, and {} clients.",
            result.pending, result.codes, result.tokens, result.grants, result.clients
        ));
        Ok(())
    }
}

#[derive(clap::Parser)]
#[command(name = "mcp-oauth:clients", about = "List OAuth client registrations")]
struct Clients;

#[command]
impl Clients {
    async fn handle(self, store: Inject<Store>, console: &mut Console) -> laravel::Result<()> {
        let entries = store.client_counts().await.map_err(framework_error)?;
        console.table(
            ["ID", "Name", "Family", "Registration", "Grants", "Last used"],
            entries.into_iter().map(|(client, count)| {
                [
                    console_text(&client.client_id),
                    console_text(&client.name.unwrap_or_default()),
                    console_text(&client.family),
                    console_text(&client.registration),
                    count.to_string(),
                    client
                        .last_used_at
                        .map(|timestamp| timestamp.to_string())
                        .unwrap_or_default(),
                ]
            }),
        );
        Ok(())
    }
}

fn console_text(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .collect()
}
