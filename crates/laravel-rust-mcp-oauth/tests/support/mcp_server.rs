//! Loopback HTTP application shared by client and wire conformance tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use laravel::{
    Application,
    auth::{Auth, Authenticatable, UserProvider},
    axum,
    hash::PasswordHash,
    http::{Json, Method, Request, Response, StatusCode},
    testing::MakesConsoleRequests,
};
use laravel_rust_mcp_oauth::{McpAuthenticate, McpOAuthServiceProvider, McpUser, fetch::FakeDocuments};
use reqwest::{Client, redirect::Policy};
use serde_json::{Value, json};
use tokio::{net::TcpListener, task::JoinHandle};

/// Client-supplied HTTPS identifier for the fixture metadata document.
pub(super) const CIMD: &str = "https://client.example/oauth/metadata.json";
/// The account authorized by the fixture browser.
pub(super) const USER_ID: &str = "jane";

/// A running loopback server and its browser client, with redirects disabled.
pub(super) struct McpServer {
    pub(super) origin: String,
    pub(super) browser: Client,
    task: JoinHandle<std::io::Result<()>>,
}

impl McpServer {
    /// Start a fresh SQLite-backed OAuth application on an ephemeral port.
    pub(super) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let documents = FakeDocuments::default();
        documents.insert(
            CIMD,
            Ok(json!({
                "client_id": CIMD,
                "client_name": "Example CLI",
                "token_endpoint_auth_method": "none",
                "application_type": "native",
                "redirect_uris": [format!("{origin}/callback")]
            })
            .to_string()
            .into_bytes()),
        );
        let app = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_env("APP_URL", &origin)
            .with_env("DATABASE_URL", "sqlite::memory:")
            .with_env("CACHE_STORE", "memory")
            .with_env("SESSION_DRIVER", "memory")
            .with_env("SESSION_SECURE_COOKIE", "false")
            .with_providers(|providers| {
                providers.add(McpOAuthServiceProvider::<Users>::new().with_documents(documents));
            })
            .with_services(|app| {
                app.instance(Users);
            })
            .with_auth(|auth, _| {
                auth.session::<Users>().discover(env!("CARGO_CRATE_NAME"));
            })
            .with_routing(|routes, _| {
                routes.web(|route| {
                    route.get("/test/sign-in", sign_in);
                });
                routes.routes(|route| {
                    route
                        .any("/mcp", mcp)
                        .middleware(McpAuthenticate::<User>::new().require_scopes(["mcp"]));
                });
            })
            .create();
        app.boot().await.unwrap();
        app.command("migrate").await.assert_successful();
        let router = app.into_router();
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
        });
        let browser = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .redirect(Policy::none())
            .cookie_store(true)
            .build()
            .unwrap();
        Self {
            origin,
            browser,
            task,
        }
    }

    /// Build a test request URL from an origin-relative path.
    pub(super) fn url(&self, path: &str) -> String {
        assert!(path.starts_with('/') && !path.starts_with("//"));
        format!("{}{path}", self.origin)
    }
}

impl Drop for McpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct User;

impl Authenticatable for User {
    type Id = String;

    fn auth_id(&self) -> String {
        USER_ID.to_owned()
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

struct Users;

impl UserProvider for Users {
    type User = User;

    async fn find(&self, id: &String) -> laravel::Result<Option<User>> {
        Ok((id == USER_ID).then_some(User))
    }

    async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> {
        Ok(None)
    }

    async fn update_password(&self, _: &User, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

#[laravel::auth::page(login)]
async fn sign_in(auth: Auth<User>) -> laravel::Result<StatusCode> {
    auth.login(&User).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn mcp(McpUser(user): McpUser<User>, request: Request) -> Response {
    if request.method() != Method::POST {
        return Response::new(StatusCode::METHOD_NOT_ALLOWED).with_header("allow", "POST");
    }
    let body: Value = serde_json::from_slice(request.content().unwrap()).unwrap();
    let result = match body["method"].as_str() {
        Some("initialize") => json!({
            "protocolVersion": body["params"]["protocolVersion"],
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "Test MCP", "version": "0.1.0" }
        }),
        Some("notifications/initialized") => return Response::new(StatusCode::ACCEPTED),
        Some("ping") => json!({}),
        Some("tools/list") => json!({ "tools": [{
            "name": "whoami", "description": "Return the grant's user ID.", "inputSchema": { "type": "object" }
        }]}),
        Some("tools/call") if body["params"]["name"] == "whoami" => json!({
            "content": [{ "type": "text", "text": user.auth_id() }],
            "structuredContent": { "user": user.auth_id() }
        }),
        _ => {
            return Response::new(Json(json!({
                "jsonrpc": "2.0", "id": body["id"], "error": { "code": -32601, "message": "Method not found" }
            })));
        }
    };
    Response::new(Json(
        json!({ "jsonrpc": "2.0", "id": body["id"], "result": result }),
    ))
}
