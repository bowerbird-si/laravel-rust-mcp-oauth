//! Quick start: register the provider and protect an MCP route.
//!
//! CI compiles this program. It needs a database and a signed-in user to do anything, so it builds the
//! application without serving it.

use laravel::Application;
use laravel::auth::{Authenticatable, RememberToken};
use laravel::hash::PasswordHash;
use laravel::http::Json;
use laravel::model::{self, model};
use laravel::time::Timestamp;
use laravel_rust_mcp_oauth::{McpAuthenticate, McpGrant, McpOAuthServiceProvider, McpUser};
use serde_json::{Value, json};

/// The application's user, as Laravel for Rust generates it.
#[model]
#[derive(Authenticatable)]
struct User {
    id: i64,
    name: String,
    email: String,
    email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    password: PasswordHash,
    #[serde(skip)]
    remember_token: Option<RememberToken>,
    created_at: Timestamp,
    updated_at: Timestamp,
}

/// A stand-in for your MCP server: it answers with who is connected.
async fn mcp(user: McpUser<User>, grant: McpGrant) -> Json<Value> {
    Json(json!({ "user": user.name, "app": grant.client_family() }))
}

fn main() {
    let _app = Application::configure()
        .with_providers(|providers| {
            providers.add(
                McpOAuthServiceProvider::<model::Users<User>>::new()
                    .can_use(|user: User| async move { Ok(user.email_verified_at.is_some()) }),
            );
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .middleware(McpAuthenticate::<User>::new().allow_guest_methods(["server/discover"]))
                    .group(|route| {
                        route.post("/mcp", mcp);
                    });
            });
        });
}
