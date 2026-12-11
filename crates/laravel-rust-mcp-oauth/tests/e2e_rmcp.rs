//! Real OAuth and Streamable HTTP exchanges with the official Rust MCP SDK.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/mcp_server.rs"]
mod mcp_server;

use std::time::Duration;

use mcp_server::{CIMD, McpServer, USER_ID};
use reqwest::{Client, Response, StatusCode, header, redirect::Policy};
use rmcp::{
    ServiceExt,
    model::CallToolRequestParams,
    transport::{
        StreamableHttpClientTransport,
        auth::{
            AuthClient, AuthorizationManager, AuthorizationMetadataSource, AuthorizationRequest,
            AuthorizationSession,
        },
        streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::json;
use url::Url;

#[tokio::test]
async fn the_rust_sdk_connects_with_dynamic_registration() {
    exchange_with_sdk(None).await;
}

#[tokio::test]
async fn the_rust_sdk_connects_with_a_client_metadata_document() {
    exchange_with_sdk(Some(CIMD)).await;
}

async fn exchange_with_sdk(metadata_url: Option<&str>) {
    let server = McpServer::start().await;
    let resource = server.url("/mcp");
    let redirect = server.url("/callback");
    let http = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
    let unauthenticated = http
        .post(&resource)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .json(&ping)
        .send()
        .await
        .unwrap();
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let challenge = unauthenticated.headers()[header::WWW_AUTHENTICATE]
        .to_str()
        .unwrap();
    let mut manager = AuthorizationManager::new(&resource).await.unwrap();
    let discovered = manager
        .resolve_metadata_from_challenge(Some(challenge))
        .await
        .unwrap();
    assert_eq!(
        discovered.source,
        AuthorizationMetadataSource::ProtectedResourceMetadata
    );
    assert_eq!(
        discovered.metadata.issuer.as_deref(),
        Some(server.origin.as_str())
    );
    manager.set_metadata(discovered.metadata);

    let mut request = AuthorizationRequest::new(&redirect)
        .with_client_name("Example CLI")
        .with_application_type("native")
        .with_scopes(["mcp", "offline_access"]);
    if let Some(metadata_url) = metadata_url {
        request = request.with_client_metadata_url(metadata_url);
    }
    let session = AuthorizationSession::new(manager, request)
        .await
        .unwrap_or_else(|(_, error)| panic!("SDK authorization setup failed: {error}"));

    let authorize_url = Url::parse(session.get_authorization_url()).unwrap();
    let client_id = authorize_url
        .query_pairs()
        .find(|(name, _)| name == "client_id")
        .unwrap()
        .1;
    if let Some(metadata_url) = metadata_url {
        assert_eq!(client_id, metadata_url);
    } else {
        assert!(client_id.starts_with("mcp_c_"));
    }
    let callback = approve_in_browser(&server, authorize_url.as_str()).await;
    let callback_url = Url::parse(&callback).unwrap();
    assert_eq!(callback_url.path(), "/callback");
    assert!(
        callback_url
            .query_pairs()
            .any(|(name, value)| name == "iss" && value == server.origin)
    );
    session
        .handle_callback_url(&callback)
        .await
        .expect("SDK code exchange");

    let client = AuthClient::new(http.clone(), session.auth_manager);
    let initial_token = client.get_access_token().await.unwrap();
    let transport = StreamableHttpClientTransport::with_client(
        client.clone(),
        StreamableHttpClientTransportConfig::with_uri(resource.clone()),
    );
    let mcp = ().serve(transport).await.expect("SDK initialization");
    let tools = mcp.list_all_tools().await.unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "whoami");

    let params = CallToolRequestParams::new("whoami");
    let before_refresh = mcp.call_tool(params.clone()).await.unwrap();
    assert_eq!(
        before_refresh.structured_content,
        Some(json!({ "user": USER_ID }))
    );
    client
        .auth_manager
        .lock()
        .await
        .refresh_token()
        .await
        .expect("SDK refresh");
    let rotated_token = client.get_access_token().await.unwrap();
    assert!(
        rotated_token != initial_token,
        "refresh must issue a new access token"
    );
    let after_refresh = mcp.call_tool(params).await.unwrap();
    assert_eq!(after_refresh.structured_content, Some(json!({ "user": USER_ID })));
    mcp.cancel().await.unwrap();

    // The SDK exposes refresh but has no RFC 7009 revocation helper.
    let revoked = http
        .post(server.url("/oauth/revoke"))
        .form(&[
            ("client_id", client_id.as_ref()),
            ("token", &rotated_token),
            ("token_type_hint", "access_token"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::OK);

    let rejected = http
        .post(&resource)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .bearer_auth(rotated_token)
        .json(&ping)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert!(
        rejected.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains(r#"error="invalid_token""#)
    );
}

async fn approve_in_browser(server: &McpServer, authorize_url: &str) -> String {
    let signed_in = server
        .browser
        .get(server.url("/test/sign-in"))
        .send()
        .await
        .unwrap();
    assert_eq!(signed_in.status(), StatusCode::NO_CONTENT);
    assert!(signed_in.headers().contains_key(header::SET_COOKIE));
    let pending = server.browser.get(authorize_url).send().await.unwrap();
    let approval_url = redirect_location(&pending);
    let approval = server.browser.get(&approval_url).send().await.unwrap();
    assert_eq!(approval.status(), StatusCode::OK);
    let html = approval.text().await.unwrap();
    assert!(
        html.contains(r#"name="decision" value="approve""#),
        "signed-in account cannot approve"
    );
    let csrf = html
        .split_once(r#"name="_token" value=""#)
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    assert!(!csrf.is_empty());

    let without_csrf = server
        .browser
        .post(&approval_url)
        .form(&[("decision", "approve")])
        .send()
        .await
        .unwrap();
    assert_eq!(without_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(without_csrf.headers()["x-csrf-error"], "token-mismatch");

    let approved = server
        .browser
        .post(&approval_url)
        .form(&[("decision", "approve"), ("_token", csrf)])
        .send()
        .await
        .unwrap();
    redirect_location(&approved)
}

fn redirect_location(response: &Response) -> String {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    response
        .url()
        .join(response.headers()[header::LOCATION].to_str().unwrap())
        .unwrap()
        .into()
}
