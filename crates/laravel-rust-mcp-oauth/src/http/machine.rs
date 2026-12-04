use laravel::http::{StatusCode, header};
use serde_json::json;

use crate::{
    clients::valid_client_id,
    events::RevocationReason,
    protocol::{
        dcr, metadata, pkce, resource, scope,
        secret::{self, Secret, TokenKind},
    },
    store::{Client, ClientMetadata, CodeExchange, RefreshExchange, TokenPair},
};

use super::*;

pub(super) async fn protected_resource(config: Section<McpOAuthConfig>) -> Response {
    metadata_response(metadata::protected_resource(&urls(&config), &config.scopes))
}

pub(super) async fn authorization_server(config: Section<McpOAuthConfig>) -> Response {
    let mut document = metadata::authorization_server(
        &urls(&config),
        &config.scopes,
        config.dynamic_registration,
        config.client_metadata_documents,
    );
    // Keep the published document's field order, including the optional registration endpoint.
    if let Some(fields) = document.as_object_mut()
        && let Some(registration) = fields.shift_remove("registration_endpoint")
    {
        fields.shift_insert(3, "registration_endpoint".to_owned(), registration);
    }
    metadata_response(document)
}

fn metadata_response(data: Value) -> Response {
    Response::new(Json(data))
        .with_header(header::CACHE_CONTROL, "public, max-age=300")
        .with_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
}

pub(super) async fn register(
    config: Section<McpOAuthConfig>,
    store: Inject<Store>,
    raw: RawRequest,
) -> Response {
    register_client(&config, &store, Request::from_http(raw))
        .await
        .unwrap_or_else(Failure::json)
}

async fn register_client(config: &McpOAuthConfig, store: &Store, request: Request) -> HttpResult<Response> {
    limit("register", request.ip(), config.registrations_per_hour, true).await?;
    let payload = body(request, "application/json").await?;
    let registration = dcr::parse_registration(&payload)
        .map_err(|error| Failure::new(StatusCode::BAD_REQUEST, error.code(), error.description()))?;
    let id = secret::client_id(&config.client_id_prefix);
    let registration_data = ClientMetadata {
        family: "other".into(),
        client_id: id.clone(),
        name: registration.client_name.clone(),
        client_uri: registration.client_uri.clone(),
        logo_uri: registration.logo_uri.clone(),
        redirect_uris: registration.redirect_uris.clone(),
    };
    let now = now();
    store.insert_dcr_client(&registration_data, now).await?;
    Ok(json(
        registration.response(&id, now.as_second()),
        StatusCode::CREATED,
    ))
}

pub(super) async fn token(
    config: Section<McpOAuthConfig>,
    store: Inject<Store>,
    raw: RawRequest,
) -> Response {
    exchange(&config, &store, Request::from_http(raw))
        .await
        .unwrap_or_else(Failure::json)
}

async fn exchange(config: &McpOAuthConfig, store: &Store, request: Request) -> HttpResult<Response> {
    limit("token", request.ip(), config.tokens_per_minute, false).await?;
    let has_authorization = request.header(header::AUTHORIZATION).is_some();
    let input = form(request).await?;
    let id = argument(&input, "client_id").ok_or_else(Failure::client)?;
    if !valid_client_id(id)
        || has_authorization
        || input.contains_key("client_secret")
        || input.contains_key("client_assertion")
    {
        return Err(Failure::client());
    }
    let grant_type =
        argument(&input, "grant_type").ok_or_else(|| Failure::request("grant_type is required."))?;
    let pair = match grant_type {
        "authorization_code" => exchange_code(config, store, id, &input).await?,
        "refresh_token" => exchange_refresh(config, store, id, &input).await?,
        _ => {
            return Err(Failure::new(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "The grant type is not supported.",
            ));
        }
    };
    Ok(json(
        pair.response(config.access_token_ttl_seconds),
        StatusCode::OK,
    ))
}

async fn stored_client(store: &Store, id: &str) -> HttpResult<Option<Client>> {
    Ok(store
        .find_client(id)
        .await?
        .filter(|client| client.client_id == id))
}

async fn exchange_code(
    config: &McpOAuthConfig,
    store: &Store,
    client_id: &str,
    input: &Parameters,
) -> HttpResult<Issued> {
    let code = credential(input, "code")?;
    let verifier = argument(input, "code_verifier");
    if verifier.is_some_and(|verifier| verifier.len() > 128) {
        return Err(Failure::grant());
    }
    let redirect = argument(input, "redirect_uri");
    let requested = argument(input, "resource");
    let uri = urls(config).resource;
    let client = stored_client(store, client_id).await?;
    let now = now();

    let mut error = Failure::grant();
    let mut issued = None;
    let exchanged = store
        .exchange_code(&digest(code)?, now, |code, grant| {
            let Some(client) = client.as_ref() else {
                error = Failure::client();
                return None;
            };
            if grant.client_id != client.id
                || redirect != Some(code.authorization.redirect_uri.as_str())
                || !verifier.is_some_and(|value| pkce::verify(value, &code.authorization.code_challenge))
                || !scope::same_set(&code.authorization.scopes, &grant.scopes)
            {
                return None;
            }
            if resource::check(requested, &uri)
                .and_then(|()| resource::check(code.authorization.resource.as_deref(), &uri))
                .is_err()
            {
                error = Failure::target();
                return None;
            }
            let (pair, response) = issue(config, &grant.scopes, now, &mut error)?;
            issued = Some(response);
            Some(pair)
        })
        .await?;

    if matches!(exchanged, CodeExchange::Issued(_))
        && let Some(response) = issued
    {
        Ok(response)
    } else if client.is_none() {
        Err(Failure::client())
    } else {
        Err(error)
    }
}

async fn exchange_refresh(
    config: &McpOAuthConfig,
    store: &Store,
    client_id: &str,
    input: &Parameters,
) -> HttpResult<Issued> {
    let refresh = credential(input, "refresh_token")?;
    let client = stored_client(store, client_id)
        .await?
        .ok_or_else(Failure::client)?;
    let resource = urls(config).resource;
    crate::protocol::resource::check(argument(input, "resource"), &resource)
        .map_err(|_| Failure::target())?;
    let observed = store
        .find_refresh(&digest(refresh)?)
        .await?
        .ok_or_else(Failure::grant)?;
    let now = now();

    let mut error = Failure::grant();
    let mut issued = None;
    let exchanged = store
        .rotate_refresh(&observed, now, config.refresh_grace_seconds, |_, grant| {
            if grant.client_id != client.id {
                return None;
            }
            if let Some(requested) = argument(input, "scope").filter(|value| !value.is_empty()) {
                match scope::narrow(Some(requested), &grant.scopes) {
                    Ok(scopes) if scope::same_set(&scopes, &grant.scopes) => {}
                    Ok(_) => {
                        error = Failure::new(
                            StatusCode::BAD_REQUEST,
                            "invalid_scope",
                            "This server issues the grant's full scopes.",
                        );
                        return None;
                    }
                    Err(_) => {
                        error = Failure::scope();
                        return None;
                    }
                }
            }
            let (pair, response) = issue(config, &grant.scopes, now, &mut error)?;
            issued = Some(response);
            Some(pair)
        })
        .await?;

    if matches!(exchanged, RefreshExchange::Issued(_))
        && let Some(response) = issued
    {
        Ok(response)
    } else {
        Err(error)
    }
}

fn credential<'a>(input: &'a Parameters, field: &str) -> HttpResult<&'a str> {
    let value =
        argument(input, field).ok_or_else(|| Failure::request("A credential parameter is required."))?;
    if !secret::fits(value) {
        return Err(Failure::grant());
    }
    Ok(value)
}

struct Issued {
    access: Secret,
    refresh: Option<Secret>,
    scope: String,
}

impl Issued {
    fn response(&self, expires_in: u32) -> Value {
        let mut response = json!({
            "access_token": self.access.expose(), "token_type": "Bearer", "expires_in": expires_in, "scope": self.scope,
        });
        if let Some(refresh) = &self.refresh {
            response["refresh_token"] = json!(refresh.expose());
        }
        response
    }
}

fn issue(
    config: &McpOAuthConfig,
    scopes: &[String],
    now: Timestamp,
    error: &mut Failure,
) -> Option<(TokenPair, Issued)> {
    match new_pair(config, scopes, now) {
        Ok(issued) => Some(issued),
        Err(failure) => {
            *error = failure;
            None
        }
    }
}

fn new_pair(config: &McpOAuthConfig, scopes: &[String], now: Timestamp) -> HttpResult<(TokenPair, Issued)> {
    let access = secret::generate(&config.token_prefix, TokenKind::Access);
    let refresh = scopes
        .iter()
        .any(|scope| scope == "offline_access")
        .then(|| secret::generate(&config.token_prefix, TokenKind::Refresh));
    let pair = TokenPair {
        access_hash: digest(access.expose())?,
        access_expires_at: expires(now, config.access_token_ttl_seconds.into()),
        refresh: refresh
            .as_ref()
            .map(|value| {
                digest(value.expose())
                    .map(|hash| (hash, expires(now, i64::from(config.refresh_token_days) * 86400)))
            })
            .transpose()?,
    };
    Ok((
        pair,
        Issued {
            access,
            refresh,
            scope: scope::join(scopes),
        },
    ))
}

pub(super) async fn revoke(
    config: Section<McpOAuthConfig>,
    store: Inject<Store>,
    raw: RawRequest,
) -> Response {
    revoke_grant(&config, &store, Request::from_http(raw))
        .await
        .unwrap_or_else(Failure::json)
}

async fn revoke_grant(config: &McpOAuthConfig, store: &Store, request: Request) -> HttpResult<Response> {
    limit("revoke", request.ip(), config.tokens_per_minute, false).await?;
    let input = form(request).await?;
    let token = argument(&input, "token").ok_or_else(|| Failure::request("token is required."))?;
    if !secret::fits(token) {
        return Err(Failure::request("The token is empty or too long."));
    }
    let hash = digest(token)?;
    let token = match store.find_access(&hash).await? {
        Some(token) => Some(token),
        None => store.find_refresh(&hash).await?,
    };
    if let Some(token) = token {
        let owned = match argument(&input, "client_id") {
            Some(client_id) if valid_client_id(client_id) => match stored_client(store, client_id).await? {
                Some(client) => store
                    .find_active_grant(&token.grant_id)
                    .await?
                    .is_some_and(|grant| grant.client_id == client.id),
                None => false,
            },
            Some(_) => false,
            None => true,
        };
        if owned {
            store
                .revoke_token_grant(&token, RevocationReason::User, now())
                .await?;
        }
    }
    Ok(json(json!({}), StatusCode::OK))
}
