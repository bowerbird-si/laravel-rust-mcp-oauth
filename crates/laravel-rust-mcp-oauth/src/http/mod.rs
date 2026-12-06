//! OAuth authorization, approval, discovery and machine endpoints.

mod authorize;
mod machine;

pub(crate) use authorize::PageSettings;
pub use authorize::{AppDisplay, AppVerdict, ApprovalView, ScopeLine, UserDisplay};

use std::{collections::BTreeMap, time::Duration};

use jiff::{SignedDuration, Timestamp};
use laravel::{
    auth::{Authenticatable, Authenticate},
    axum::{body::to_bytes, extract::Request as RawRequest},
    config::Section,
    container::{Inject, Registrar},
    http::{Json, Redirect, Request, Response, StatusCode, header},
    rate_limit::{self, Limit},
};
use serde_json::Value;

use crate::{
    clients::ClientRegistry,
    config::McpOAuthConfig,
    protocol::{challenge, metadata::Urls, secret},
    store::{Digest, Store},
};

type Parameters = BTreeMap<String, String>;
type HttpResult<T> = Result<T, Failure>;
const FORM_TYPE: &str = "application/x-www-form-urlencoded";
const MAX_INPUT_BYTES: usize = 16 * 1024;
const RESOURCE_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";

pub(crate) fn register<U: Authenticatable>(app: &mut Registrar, config: &McpOAuthConfig) {
    let prefix = config.route_prefix.clone();
    let resource = config.resource_path.clone();
    let urls = Urls::new(&app.config().app.url, &resource, &prefix);
    let qualified_metadata_path = urls
        .resource_metadata
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| rest[at..].to_owned()))
        .unwrap_or_else(|| format!("{RESOURCE_METADATA_PATH}{resource}"));
    let browser_prefix = prefix.clone();
    let registration_enabled = config.dynamic_registration;
    app.routing().routes(move |route| {
        route.get(RESOURCE_METADATA_PATH, machine::protected_resource);
        route.get(&qualified_metadata_path, machine::protected_resource);
        let resource_path_metadata = format!("{RESOURCE_METADATA_PATH}{resource}");
        if qualified_metadata_path != resource_path_metadata {
            route.get(&resource_path_metadata, machine::protected_resource);
        }
        route.get(
            "/.well-known/oauth-authorization-server",
            machine::authorization_server,
        );
        if registration_enabled {
            route.post(&format!("{prefix}/register"), machine::register);
        }
        route.post(&format!("{prefix}/token"), machine::token);
        route.post(&format!("{prefix}/revoke"), machine::revoke);
    });
    app.routing().web(move |route| {
        let path = format!("{browser_prefix}/authorize");
        route.get(&path, authorize::authorize);
        route.get(&format!("{path}/{{pending}}"), authorize::show::<U>);
        route.post(&format!("{path}/{{pending}}"), authorize::decide::<U>);
        route
            .get(&format!("{path}/{{pending}}/continue"), authorize::resume)
            .middleware(Authenticate);
    });
}

fn urls(config: &McpOAuthConfig) -> Urls {
    Urls::new(
        &laravel::config().app.url,
        &config.resource_path,
        &config.route_prefix,
    )
}

fn now() -> Timestamp {
    laravel::now().timestamp()
}

fn expires(now: Timestamp, seconds: i64) -> Timestamp {
    now.saturating_add(SignedDuration::from_secs(seconds))
        .unwrap_or(Timestamp::MAX)
}

fn digest(secret: &str) -> HttpResult<Digest> {
    Digest::from_hex(secret::digest(secret)).map_err(Failure::from)
}

fn parameters(input: &[u8]) -> HttpResult<Parameters> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(Failure::request("The request parameters are too large."));
    }
    let mut parameters = Parameters::new();
    for (name, value) in url::form_urlencoded::parse(input) {
        if parameters.insert(name.into_owned(), value.into_owned()).is_some() {
            return Err(Failure::request("A parameter appeared more than once."));
        }
    }
    Ok(parameters)
}

fn argument<'a>(input: &'a Parameters, field: &str) -> Option<&'a str> {
    input.get(field).map(String::as_str)
}

async fn body(request: Request, media_type: &str) -> HttpResult<laravel::axum::body::Bytes> {
    let matches_type = request.header(header::CONTENT_TYPE).is_some_and(|content_type| {
        content_type
            .split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(media_type))
    });
    if !matches_type {
        return Err(Failure::request("The request has an unsupported content type."));
    }
    to_bytes(request.into_http().into_body(), MAX_INPUT_BYTES)
        .await
        .map_err(|_| Failure::request("The request body could not be read."))
}

async fn form(request: Request) -> HttpResult<Parameters> {
    parameters(&body(request, FORM_TYPE).await?)
}

async fn limit(action: &str, key: impl std::fmt::Display, maximum: u32, hourly: bool) -> HttpResult<()> {
    if maximum == 0 {
        return Err(Failure::limited(if hourly { 3600 } else { 60 }));
    }
    let limit = if hourly {
        Limit::per_hour(maximum)
    } else {
        Limit::per_minute(maximum)
    };
    let result = rate_limit::attempt(&format!("mcp-oauth:{action}:{key}"), limit).await?;
    if let Err(over) = result {
        let wait = Duration::from(over.retry_after());
        let seconds = wait.as_millis().div_ceil(1_000).clamp(1, u128::from(u32::MAX));
        return Err(Failure::limited(seconds as u32));
    }
    Ok(())
}

fn private(response: Response) -> Response {
    response.with_header(header::CACHE_CONTROL, "private, no-store")
}

fn redirect(path: String) -> Response {
    private(Response::new(Redirect::to(path).status(StatusCode::SEE_OTHER)))
}

fn json(body: Value, status: StatusCode) -> Response {
    Response::new(Json(body))
        .with_status(status)
        .with_header(header::CACHE_CONTROL, "no-store")
}

struct Failure {
    status: StatusCode,
    code: &'static str,
    description: &'static str,
    retry_after: Option<laravel::http::HeaderValue>,
}

impl Failure {
    fn new(status: StatusCode, code: &'static str, description: &'static str) -> Self {
        Self {
            status,
            code,
            description,
            retry_after: None,
        }
    }

    fn request(description: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", description)
    }

    fn client() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "The client is not registered.",
        )
    }

    fn grant() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "The credential is invalid or no longer available.",
        )
    }

    fn target() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "The resource does not match this server.",
        )
    }

    fn scope() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "The requested scope is invalid.",
        )
    }

    fn limited(seconds: u32) -> Self {
        let mut failure = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "Too many requests. Try again shortly.",
        );
        failure.retry_after = Some(seconds.into());
        failure
    }

    fn unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "The authorization service is temporarily unavailable.",
        )
    }

    fn json(self) -> Response {
        self.headers(json(
            challenge::error_body(self.code, self.description),
            self.status,
        ))
    }

    fn problem(self) -> Response {
        let view = laravel::view(
            "mcp-oauth::problem",
            challenge::error_body(self.code, self.description),
        );
        self.headers(private(Response::new(view.with_status(self.status))))
    }

    fn headers(&self, mut response: Response) -> Response {
        if let Some(value) = &self.retry_after {
            response.headers_mut().insert(header::RETRY_AFTER, value.clone());
        }
        response
    }
}

impl From<crate::error::Error> for Failure {
    fn from(_: crate::error::Error) -> Self {
        Self::unavailable()
    }
}

impl From<laravel::Error> for Failure {
    fn from(_: laravel::Error) -> Self {
        Self::unavailable()
    }
}
