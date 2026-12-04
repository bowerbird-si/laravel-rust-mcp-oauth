//! Replay portable OAuth wire cases against the loopback MCP application.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/mcp_server.rs"]
mod mcp_server;

use std::{collections::BTreeMap, fs, path::Path};

use mcp_server::McpServer;
use reqwest::{Method, header::LOCATION};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    name: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    name: String,
    request: Request,
    expect: ExpectedResponse,
    #[serde(default)]
    capture: BTreeMap<String, Capture>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    method: String,
    path: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    query: BTreeMap<String, String>,
    body: Option<Body>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Body {
    Json(Value),
    Form(BTreeMap<String, String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedResponse {
    status: u16,
    #[serde(default)]
    headers: BTreeMap<String, Check>,
    #[serde(default)]
    json: BTreeMap<String, Check>,
    #[serde(default)]
    location_query: BTreeMap<String, Check>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Check {
    Equals(Value),
    Contains(String),
    Absent(bool),
    Type(JsonType),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum JsonType {
    Number,
    String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Capture {
    Json(String),
    LocationPath,
    LocationQuery(String),
    BodyBetween([String; 2]),
}

type Variables = BTreeMap<String, String>;

#[tokio::test]
async fn real_client_wire_vectors() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/conformance");
    let mut files: Vec<_> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    assert!(!files.is_empty());
    files.sort();
    for file in files {
        let vector: Vector = serde_json::from_slice(&fs::read(&file).unwrap())
            .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
        let server = McpServer::start().await;
        let mut variables = Variables::from([("origin".to_owned(), server.origin.clone())]);
        assert!(!vector.steps.is_empty(), "{} has no steps", vector.name);
        for step in vector.steps {
            let context = format!("{} / {}", vector.name, step.name);
            replay(&server, step, &mut variables, &context).await;
        }
    }
}

async fn replay(server: &McpServer, step: Step, vars: &mut Variables, context: &str) {
    let mut request = server.browser.request(
        step.request.method.parse::<Method>().unwrap(),
        server.url(&substitute(&step.request.path, vars)),
    );
    for (name, value) in render_fields(step.request.headers, vars) {
        request = request.header(name, value);
    }
    request = request.query(&render_fields(step.request.query, vars));
    request = match step.request.body {
        Some(Body::Json(mut json)) => {
            render_json(&mut json, vars);
            request.json(&json)
        }
        Some(Body::Form(fields)) => request.form(&render_fields(fields, vars)),
        None => request,
    };
    let response = request
        .send()
        .await
        .unwrap_or_else(|error| panic!("{context}: HTTP request failed: {}", error.without_url()));
    assert_eq!(response.status().as_u16(), step.expect.status, "{context}");
    for (name, check) in step.expect.headers {
        let actual = response
            .headers()
            .get(&name)
            .map(|value| Value::String(value.to_str().unwrap().to_owned()));
        check.verify(actual.as_ref(), vars, &format!("{context}: header {name}"));
    }

    let location = response
        .headers()
        .get(LOCATION)
        .map(|value| response.url().join(value.to_str().unwrap()).unwrap());
    let location_query = location
        .as_ref()
        .map(|location| {
            let mut query = BTreeMap::new();
            for (key, value) in location.query_pairs().into_owned() {
                assert!(
                    query.insert(key, Value::String(value)).is_none(),
                    "{context}: duplicate callback parameter"
                );
            }
            query
        })
        .unwrap_or_default();
    for (name, check) in step.expect.location_query {
        check.verify(
            location_query.get(&name),
            vars,
            &format!("{context}: redirect parameter {name}"),
        );
    }

    let body = response.text().await.unwrap();
    let needs_json =
        !step.expect.json.is_empty() || step.capture.values().any(|item| matches!(item, Capture::Json(_)));
    let json: Value = if needs_json {
        serde_json::from_str(&body)
            .unwrap_or_else(|error| panic!("{context}: invalid JSON response: {error}"))
    } else {
        Value::Null
    };
    for (pointer, check) in step.expect.json {
        check.verify(
            json.pointer(&pointer),
            vars,
            &format!("{context}: JSON pointer {pointer}"),
        );
    }

    for (name, source) in step.capture {
        let value = match source {
            Capture::Json(pointer) => json.pointer(&pointer).and_then(Value::as_str),
            Capture::LocationPath => location.as_ref().map(|url| url.path()),
            Capture::LocationQuery(key) => location_query.get(&key).and_then(Value::as_str),
            Capture::BodyBetween([start, end]) => body
                .split_once(&start)
                .and_then(|(_, tail)| tail.split_once(&end))
                .map(|(value, _)| value),
        }
        .unwrap_or_else(|| panic!("{context}: missing capture {name}"));
        assert!(!value.is_empty(), "{context}: empty capture {name}");
        assert!(
            vars.insert(name, value.to_owned()).is_none(),
            "{context}: repeated variable name"
        );
    }
}

impl Check {
    fn verify(self, actual: Option<&Value>, vars: &Variables, context: &str) {
        let matches = match self {
            Self::Equals(mut expected) => {
                render_json(&mut expected, vars);
                actual == Some(&expected)
            }
            Self::Contains(expected) => actual
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains(&substitute(&expected, vars))),
            Self::Absent(expected) => actual.is_none() == expected,
            Self::Type(JsonType::Number) => actual.is_some_and(Value::is_number),
            Self::Type(JsonType::String) => actual.is_some_and(Value::is_string),
        };
        assert!(matches, "{context}: response expectation failed");
    }
}

fn render_fields(fields: BTreeMap<String, String>, vars: &Variables) -> BTreeMap<String, String> {
    fields
        .into_iter()
        .map(|(key, value)| (key, substitute(&value, vars)))
        .collect()
}

fn render_json(value: &mut Value, vars: &Variables) {
    match value {
        Value::String(s) => *s = substitute(s, vars),
        Value::Array(values) => values.iter_mut().for_each(|value| render_json(value, vars)),
        Value::Object(object) => object.values_mut().for_each(|value| render_json(value, vars)),
        _ => {}
    }
}

fn substitute(mut template: &str, vars: &Variables) -> String {
    let mut rendered = String::new();
    while let Some((literal, rest)) = template.split_once("${") {
        rendered.push_str(literal);
        let (key, suffix) = rest.split_once('}').expect("unclosed variable");
        rendered.push_str(vars.get(key).unwrap_or_else(|| panic!("unknown variable {key}")));
        template = suffix;
    }
    rendered.push_str(template);
    rendered
}
