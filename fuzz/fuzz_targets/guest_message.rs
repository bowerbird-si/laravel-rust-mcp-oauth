#![no_main]

use laravel_rust_mcp_oauth::protocol::guest::is_guest_message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(4, |&byte| byte == b'\n');
    let (Some(method), Some(content_type), Some(listed), Some(body)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return;
    };
    let (Ok(method), Ok(listed)) = (std::str::from_utf8(method), std::str::from_utf8(listed)) else {
        return;
    };
    let content_type = std::str::from_utf8(content_type).ok();
    let guest_methods: Vec<String> = listed.split(',').map(str::to_owned).collect();

    if !is_guest_message(method, content_type, body, &guest_methods) {
        return;
    }

    assert_eq!(method, "POST", "a guest message that is not a POST");
    let media_type = content_type
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .unwrap_or_default();
    assert!(media_type.eq_ignore_ascii_case("application/json"), "not a JSON media type");

    let first = body.iter().find(|byte| !byte.is_ascii_whitespace());
    assert_eq!(first, Some(&b'{'), "a guest message that is not an object");
    let value: serde_json::Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        // Valid JSON that serde_json's `Value` cannot hold, such as 1e999 in an ignored field.
        Err(error) if error.to_string().starts_with("number out of range") => return,
        Err(error) => panic!("accepted invalid JSON: {error}"),
    };
    let object = value.as_object().expect("accepted a non-object");
    assert_eq!(object.get("jsonrpc").and_then(|value| value.as_str()), Some("2.0"));
    let called = object.get("method").and_then(|value| value.as_str()).unwrap_or_default();
    assert!(guest_methods.iter().any(|listed| listed == called), "method is not on the list");
});
