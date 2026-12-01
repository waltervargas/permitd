//! Upstream lookups that turn what a request names into what podman will act on.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;

use crate::error::AppError;
use crate::proxy::upstream::UnixSocketProxy;

/// Encode everything except RFC 3986 unreserved characters.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

fn enc(s: &str) -> String {
    utf8_percent_encode(s, PATH_SEGMENT).to_string()
}

/// The real name of a secret referenced by name or ID. Never asks for the value.
/// 404 -> the reference unchanged (podman will fail the create anyway).
pub async fn resolve_secret_name(
    proxy: &UnixSocketProxy,
    version: &str,
    name_or_id: &str,
) -> Result<String, AppError> {
    let path = format!("/v{version}/libpod/secrets/{}/json", enc(name_or_id));
    let (status, json) = proxy.get_json(&path).await?;
    match status.as_u16() {
        200 => json
            .pointer("/Spec/Name")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| AppError::Proxy("secret inspect without Spec.Name".into())),
        404 => Ok(name_or_id.to_string()),
        s => Err(AppError::Proxy(format!("secret lookup returned {s}"))),
    }
}
