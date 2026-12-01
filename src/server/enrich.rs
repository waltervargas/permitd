//! Upstream lookups that turn what a request names into what podman will act on.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;
use std::collections::BTreeMap;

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

/// The real name of a pod, named volume or network referenced by name or ID
/// (podman's inspect also accepts unique prefixes). 404 -> the reference unchanged.
pub async fn resolve_object_name(
    proxy: &UnixSocketProxy,
    version: &str,
    resource_type: &str,
    reference: &str,
) -> Result<String, AppError> {
    let (kind, field) = match resource_type {
        "Pod" => ("pods", "/Name"),
        "Volume" => ("volumes", "/Name"),
        "Network" => ("networks", "/name"),
        other => return Err(AppError::RouteMapping(format!("no lookup for {other}"))),
    };
    let path = format!("/v{version}/libpod/{kind}/{}/json", enc(reference));
    let (status, json) = proxy.get_json(&path).await?;
    match status.as_u16() {
        200 => json
            .pointer(field)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| AppError::Proxy(format!("{kind} inspect without a name"))),
        404 => Ok(reference.to_string()),
        s => Err(AppError::Proxy(format!("{kind} lookup returned {s}"))),
    }
}

/// A container's real name and labels, looked up by name or ID.
/// 404 -> None (authorize on the given name; podman will 404 too).
pub async fn resolve_container(
    proxy: &UnixSocketProxy,
    version: &str,
    name_or_id: &str,
) -> Result<Option<(String, BTreeMap<String, String>)>, AppError> {
    let path = format!("/v{version}/libpod/containers/{}/json", enc(name_or_id));
    let (status, json) = proxy.get_json(&path).await?;
    match status.as_u16() {
        200 => {
            let name = json
                .get("Name")
                .and_then(Value::as_str)
                .map(|n| n.trim_start_matches('/').to_string())
                .ok_or_else(|| AppError::Proxy("container inspect without Name".into()))?;
            let mut labels = BTreeMap::new();
            if let Some(map) = json.pointer("/Config/Labels").and_then(Value::as_object) {
                for (k, v) in map {
                    if let Some(v) = v.as_str() {
                        labels.insert(k.clone(), v.to_string());
                    }
                }
            }
            Ok(Some((name, labels)))
        }
        404 => Ok(None),
        s => Err(AppError::Proxy(format!("container lookup returned {s}"))),
    }
}
