use std::collections::HashMap;

use crate::error::AppError;
use crate::routing::body::json_string_field;
use crate::routing::query::{QueryParams, decode_percent};

/// The Cedar resource id for a request, read exactly as podman will read it.
/// `"*"` means "not named by the request" (list calls, or podman picks the name).
pub fn extract_resource(
    resource_from: &str,
    path_params: &HashMap<String, String>,
    query: &QueryParams,
    body: &[u8],
    resource_type: &str,
) -> Result<String, AppError> {
    if resource_from == "wildcard" {
        return Ok("*".to_string());
    }
    if let Some(param) = resource_from.strip_prefix("path:") {
        let Some(raw) = path_params.get(param) else {
            return Ok("*".to_string());
        };
        let v = decode_percent(raw)?;
        if v.is_empty() || v == "." || v == ".." {
            return Err(AppError::BadRequest(format!("invalid path segment {raw:?}")));
        }
        // Only image references may contain '/'; podman object names cannot.
        if v.contains('/') && resource_type != "Image" {
            return Err(AppError::BadRequest(format!("'/' in {resource_type} name {raw:?}")));
        }
        return Ok(v);
    }
    if let Some(param) = resource_from.strip_prefix("query:") {
        return Ok(query.single(param)?.unwrap_or_else(|| "*".to_string()));
    }
    if let Some(key) = resource_from.strip_prefix("body:") {
        return Ok(json_string_field(body, key)?.unwrap_or_else(|| "*".to_string()));
    }
    if let Some(value) = resource_from.strip_prefix("static:") {
        return Ok(value.to_string());
    }
    Err(AppError::RouteMapping(format!("unknown resource_from {resource_from:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(s: &str) -> QueryParams {
        QueryParams::parse(s).unwrap()
    }

    #[test]
    fn test_extract_path() {
        let mut p = HashMap::new();
        p.insert("id".to_string(), "my-container".to_string());
        assert_eq!(extract_resource("path:id", &p, &q(""), b"", "Container").unwrap(), "my-container");
    }

    #[test]
    fn test_extract_query() {
        assert_eq!(
            extract_resource(
                "query:reference",
                &HashMap::new(),
                &q("reference=ghcr.io/myorg/app:latest&other=val"),
                b"",
                "Image"
            )
            .unwrap(),
            "ghcr.io/myorg/app:latest"
        );
    }

    #[test]
    fn test_extract_wildcard() {
        assert_eq!(extract_resource("wildcard", &HashMap::new(), &q(""), b"", "Container").unwrap(), "*");
    }

    #[test]
    fn test_extract_static() {
        assert_eq!(
            extract_resource("static:system", &HashMap::new(), &q(""), b"", "Container").unwrap(),
            "system"
        );
    }

    #[test]
    fn unknown_source_is_error() {
        assert!(extract_resource("header:x", &HashMap::new(), &q(""), b"", "Container").is_err());
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;
    use crate::error::AppError;
    use crate::routing::query::QueryParams;

    fn params(v: &str) -> HashMap<String, String> {
        HashMap::from([("id".to_string(), v.to_string())])
    }

    fn q() -> QueryParams {
        QueryParams::parse("").unwrap()
    }

    #[test]
    fn path_param_decoded() {
        assert_eq!(
            extract_resource("path:id", &params("finxul%2Dx"), &q(), b"", "Container").unwrap(),
            "finxul-x"
        );
    }

    #[test]
    fn path_param_dotdot_rejected() {
        for v in ["..", ".", "%2e%2e", ""] {
            assert!(matches!(
                extract_resource("path:id", &params(v), &q(), b"", "Container"),
                Err(AppError::BadRequest(_))
            ), "{v}");
        }
    }

    #[test]
    fn path_slash_allowed_only_for_images() {
        let p = params("ghcr.io%2Fberriai%2Flitellm%40sha256%3Aabc");
        assert_eq!(
            extract_resource("path:id", &p, &q(), b"", "Image").unwrap(),
            "ghcr.io/berriai/litellm@sha256:abc"
        );
        assert!(matches!(
            extract_resource("path:id", &p, &q(), b"", "Container"),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn query_and_body_sources() {
        let qp = QueryParams::parse("name=finxul%2Dai%2Dx").unwrap();
        assert_eq!(extract_resource("query:name", &HashMap::new(), &qp, b"", "Secret").unwrap(), "finxul-ai-x");
        assert_eq!(extract_resource("query:other", &HashMap::new(), &qp, b"", "Secret").unwrap(), "*");
        assert_eq!(
            extract_resource("body:name", &HashMap::new(), &q(), br#"{"Name":"finxul-v"}"#, "Volume").unwrap(),
            "finxul-v"
        );
        assert_eq!(extract_resource("body:name", &HashMap::new(), &q(), b"{}", "Volume").unwrap(), "*");
        let dup = QueryParams::parse("name=a&name=b").unwrap();
        assert!(extract_resource("query:name", &HashMap::new(), &dup, b"", "Secret").is_err());
    }
}
