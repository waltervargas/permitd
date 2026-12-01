use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::BodyExt;
use std::sync::Arc;

use crate::cedar::eval;
use crate::error::AppError;
use crate::cedar::entities::ResourceRef;
use crate::jwt::validation::MultiIssuerValidator;
use crate::proxy::upstream::UnixSocketProxy;
use crate::routing::matcher::RouteMatcher;
use crate::routing::query::QueryParams;
use crate::routing::resource::extract_resource;

pub struct AppState {
    pub jwt_validator: MultiIssuerValidator,
    pub cedar_engine: crate::cedar::engine::CedarEngine,
    pub route_matcher: RouteMatcher,
    pub proxy: UnixSocketProxy,
    pub log_authorized: bool,
    pub log_denied: bool,
    pub log_jwt_claims: bool,
}

/// Body cap for routes that authorize on the body.
pub const MAX_INSPECTED_BODY: usize = 1_048_576;

async fn read_body_limited(body: Body, limit: usize) -> Result<Bytes, AppError> {
    http_body_util::Limited::new(body, limit)
        .collect()
        .await
        .map(|c| c.to_bytes())
        .map_err(|e| {
            if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() {
                AppError::PayloadTooLarge
            } else {
                AppError::Proxy(format!("Failed to read body: {e}"))
            }
        })
}

pub async fn health_check() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

pub async fn handle_request(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Result<Response<Body>, AppError> {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let headers: Vec<String> = req
        .headers()
        .iter()
        .filter(|(name, _)| *name != "authorization")
        .map(|(name, value)| {
            format!("{}: {}", name, value.to_str().unwrap_or("<non-utf8>"))
        })
        .collect();
    let has_auth = req.headers().contains_key("authorization");

    tracing::debug!(
        method = %method,
        path = %path,
        query = %query,
        headers = ?headers,
        has_authorization = has_auth,
        "Incoming request"
    );

    let token = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let token = match token {
        Some(t) => t,
        None => {
            tracing::warn!(
                method = %method,
                path = %path,
                headers = ?headers,
                has_authorization = has_auth,
                "Unauthorized: missing or malformed Authorization header"
            );
            return Err(AppError::Unauthorized);
        }
    };
    let principal = match state.jwt_validator.validate(token).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                method = %method,
                path = %path,
                headers = ?headers,
                error = %e,
                "Unauthorized: JWT validation failed"
            );
            return Err(AppError::Unauthorized);
        }
    };

    if state.log_jwt_claims {
        tracing::debug!(principal = ?principal, "JWT principal");
    }

    let query_params = QueryParams::parse(&query)?;
    let route_match = match state.route_matcher.match_request(&method, &path, &query_params) {
        Some(m) => m,
        None => {
            tracing::warn!(
                method = %method,
                path = %path,
                principal = %principal.id,
                principal_type = %principal.entity_type,
                "No matching route for request"
            );
            return Err(AppError::NoRouteMatch);
        }
    };

    // Routes that authorize on the body read it (capped) before evaluation.
    let (mut parts, body) = req.into_parts();
    let (early_body, late_body) = if route_match.route.needs_body() {
        (Some(read_body_limited(body, MAX_INSPECTED_BODY).await?), None)
    } else {
        (None, Some(body))
    };

    let resource_id = extract_resource(
        &route_match.resource_from,
        &route_match.params,
        &query_params,
        early_body.as_deref().unwrap_or(b""),
        &route_match.resource_type,
    )?;
    let resource = ResourceRef::new(&route_match.resource_type, &resource_id);
    eval::evaluate(
        &state.cedar_engine,
        &principal,
        &route_match.action,
        &resource,
        state.log_denied,
    )?;

    if state.log_authorized {
        tracing::info!(
            principal = %principal.id,
            principal_type = %principal.entity_type,
            action = %route_match.action,
            resource_type = %route_match.resource_type,
            resource_id = %resource_id,
            "Request authorized"
        );
    }

    parts.headers.remove("authorization");

    let body_bytes = match (early_body, late_body) {
        (Some(b), _) => b,
        (None, Some(body)) => body
            .collect()
            .await
            .map_err(|e| AppError::Proxy(format!("Failed to read body: {}", e)))?
            .to_bytes(),
        (None, None) => Bytes::new(),
    };
    let upstream_body: BoxBody<Bytes, hyper::Error> =
        BoxBody::new(http_body_util::Full::new(body_bytes).map_err(|never| match never {}));
    let upstream_req = hyper::Request::from_parts(parts, upstream_body);
    let resp = state.proxy.forward(upstream_req).await?;
    let (resp_parts, body) = resp.into_parts();

    let upstream_status = resp_parts.status;
    if upstream_status.is_server_error() || upstream_status.is_client_error() {
        tracing::warn!(
            method = %method,
            path = %path,
            principal = %principal.id,
            principal_type = %principal.entity_type,
            action = %route_match.action,
            upstream_status = %upstream_status,
            "Upstream returned error"
        );
    } else {
        tracing::debug!(
            method = %method,
            path = %path,
            action = %route_match.action,
            upstream_status = %upstream_status,
            "Upstream response"
        );
    }

    Ok(Response::from_parts(resp_parts, Body::new(body)))
}

#[cfg(test)]
mod tests {
    use crate::server::test_harness::{Harness, ROUTES};
    use axum::http::StatusCode;

    const START_POLICY: &str = r#"permit(principal is Permitd::Workflow, action == Permitd::Action::"containers:start", resource) when { principal.repository == "myorg/app" && resource.name like "app-*" };"#;

    #[tokio::test]
    async fn github_token_end_to_end_through_handler() {
        let h = Harness::start(START_POLICY, ROUTES).await;
        h.respond("POST", "/v5.0.0/libpod/containers/app-web/start", 204, serde_json::Value::Null);
        let t = h.gh_token("myorg/app", "me");
        let (status, _) = h
            .send("POST", "/v5.0.0/libpod/containers/app-web/start", Some(&t), "")
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let reqs = h.upstream_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].path_and_query, "/v5.0.0/libpod/containers/app-web/start");
        assert!(reqs[0].body.is_empty());
        assert!(reqs[0].headers.iter().all(|(k, _)| k != "authorization"));
    }

    #[tokio::test]
    async fn service_token_not_allowed_by_workflow_policy() {
        let h = Harness::start(START_POLICY, ROUTES).await;
        let t = h.finxul_token("finxul-ai-backend");
        let (status, _) = h
            .send("POST", "/v5.0.0/libpod/containers/app-web/start", Some(&t), "")
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(h.upstream_requests().is_empty());
    }

    #[tokio::test]
    async fn missing_bearer_is_401() {
        let h = Harness::start(START_POLICY, ROUTES).await;
        let (status, _) = h
            .send("POST", "/v5.0.0/libpod/containers/app-web/start", None, "")
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(h.upstream_requests().is_empty());
    }
}

#[cfg(test)]
mod parse_tests {
    use crate::server::test_harness::{Harness, ROUTES};
    use axum::http::StatusCode;

    const POLICY: &str = r#"
permit(principal is Permitd::Service, action in [Permitd::Action::"volumes:create", Permitd::Action::"images:pull"], resource)
  when { resource.name like "finxul-*" || resource.name like "ghcr.io/*" };"#;

    #[tokio::test]
    async fn oversized_body_is_413_on_body_routes() {
        let h = Harness::start(POLICY, ROUTES).await;
        let t = h.finxul_token("finxul-ai-backend");
        let big = format!(r#"{{"Name":"finxul-v","pad":"{}"}}"#, "x".repeat(1_048_577));
        let (status, _) = h.send("POST", "/v5.0.0/libpod/volumes/create", Some(&t), big).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(h.upstream_requests().is_empty());
    }

    #[tokio::test]
    async fn bad_request_is_never_forwarded() {
        let h = Harness::start(POLICY, ROUTES).await;
        let t = h.finxul_token("finxul-ai-backend");
        let (status, _) = h
            .send("POST", "/v5.0.0/libpod/images/pull?reference=ghcr.io/a&reference=evil", Some(&t), "")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(h.upstream_requests().is_empty());
    }

    #[tokio::test]
    async fn volume_name_taken_from_body() {
        let h = Harness::start(POLICY, ROUTES).await;
        let t = h.finxul_token("finxul-ai-backend");
        let body = r#"{"Name":"finxul-home-pgdata","Label":{}}"#;
        let (status, _) = h.send("POST", "/v5.0.0/libpod/volumes/create", Some(&t), body).await;
        assert_eq!(status, StatusCode::OK);
        let reqs = h.upstream_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].body, body.as_bytes());
        let (status, _) = h
            .send("POST", "/v5.0.0/libpod/volumes/create", Some(&t), r#"{"Name":"other"}"#)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}
