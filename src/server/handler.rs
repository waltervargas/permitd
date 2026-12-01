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
use crate::routing::body::container_secret_refs;
use crate::routing::query::QueryParams;
use crate::routing::resource::extract_resource;
use crate::routing::screen::screen_create;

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

    // These two checks are keyed on the action, not on route-file flags, so an
    // outdated routes.toml can't switch them off:
    // - any `showsecret` key (as podman matches it) turns an inspect into a reveal;
    // - container create always authorizes every secret it mounts (needs the body);
    // - container/pod/volume create bodies are screened (`routing::screen`).
    let action = if route_match.action == "secrets:inspect" && query_params.has_key("showsecret") {
        "secrets:reveal".to_string()
    } else {
        route_match.action.clone()
    };
    let is_container_create = action == "containers:create";

    // Routes that authorize on the body read it (capped) before evaluation.
    let (mut parts, body) = req.into_parts();
    let is_screened = matches!(action.as_str(), "containers:create" | "pods:create" | "volumes:create");
    let (early_body, late_body) = if route_match.route.needs_body() || is_screened {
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
    let mut resource = ResourceRef::new(&route_match.resource_type, &resource_id);
    match route_match.route.enrich.as_deref() {
        None => {}
        Some("container") => {
            let version = route_match.params.get("version").cloned().unwrap_or_default();
            if let Some((name, labels)) =
                crate::server::enrich::resolve_container(&state.proxy, &version, &resource_id).await?
            {
                resource.id = name;
                resource.tags = labels;
            }
        }
        Some(other) => {
            return Err(AppError::RouteMapping(format!("unknown enrich {other:?}")));
        }
    }
    eval::evaluate(
        &state.cedar_engine,
        &principal,
        &action,
        &resource,
        state.log_denied,
    )?;

    // Create bodies: reaching outside the object needs `create:unconfined`, and every
    // pod/volume/network attached needs `*:use` on its real name.
    let version = route_match.params.get("version").cloned().unwrap_or_default();
    if let Some(screen) = screen_create(&action, early_body.as_deref().unwrap_or(b""))? {
        if !screen.unconfined.is_empty() {
            tracing::info!(fields = ?screen.unconfined, resource_id = %resource.id, "Unconfined create body");
            eval::evaluate(&state.cedar_engine, &principal, "create:unconfined", &resource, state.log_denied)?;
        }
        for u in &screen.uses {
            let name = crate::server::enrich::resolve_object_name(&state.proxy, &version, u.resource_type, &u.reference).await?;
            eval::evaluate(
                &state.cedar_engine,
                &principal,
                u.action,
                &ResourceRef::new(u.resource_type, &name),
                state.log_denied,
            )?;
        }
    }

    // Container create: every secret the container would mount needs `secrets:use`.
    if is_container_create {
        let body = early_body.as_deref().unwrap_or(b"");
        for reference in container_secret_refs(body)? {
            let name = crate::server::enrich::resolve_secret_name(&state.proxy, &version, &reference).await?;
            eval::evaluate(
                &state.cedar_engine,
                &principal,
                "secrets:use",
                &ResourceRef::new("Secret", &name),
                state.log_denied,
            )?;
        }
    }

    if state.log_authorized {
        tracing::info!(
            principal = %principal.id,
            principal_type = %principal.entity_type,
            action = %action,
            resource_type = %route_match.resource_type,
            resource_id = %resource.id,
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
            action = %action,
            upstream_status = %upstream_status,
            "Upstream returned error"
        );
    } else {
        tracing::debug!(
            method = %method,
            path = %path,
            action = %action,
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
        h.respond("GET", "/v5.0.0/libpod/containers/app-web/json", 200, serde_json::json!({"Name":"app-web","Config":{"Labels":{}}}));
        h.respond("POST", "/v5.0.0/libpod/containers/app-web/start", 204, serde_json::Value::Null);
        let t = h.gh_token("myorg/app", "me");
        let (status, _) = h
            .send("POST", "/v5.0.0/libpod/containers/app-web/start", Some(&t), "")
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let reqs: Vec<_> = h.upstream_requests().into_iter().filter(|r| r.method == "POST").collect();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].path_and_query, "/v5.0.0/libpod/containers/app-web/start");
        assert!(reqs[0].body.is_empty());
        assert!(reqs[0].headers.iter().all(|(k, _)| k != "authorization"));
    }

    #[tokio::test]
    async fn service_token_not_allowed_by_workflow_policy() {
        let h = Harness::start(START_POLICY, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/containers/app-web/json", 200, serde_json::json!({"Name":"app-web","Config":{"Labels":{}}}));
        let t = h.finxul_token("finxul-ai-backend");
        let (status, _) = h
            .send("POST", "/v5.0.0/libpod/containers/app-web/start", Some(&t), "")
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(h.upstream_requests().iter().all(|r| r.method == "GET"));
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

#[cfg(test)]
pub mod secret_tests {
    use crate::routing::matcher::RouteMatcher;
    use crate::routing::mapping::RouteMapping;
use crate::routing::query::QueryParams;
    use crate::server::test_harness::{Harness, ROUTES};
    use axum::http::StatusCode;
    use serde_json::json;

    /// Guardrail (Task 7 lines) + Finxul secrets + pong's project policy.
    pub const POLICIES: &str = r#"
forbid (principal is Permitd::Workflow, action, resource)
unless { principal.actor == "waltervargas" && principal.repository_owner == "waltervargas" };
forbid (principal is Permitd::Service, action, resource)
unless { principal.issuer == "{FINXUL_ISSUER}" && principal.sub == "finxul-ai-backend" };
forbid (principal is Permitd::Workflow, action == Permitd::Action::"secrets:reveal", resource);
forbid (principal is Permitd::Workflow, action, resource)
when { resource.name like "finxul-*" }
unless { action == Permitd::Action::"secrets:use" && resource.name like "finxul-ai-*" };

permit (principal is Permitd::Service,
  action in [Permitd::Action::"secrets:create", Permitd::Action::"secrets:remove", Permitd::Action::"secrets:inspect",
             Permitd::Action::"secrets:reveal", Permitd::Action::"secrets:use"],
  resource) when { principal.sub == "finxul-ai-backend" && resource.name like "finxul-*" };

permit (principal is Permitd::Workflow, action == Permitd::Action::"secrets:use", resource)
when { principal.repository == "waltervargas/pong" && resource.name == "finxul-ai-home-pong" };
permit (principal is Permitd::Workflow, action == Permitd::Action::"containers:create", resource)
when { principal.repository == "waltervargas/pong" && resource.name like "waltervargas-pong-*" };
"#;

    const CREATE: &str = "/v5.0.0/libpod/containers/create";

    async fn pong_create(h: &Harness, body: serde_json::Value) -> StatusCode {
        let t = h.gh_token("waltervargas/pong", "waltervargas");
        h.send("POST", CREATE, Some(&t), body.to_string()).await.0
    }

    fn forwarded_creates(h: &Harness) -> usize {
        h.upstream_requests().iter().filter(|r| r.path_and_query == CREATE).count()
    }

    #[tokio::test]
    async fn create_with_secret_env_requires_secrets_use() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/secrets/", 404, json!({}));
        let s = pong_create(&h, json!({"name":"waltervargas-pong-web","image":"x","secret_env":{"OPENAI_API_KEY":"finxul-ai-home-blog"}})).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(forwarded_creates(&h), 0);
    }

    #[tokio::test]
    async fn create_with_own_project_secret_allowed() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/secrets/finxul-ai-home-pong/json", 200, json!({"Spec":{"Name":"finxul-ai-home-pong"}}));
        let s = pong_create(&h, json!({"name":"waltervargas-pong-web","image":"x","secret_env":{"OPENAI_API_KEY":"finxul-ai-home-pong"}})).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(forwarded_creates(&h), 1);
    }

    #[tokio::test]
    async fn create_secrets_list_source_checked() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/secrets/", 404, json!({}));
        let s = pong_create(&h, json!({"name":"waltervargas-pong-web","image":"x","secrets":[{"Source":"finxul-gw-home-master-key","target":"k"}]})).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Key-case variants of `secret_env` are ambiguous, never ignored.
        let s = pong_create(&h, json!({"name":"waltervargas-pong-web","secret_env":{},"Secret_Env":{"K":"finxul-gw-home-master-key"}})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(forwarded_creates(&h), 0);
    }

    #[tokio::test]
    async fn secret_referenced_by_id_is_resolved_to_name() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/secrets/a1b2c3/json", 200, json!({"ID":"a1b2c3","Spec":{"Name":"finxul-gw-home-master-key"}}));
        let s = pong_create(&h, json!({"name":"waltervargas-pong-web","image":"x","secret_env":{"K":"a1b2c3"}})).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let lookups: Vec<_> = h.upstream_requests().into_iter().filter(|r| r.method == "GET").collect();
        assert_eq!(lookups.len(), 1);
        assert_eq!(lookups[0].path_and_query, "/v5.0.0/libpod/secrets/a1b2c3/json");
        assert_eq!(forwarded_creates(&h), 0);
    }

    #[tokio::test]
    async fn secret_lookup_failure_is_502_not_forwarded() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/secrets/", 500, json!({}));
        let s = pong_create(&h, json!({"name":"waltervargas-pong-web","secret_env":{"K":"finxul-ai-home-pong"}})).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
        assert_eq!(forwarded_creates(&h), 0);
    }

    #[tokio::test]
    async fn workflow_cannot_mount_gateway_credentials() {
        let broad = format!(
            "{POLICIES}\npermit(principal is Permitd::Workflow, action == Permitd::Action::\"secrets:use\", resource);"
        );
        let h = Harness::start(&broad, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/secrets/", 404, json!({}));
        let s = pong_create(&h, json!({"name":"waltervargas-pong-web","secret_env":{"K":"finxul-gw-home-master-key"}})).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(forwarded_creates(&h), 0);
    }

    #[tokio::test]
    async fn create_name_from_body() {
        let h = Harness::start(POLICIES, ROUTES).await;
        let broad = json!({"name":"finxul-home-litellm","image":"x"});
        assert_eq!(pong_create(&h, broad).await, StatusCode::FORBIDDEN);
        assert_eq!(forwarded_creates(&h), 0);
    }

    #[tokio::test]
    async fn reveal_needs_reveal_action() {
        let h = Harness::start(POLICIES, ROUTES).await;
        let path = "/v5.0.0/libpod/secrets/finxul-ai-home-pong/json?showsecret=true";
        let fx = h.finxul_token("finxul-ai-backend");
        assert_eq!(h.send("GET", path, Some(&fx), "").await.0, StatusCode::OK);
        let pong = h.gh_token("waltervargas/pong", "waltervargas");
        assert_eq!(h.send("GET", path, Some(&pong), "").await.0, StatusCode::FORBIDDEN);
        assert_eq!(h.upstream_requests().len(), 1);
    }

    #[tokio::test]
    async fn secret_create_uses_query_name() {
        let h = Harness::start(POLICIES, ROUTES).await;
        let fx = h.finxul_token("finxul-ai-backend");
        let ok = "/v5.0.0/libpod/secrets/create?name=finxul-ai-home-pong&replace=true";
        assert_eq!(h.send("POST", ok, Some(&fx), "sk-x").await.0, StatusCode::OK);
        let other = "/v5.0.0/libpod/secrets/create?name=pong-db&replace=true";
        assert_eq!(h.send("POST", other, Some(&fx), "x").await.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn secret_inspect_route_never_matches_showsecret() {
        let routes: RouteMapping = toml::from_str(ROUTES).unwrap();
        let m = RouteMatcher::new(routes.routes);
        for q in ["showsecret=false", "ShowSecret=1", "show%73ecret=true", "showsecret", "a=b&showsecret=0"] {
            let r = m
                .match_request("GET", "/v5.0.0/libpod/secrets/finxul-ai-x/json", &QueryParams::parse(q).unwrap())
                .unwrap();
            assert_eq!(r.action, "secrets:reveal", "{q}");
        }
        let r = m
            .match_request("GET", "/v5.0.0/libpod/secrets/finxul-ai-x/json", &QueryParams::default())
            .unwrap();
        assert_eq!(r.action, "secrets:inspect");
    }
}

#[cfg(test)]
mod enrich_tests {
    use crate::server::test_harness::{Harness, ROUTES};
    use axum::http::StatusCode;
    use serde_json::json;

    const POLICIES: &str = r#"
forbid (principal is Permitd::Workflow, action, resource)
when { resource.name like "finxul-*" };
permit (principal is Permitd::Workflow, action == Permitd::Action::"containers:stop", resource)
when { principal.repository == "waltervargas/pong" };
permit (principal is Permitd::Service,
  action in [Permitd::Action::"containers:start", Permitd::Action::"containers:stop", Permitd::Action::"containers:restart"],
  resource is Permitd::Container)
when { principal.sub == "finxul-ai-backend" && resource.hasTag("finxul.ai/project") };
permit (principal is Permitd::Service, action in [Permitd::Action::"images:pull", Permitd::Action::"images:inspect"], resource)
when { principal.sub == "finxul-ai-backend" && resource.name like "ghcr.io/berriai/litellm@sha256:*" };
"#;

    fn stop_count(h: &Harness, name: &str) -> usize {
        h.upstream_requests()
            .iter()
            .filter(|r| r.method == "POST" && r.path_and_query.starts_with(&format!("/v5.0.0/libpod/containers/{name}/stop")))
            .count()
    }

    #[tokio::test]
    async fn stop_labelled_consumer_allowed_for_finxul() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/containers/blog-summarizer/json", 200,
            json!({"Name":"blog-summarizer","Config":{"Labels":{"finxul.ai/project":"home/blog"}}}));
        h.respond("POST", "/v5.0.0/libpod/containers/blog-summarizer/stop", 204, json!(null));
        let t = h.finxul_token("finxul-ai-backend");
        let (s, _) = h.send("POST", "/v5.0.0/libpod/containers/blog-summarizer/stop?timeout=10", Some(&t), "").await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert_eq!(stop_count(&h, "blog-summarizer"), 1);
        let (s, _) = h.send("POST", "/v5.0.0/libpod/containers/blog-summarizer/restart", Some(&t), "").await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn stop_unlabelled_container_denied_for_finxul() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/containers/pong-db/json", 200,
            json!({"Name":"pong-db","Config":{"Labels":{"app":"pong"}}}));
        let t = h.finxul_token("finxul-ai-backend");
        let (s, _) = h.send("POST", "/v5.0.0/libpod/containers/pong-db/stop", Some(&t), "").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(stop_count(&h, "pong-db"), 0);
    }

    #[tokio::test]
    async fn container_id_resolves_to_name() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/containers/3f2a/json", 200,
            json!({"Name":"finxul-home-litellm","Config":{"Labels":{}}}));
        let t = h.gh_token("waltervargas/pong", "waltervargas");
        let (s, _) = h.send("POST", "/v5.0.0/libpod/containers/3f2a/stop", Some(&t), "").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(stop_count(&h, "3f2a"), 0);
    }

    #[tokio::test]
    async fn missing_container_authorizes_on_given_name() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/containers/", 404, json!({}));
        let t = h.gh_token("waltervargas/pong", "waltervargas");
        let (s, _) = h.send("POST", "/v5.0.0/libpod/containers/waltervargas-pong-x/stop", Some(&t), "").await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn inspect_failure_is_502_not_forwarded() {
        let h = Harness::start(POLICIES, ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/containers/", 500, json!({}));
        let t = h.finxul_token("finxul-ai-backend");
        let (s, _) = h.send("POST", "/v5.0.0/libpod/containers/blog-summarizer/stop", Some(&t), "").await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
        assert_eq!(stop_count(&h, "blog-summarizer"), 0);
    }

    #[tokio::test]
    async fn image_exists_path_with_encoded_slashes() {
        let h = Harness::start(POLICIES, ROUTES).await;
        let t = h.finxul_token("finxul-ai-backend");
        let hex = "a11ca32c8f069961d590a938c29c86ec4afafdb7c77690e8ef49de93b3bc4943";
        let path = format!("/v5.0.0/libpod/images/ghcr.io%2Fberriai%2Flitellm%40sha256%3A{hex}/exists");
        assert_eq!(h.send("GET", &path, Some(&t), "").await.0, StatusCode::OK);
        let other = "/v5.0.0/libpod/images/docker.io%2Flibrary%2Falpine%3Alatest/exists";
        assert_eq!(h.send("GET", other, Some(&t), "").await.0, StatusCode::FORBIDDEN);
    }
}

#[cfg(test)]
mod review_fix_tests {
    use crate::server::handler::secret_tests::POLICIES;
    use crate::server::test_harness::{Harness, ROUTES};
    use axum::http::StatusCode;
    use serde_json::json;

    /// The pre-upgrade routes file: create by wildcard, one secrets/{id}/json route.
    const OLD_ROUTES: &str = r#"
[[routes]]
method = "POST"
path_pattern = "/v{version}/libpod/containers/create"
action = "containers:create"
resource_type = "Container"
resource_from = "wildcard"

[[routes]]
method = "GET"
path_pattern = "/v{version}/libpod/secrets/{id}/json"
action = "secrets:inspect"
resource_type = "Secret"
resource_from = "path:id"
"#;

    #[tokio::test]
    async fn old_routes_file_still_checks_mounted_secrets() {
        let policies = format!(
            "{POLICIES}\npermit(principal is Permitd::Workflow, action == Permitd::Action::\"containers:create\", resource) when {{ principal.repository == \"waltervargas/pong\" }};"
        );
        let h = Harness::start(&policies, OLD_ROUTES).await;
        h.respond("GET", "/v5.0.0/libpod/secrets/", 404, json!({}));
        let t = h.gh_token("waltervargas/pong", "waltervargas");
        let body = json!({"name":"waltervargas-pong-web","secret_env":{"K":"finxul-gw-home-master-key"}}).to_string();
        let (s, _) = h.send("POST", "/v5.0.0/libpod/containers/create", Some(&t), body).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(h.upstream_requests().iter().all(|r| r.method == "GET"));
    }

    #[tokio::test]
    async fn showsecret_is_reveal_even_on_an_inspect_route() {
        let policies = format!(
            "{POLICIES}\npermit(principal is Permitd::Workflow, action == Permitd::Action::\"secrets:inspect\", resource) when {{ principal.repository == \"waltervargas/pong\" && resource.name == \"pong-db\" }};"
        );
        for routes in [OLD_ROUTES, ROUTES] {
            let h = Harness::start(&policies, routes).await;
            let t = h.gh_token("waltervargas/pong", "waltervargas");
            assert_eq!(h.send("GET", "/v5.0.0/libpod/secrets/pong-db/json", Some(&t), "").await.0, StatusCode::OK);
            for q in ["showsecret=true", "%C5%BFhowsecret=true", "ShowSecret=1"] {
                let (s, _) = h.send("GET", &format!("/v5.0.0/libpod/secrets/pong-db/json?{q}"), Some(&t), "").await;
                assert_eq!(s, StatusCode::FORBIDDEN, "{q}");
            }
            assert_eq!(h.upstream_requests().len(), 1);
        }
    }

    #[tokio::test]
    async fn image_pull_reference_case_variant_is_400() {
        let h = Harness::start(POLICIES, ROUTES).await;
        let t = h.gh_token("waltervargas/pong", "waltervargas");
        let (s, _) = h
            .send("POST", "/v5.0.0/libpod/images/pull?reference=ghcr.io/waltervargas/pong:1&Reference=docker.io/attacker/miner", Some(&t), "")
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.upstream_requests().is_empty());
    }
}

#[cfg(test)]
mod screen_tests {
    use crate::server::handler::secret_tests::POLICIES;
    use crate::server::test_harness::{Harness, ROUTES};
    use axum::http::StatusCode;
    use serde_json::{Value, json};

    /// POLICIES + the create:unconfined guardrail + pong's attach permits.
    fn policies(extra: &str) -> String {
        format!(
            r#"{POLICIES}
forbid (principal is Permitd::Workflow, action == Permitd::Action::"create:unconfined", resource);
permit (principal is Permitd::Workflow,
  action in [Permitd::Action::"pods:use", Permitd::Action::"volumes:use", Permitd::Action::"pods:create", Permitd::Action::"volumes:create"],
  resource) when {{ principal.repository == "waltervargas/pong" && resource.name like "waltervargas-pong-*" }};
permit (principal is Permitd::Workflow, action == Permitd::Action::"networks:use", resource)
when {{ principal.repository == "waltervargas/pong" && resource.name == "apps" }};
{extra}"#
        )
    }

    async fn start(extra: &str) -> Harness {
        let h = Harness::start(&policies(extra), ROUTES).await;
        for kind in ["pods", "volumes", "networks", "secrets"] {
            h.respond("GET", &format!("/v5.0.0/libpod/{kind}/"), 404, json!({}));
        }
        h
    }

    async fn pong(h: &Harness, path: &str, body: Value) -> StatusCode {
        let t = h.gh_token("waltervargas/pong", "waltervargas");
        h.send("POST", path, Some(&t), body.to_string()).await.0
    }

    fn posts(h: &Harness) -> usize {
        h.upstream_requests().iter().filter(|r| r.method == "POST").count()
    }

    const CREATE: &str = "/v5.0.0/libpod/containers/create";

    #[tokio::test]
    async fn pong_deploy_body_still_allowed() {
        let h = start("").await;
        let body = json!({"name":"waltervargas-pong-main","image":"x","netns":{"nsmode":"bridge"},
            "networks":{"apps":{}},"pod":"waltervargas-pong-main",
            "volumes":[{"Name":"waltervargas-pong-data","Dest":"/d"}],"restart_policy":"unless-stopped"});
        assert_eq!(pong(&h, CREATE, body).await, StatusCode::OK);
        assert_eq!(posts(&h), 1);
    }

    #[tokio::test]
    async fn workflow_bind_mount_of_secret_store_denied_even_with_broad_permit() {
        let h = start(r#"permit (principal, action == Permitd::Action::"create:unconfined", resource);"#).await;
        let body = json!({"name":"waltervargas-pong-x","image":"x",
            "mounts":[{"type":"bind","source":"/home/permitd/.local/share/containers/storage/secrets","destination":"/s"}]});
        assert_eq!(pong(&h, CREATE, body).await, StatusCode::FORBIDDEN);
        assert_eq!(posts(&h), 0);
    }

    #[tokio::test]
    async fn workflow_joining_gateway_pid_namespace_denied() {
        let h = start("").await;
        let body = json!({"name":"waltervargas-pong-x","image":"x","pidns":{"nsmode":"container","value":"finxul-home-litellm"}});
        assert_eq!(pong(&h, CREATE, body).await, StatusCode::FORBIDDEN);
        assert_eq!(posts(&h), 0);
    }

    #[tokio::test]
    async fn workflow_mounting_finxul_volume_denied_even_with_broad_use_permit() {
        let h = start(r#"permit (principal is Permitd::Workflow, action == Permitd::Action::"volumes:use", resource);"#).await;
        let body = json!({"name":"waltervargas-pong-x","image":"x","volumes":[{"Name":"finxul-home-pgdata","Dest":"/d"}]});
        assert_eq!(pong(&h, CREATE, body).await, StatusCode::FORBIDDEN);
        assert_eq!(posts(&h), 0);
    }

    #[tokio::test]
    async fn network_referenced_by_id_is_resolved_to_name() {
        let h = start("").await;
        h.respond("GET", "/v5.0.0/libpod/networks/9f8e/json", 200, json!({"name":"finxul-home-net","id":"9f8e"}));
        let body = json!({"name":"waltervargas-pong-x","image":"x","networks":{"9f8e":{}}});
        assert_eq!(pong(&h, CREATE, body).await, StatusCode::FORBIDDEN);
        assert_eq!(posts(&h), 0);
    }

    #[tokio::test]
    async fn pod_not_permitted_denied() {
        let h = start("").await;
        let body = json!({"name":"waltervargas-pong-x","image":"x","pod":"karenbolon-transcendence-main"});
        assert_eq!(pong(&h, CREATE, body).await, StatusCode::FORBIDDEN);
        assert_eq!(posts(&h), 0);
    }

    #[tokio::test]
    async fn pod_create_with_host_pid_denied_plain_pod_allowed() {
        let h = start("").await;
        let p = "/v5.0.0/libpod/pods/create";
        let bad = json!({"name":"waltervargas-pong-p","pidns":{"nsmode":"host"}});
        assert_eq!(pong(&h, p, bad).await, StatusCode::FORBIDDEN);
        let ok = json!({"name":"waltervargas-pong-p","netns":{"nsmode":"bridge"},"networks":{"apps":{}}});
        assert_eq!(pong(&h, p, ok).await, StatusCode::OK);
        assert_eq!(posts(&h), 1);
    }

    #[tokio::test]
    async fn volume_backed_by_host_path_denied_plain_volume_allowed() {
        let h = start("").await;
        let p = "/v5.0.0/libpod/volumes/create";
        let bad = json!({"name":"waltervargas-pong-v","Options":{"type":"none","o":"bind","device":"/home"}});
        assert_eq!(pong(&h, p, bad).await, StatusCode::FORBIDDEN);
        assert_eq!(pong(&h, p, json!({"name":"waltervargas-pong-v"})).await, StatusCode::OK);
        assert_eq!(posts(&h), 1);
    }
}
