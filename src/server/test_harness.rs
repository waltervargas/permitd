//! In-process permitd for handler tests: two mock OIDC issuers (GitHub-like
//! Workflow and Finxul-like Service), a fake podman upstream on a Unix socket,
//! and the real `server::app` router.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use wiremock::MockServer;

use crate::cedar::engine::CedarEngine;
use crate::config::github_actions_issuer;
use crate::jwt::validation::MultiIssuerValidator;
use crate::jwt::validation_tests::{
    KEY1, gh_claims, mock_issuer, service_issuer, sign, svc_claims,
};
use crate::proxy::upstream::UnixSocketProxy;
use crate::routing::mapping::RouteMapping;
use crate::routing::matcher::RouteMatcher;
use crate::server::handler::AppState;

pub const SCHEMA: &str = include_str!("../../schema.cedarschema");
pub const ROUTES: &str = include_str!("../../examples/routes.podman.toml");

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone)]
struct Canned {
    method: String,
    path_prefix: String,
    status: u16,
    body: Value,
}

#[derive(Clone, Default)]
struct Upstream {
    recorded: Arc<Mutex<Vec<Recorded>>>,
    canned: Arc<Mutex<Vec<Canned>>>,
}

pub struct Harness {
    pub gh: MockServer,
    pub fx: MockServer,
    app: axum::Router,
    upstream: Upstream,
    _dir: tempfile::TempDir,
}

impl Harness {
    /// `policies` may contain `{FINXUL_ISSUER}`, replaced by the Finxul mock's URI.
    pub async fn start(policies: &str, routes_toml: &str) -> Harness {
        Self::start_with_upstream(policies, routes_toml, None).await
    }

    /// Like `start`, but proxies to a real upstream socket when `socket` is given.
    pub async fn start_with_upstream(
        policies: &str,
        routes_toml: &str,
        socket: Option<std::path::PathBuf>,
    ) -> Harness {
        let jwks: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/test_jwks.json")).unwrap();
        let gh = mock_issuer(jwks.clone()).await;
        let fx = mock_issuer(jwks).await;
        let policies = policies.replace("{FINXUL_ISSUER}", &fx.uri());
        let engine = CedarEngine::from_str(SCHEMA, &policies).expect("test policies load");
        let routes: RouteMapping = toml::from_str(routes_toml).expect("routes parse");

        let dir = tempfile::tempdir().unwrap();
        let upstream = Upstream::default();
        let sock = match socket {
            Some(real) => real,
            None => {
                let sock = dir.path().join("podman.sock");
                let listener = tokio::net::UnixListener::bind(&sock).unwrap();
                let fake = axum::Router::new()
                    .fallback(fake_podman)
                    .with_state(upstream.clone());
                tokio::spawn(async move { axum::serve(listener, fake).await.unwrap() });
                sock
            }
        };

        let state = Arc::new(AppState {
            jwt_validator: MultiIssuerValidator::new(
                vec![github_actions_issuer(&gh.uri(), "permitd"), service_issuer(&fx.uri())],
                3600,
            ),
            cedar_engine: engine,
            route_matcher: RouteMatcher::new(routes.routes),
            proxy: UnixSocketProxy::new(sock.to_string_lossy().into_owned()),
            log_authorized: true,
            log_denied: true,
            log_jwt_claims: false,
        });
        Harness {
            gh,
            fx,
            app: crate::server::app(state),
            upstream,
            _dir: dir,
        }
    }

    pub fn gh_token(&self, repo: &str, actor: &str) -> String {
        sign(KEY1, Some("test-key-1"), &gh_claims(&self.gh.uri(), repo, actor))
    }

    pub fn finxul_token(&self, sub: &str) -> String {
        sign(KEY1, Some("test-key-1"), &svc_claims(&self.fx.uri(), sub, 600))
    }

    /// Make the fake upstream answer `method` requests whose path starts with `path_prefix`.
    /// Later registrations win.
    pub fn respond(&self, method: &str, path_prefix: &str, status: u16, body: Value) {
        self.upstream.canned.lock().unwrap().push(Canned {
            method: method.into(),
            path_prefix: path_prefix.into(),
            status,
            body,
        });
    }

    pub async fn send(
        &self,
        method: &str,
        path_and_query: &str,
        token: Option<&str>,
        body: impl Into<Body>,
    ) -> (StatusCode, Value) {
        // Like a real client behind Traefik; Go's server rejects requests without Host.
        let mut req = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header("host", "apps.walt3r.dev");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let resp = self
            .app
            .clone()
            .oneshot(req.body(body.into()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    pub fn upstream_requests(&self) -> Vec<Recorded> {
        self.upstream.recorded.lock().unwrap().clone()
    }
}

async fn fake_podman(
    axum::extract::State(up): axum::extract::State<Upstream>,
    req: Request<Body>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let method = req.method().to_string();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.to_string())
        .unwrap_or_default();
    let path = req.uri().path().to_string();
    let headers = req
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    up.recorded.lock().unwrap().push(Recorded {
        method: method.clone(),
        path_and_query,
        headers,
        body,
    });
    let canned = up
        .canned
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|c| c.method.eq_ignore_ascii_case(&method) && path.starts_with(&c.path_prefix))
        .cloned();
    let (status, body) = canned
        .map(|c| (c.status, c.body))
        .unwrap_or((200, serde_json::json!({})));
    let status = StatusCode::from_u16(status).unwrap();
    if status == StatusCode::NO_CONTENT {
        return status.into_response();
    }
    (status, axum::Json(body)).into_response()
}
