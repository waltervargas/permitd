use super::validation::MultiIssuerValidator;
use crate::config::{IssuerConfig, github_actions_issuer};
use crate::error::AppError;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

pub const KEY1: &[u8] = include_bytes!("../../tests/fixtures/test_private_key.pem");
pub const KEY2: &[u8] = include_bytes!("../../tests/fixtures/test_private_key_2.pem");
pub const PUB1: &[u8] = include_bytes!("../../tests/fixtures/test_public_key.pem");
const JWKS1: &str = include_str!("../../tests/fixtures/test_jwks.json");
const JWKS2: &str = include_str!("../../tests/fixtures/test_jwks_2.json");

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn sign(key_pem: &[u8], kid: Option<&str>, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = kid.map(str::to_string);
    encode(&header, claims, &EncodingKey::from_rsa_pem(key_pem).unwrap()).unwrap()
}

pub fn jwks_both() -> Value {
    let mut a: Value = serde_json::from_str(JWKS1).unwrap();
    let b: Value = serde_json::from_str(JWKS2).unwrap();
    a["keys"]
        .as_array_mut()
        .unwrap()
        .push(b["keys"][0].clone());
    a
}

/// A mock OIDC issuer serving discovery + JWKS.
pub async fn mock_issuer(jwks: Value) -> MockServer {
    let server = MockServer::start().await;
    mount_discovery(&server, &server.uri(), &format!("{}/keys", server.uri())).await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks))
        .mount(&server)
        .await;
    server
}

pub async fn mount_discovery(server: &MockServer, issuer: &str, jwks_uri: &str) {
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"issuer": issuer, "jwks_uri": jwks_uri})),
        )
        .mount(server)
        .await;
}

pub fn gh_claims(iss: &str, repo: &str, actor: &str) -> Value {
    let n = now();
    json!({
        "sub": format!("repo:{repo}:ref:refs/heads/main"),
        "repository": repo,
        "repository_owner": repo.split('/').next().unwrap(),
        "repository_owner_id": "12345",
        "ref": "refs/heads/main",
        "workflow": "deploy.yml",
        "job_workflow_ref": format!("{repo}/.github/workflows/deploy.yml@refs/heads/main"),
        "actor": actor,
        "runner_environment": "github-hosted",
        "iss": iss, "aud": "permitd", "exp": n + 300, "nbf": n - 10, "iat": n
    })
}

pub fn svc_claims(iss: &str, sub: &str, lifetime: u64) -> Value {
    let n = now();
    json!({"iss": iss, "sub": sub, "aud": "permitd", "iat": n, "nbf": n - 10, "exp": n + lifetime})
}

pub fn service_issuer(iss: &str) -> IssuerConfig {
    IssuerConfig {
        issuer: iss.to_string(),
        audience: "permitd".into(),
        principal_type: "Permitd::Service".into(),
        id_claim: "sub".into(),
        attributes: BTreeMap::from([
            ("issuer".to_string(), "iss".to_string()),
            ("sub".to_string(), "sub".to_string()),
        ]),
        optional_attributes: vec![],
        max_lifetime_secs: Some(3600),
    }
}

async fn setup() -> (MockServer, MockServer, MultiIssuerValidator) {
    let gh = mock_issuer(serde_json::from_str(JWKS1).unwrap()).await;
    let fx = mock_issuer(serde_json::from_str(JWKS1).unwrap()).await;
    let v = MultiIssuerValidator::new(
        vec![github_actions_issuer(&gh.uri(), "permitd"), service_issuer(&fx.uri())],
        3600,
    );
    (gh, fx, v)
}

fn unauthorized(r: Result<impl std::fmt::Debug, AppError>) {
    match r {
        Err(AppError::Unauthorized) => {}
        other => panic!("expected Unauthorized, got {other:?}"),
    }
}

#[tokio::test]
async fn github_token_maps_to_workflow_principal() {
    let (gh, _fx, v) = setup().await;
    let t = sign(KEY1, Some("test-key-1"), &gh_claims(&gh.uri(), "myorg/app", "me"));
    let p = v.validate(&t).await.unwrap();
    assert_eq!(p.entity_type, "Permitd::Workflow");
    assert_eq!(p.id, "myorg/app");
    assert_eq!(p.issuer, gh.uri());
    assert_eq!(
        p.attrs["workflow_ref"],
        "myorg/app/.github/workflows/deploy.yml@refs/heads/main"
    );
    assert_eq!(p.attrs["environment"], "");
    assert_eq!(p.attrs["actor"], "me");
}

#[tokio::test]
async fn service_token_maps_to_service_principal() {
    let (_gh, fx, v) = setup().await;
    let t = sign(KEY1, Some("test-key-1"), &svc_claims(&fx.uri(), "finxul-ai-backend", 600));
    let p = v.validate(&t).await.unwrap();
    assert_eq!(p.entity_type, "Permitd::Service");
    assert_eq!(p.id, "finxul-ai-backend");
    assert_eq!(p.attrs["issuer"], fx.uri());
    assert_eq!(p.attrs["sub"], "finxul-ai-backend");
}

#[tokio::test]
async fn unknown_issuer_rejected() {
    let (gh, fx, v) = setup().await;
    let t = sign(KEY1, Some("test-key-1"), &svc_claims("https://evil.example", "finxul-ai-backend", 600));
    unauthorized(v.validate(&t).await);
    assert!(gh.received_requests().await.unwrap().is_empty());
    assert!(fx.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn audience_is_per_issuer() {
    let (_gh, fx, v) = setup().await;
    let mut c = svc_claims(&fx.uri(), "finxul-ai-backend", 600);
    c["aud"] = json!("finxul-ai");
    unauthorized(v.validate(&sign(KEY1, Some("test-key-1"), &c)).await);
}

#[tokio::test]
async fn hs256_rejected() {
    let (_gh, fx, v) = setup().await;
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test-key-1".into());
    let t = encode(
        &header,
        &svc_claims(&fx.uri(), "finxul-ai-backend", 600),
        &EncodingKey::from_secret(PUB1),
    )
    .unwrap();
    unauthorized(v.validate(&t).await);
}

#[tokio::test]
async fn missing_kid_rejected() {
    let (_gh, fx, v) = setup().await;
    unauthorized(v.validate(&sign(KEY1, None, &svc_claims(&fx.uri(), "finxul-ai-backend", 600))).await);
}

#[tokio::test]
async fn missing_required_claim_rejected() {
    let (gh, _fx, v) = setup().await;
    let mut c = gh_claims(&gh.uri(), "myorg/app", "me");
    c.as_object_mut().unwrap().remove("actor");
    unauthorized(v.validate(&sign(KEY1, Some("test-key-1"), &c)).await);
}

#[tokio::test]
async fn non_string_claim_rejected() {
    let (gh, _fx, v) = setup().await;
    let mut c = gh_claims(&gh.uri(), "myorg/app", "me");
    c["actor"] = json!(5);
    unauthorized(v.validate(&sign(KEY1, Some("test-key-1"), &c)).await);
}

#[tokio::test]
async fn service_token_lifetime_capped() {
    let (_gh, fx, v) = setup().await;
    let too_long = sign(KEY1, Some("test-key-1"), &svc_claims(&fx.uri(), "finxul-ai-backend", 3601));
    unauthorized(v.validate(&too_long).await);
    let ok = sign(KEY1, Some("test-key-1"), &svc_claims(&fx.uri(), "finxul-ai-backend", 3600));
    v.validate(&ok).await.unwrap();
    // A capped issuer requires iat.
    let mut no_iat = svc_claims(&fx.uri(), "finxul-ai-backend", 600);
    no_iat.as_object_mut().unwrap().remove("iat");
    unauthorized(v.validate(&sign(KEY1, Some("test-key-1"), &no_iat)).await);
}

#[tokio::test]
async fn discovery_issuer_mismatch_rejected() {
    let server = MockServer::start().await;
    mount_discovery(&server, "https://evil", &format!("{}/keys", server.uri())).await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::from_str::<Value>(JWKS1).unwrap()))
        .mount(&server)
        .await;
    let v = MultiIssuerValidator::new(vec![service_issuer(&server.uri())], 3600);
    let t = sign(KEY1, Some("test-key-1"), &svc_claims(&server.uri(), "finxul-ai-backend", 600));
    unauthorized(v.validate(&t).await);
}

#[tokio::test]
async fn jwks_uri_must_be_https_off_loopback() {
    let server = MockServer::start().await;
    mount_discovery(&server, &server.uri(), "http://example.com/keys").await;
    let v = MultiIssuerValidator::new(vec![service_issuer(&server.uri())], 3600);
    let t = sign(KEY1, Some("test-key-1"), &svc_claims(&server.uri(), "finxul-ai-backend", 600));
    unauthorized(v.validate(&t).await);
    // Only the discovery request was made; nothing was fetched from example.com.
    let reqs = server.received_requests().await.unwrap();
    assert!(reqs.iter().all(|r| r.url.path() == "/.well-known/openid-configuration"));
}

#[tokio::test]
async fn unknown_kid_refetches_once_per_minute() {
    let server = MockServer::start().await;
    mount_discovery(&server, &server.uri(), &format!("{}/keys", server.uri())).await;
    let v = MultiIssuerValidator::new(vec![service_issuer(&server.uri())], 3600);

    // First the JWKS only has key 1.
    let first = Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::from_str::<Value>(JWKS1).unwrap()))
        .mount_as_scoped(&server)
        .await;
    v.validate(&sign(KEY1, Some("test-key-1"), &svc_claims(&server.uri(), "finxul-ai-backend", 600)))
        .await
        .unwrap();
    drop(first);

    // Key rollover: the JWKS now also has key 2.
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_both()))
        .mount(&server)
        .await;
    v.validate(&sign(KEY2, Some("test-key-2"), &svc_claims(&server.uri(), "finxul-ai-backend", 600)))
        .await
        .unwrap();
    let keys_fetches = || async {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/keys")
            .count()
    };
    assert_eq!(keys_fetches().await, 2);

    // Another unknown kid within 60 s: rejected without another fetch.
    unauthorized(
        v.validate(&sign(KEY2, Some("nope"), &svc_claims(&server.uri(), "finxul-ai-backend", 600)))
            .await,
    );
    assert_eq!(keys_fetches().await, 2);
}

#[tokio::test]
async fn failed_refresh_backs_off() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let v = MultiIssuerValidator::new(vec![service_issuer(&server.uri())], 3600);
    let t = sign(KEY1, Some("test-key-1"), &svc_claims(&server.uri(), "finxul-ai-backend", 600));
    for _ in 0..3 {
        unauthorized(v.validate(&t).await);
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1, "one attempt, then back off");
}

#[tokio::test]
async fn jwks_redirects_not_followed() {
    let server = MockServer::start().await;
    mount_discovery(&server, &server.uri(), &format!("{}/keys", server.uri())).await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", format!("{}/real", server.uri())))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/real"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::from_str::<Value>(JWKS1).unwrap()))
        .mount(&server)
        .await;
    let v = MultiIssuerValidator::new(vec![service_issuer(&server.uri())], 3600);
    let t = sign(KEY1, Some("test-key-1"), &svc_claims(&server.uri(), "finxul-ai-backend", 600));
    unauthorized(v.validate(&t).await);
}

#[tokio::test]
async fn refresh_does_not_block_other_requests() {
    // A slow issuer must not hold up verification against keys already cached.
    let server = MockServer::start().await;
    mount_discovery(&server, &server.uri(), &format!("{}/keys", server.uri())).await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::from_str::<Value>(JWKS1).unwrap()))
        .mount(&server)
        .await;
    let v = std::sync::Arc::new(MultiIssuerValidator::new(vec![service_issuer(&server.uri())], 3600));
    let good = sign(KEY1, Some("test-key-1"), &svc_claims(&server.uri(), "finxul-ai-backend", 600));
    v.validate(&good).await.unwrap();
    // Make the issuer slow, then trigger an unknown-kid refetch in the background.
    server.reset().await;
    mount_discovery(&server, &server.uri(), &format!("{}/keys", server.uri())).await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::from_str::<Value>(JWKS1).unwrap())
                .set_delay(std::time::Duration::from_secs(3)),
        )
        .mount(&server)
        .await;
    let v2 = v.clone();
    let probe = sign(KEY1, Some("nope"), &svc_claims(&server.uri(), "finxul-ai-backend", 600));
    let bg = tokio::spawn(async move { v2.validate(&probe).await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let started = std::time::Instant::now();
    v.validate(&good).await.unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(1), "{:?}", started.elapsed());
    let _ = bg.await;
}
