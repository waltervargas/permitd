//! Integration test against the real rootless podman socket. Runs only with PERMITD_IT=1.
//! Everything it creates is named `finxul-it<rand>`/`it<rand>-*` and labelled finxul.ai/test=1.

use axum::http::StatusCode;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use std::path::PathBuf;

use crate::proxy::upstream::UnixSocketProxy;
use crate::server::test_harness::{Harness, ROUTES};

const ALPINE: &str =
    "docker.io/library/alpine@sha256:2d8a11041a92082ba21e364dec73559ce44f1de69b60fa68315f6d3774e59117";
const P: &str = "/v5.0.0/libpod";

fn socket() -> PathBuf {
    PathBuf::from(std::env::var("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR")).join("podman/podman.sock")
}

/// run/policies with the production Finxul issuer swapped for the mock's placeholder.
fn policies() -> String {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/run/policies");
    let mut out = String::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "cedar") {
            out.push_str(&std::fs::read_to_string(p).unwrap());
            out.push('\n');
        }
    }
    out.replace("https://ai.walt3r.dev", "{FINXUL_ISSUER}")
}

fn rand6() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..6).map(|i| alphabet[((n >> (i * 5)) % 36) as usize] as char).collect()
}

/// A direct request to podman, bypassing permitd.
async fn direct(method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let proxy = UnixSocketProxy::new(socket().to_string_lossy().into_owned());
    let bytes = body.map(|b| b.to_string()).unwrap_or_default();
    let req = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "d")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(bytes)).map_err(|never| match never {}).boxed())
        .unwrap();
    let resp = proxy.forward(req).await.unwrap();
    let status = resp.status().as_u16();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn cleanup(id: &str) {
    for c in [format!("it{id}-consumer"), format!("it{id}-plain"), format!("waltervargas-pong-it{id}")] {
        direct("DELETE", &format!("{P}/containers/{c}?force=true&timeout=0"), None).await;
    }
    direct("DELETE", &format!("{P}/volumes/finxul-it{id}-v?force=true"), None).await;
    direct("DELETE", &format!("{P}/secrets/finxul-ai-it{id}-p"), None).await;
}

async fn scenario(id: String) {
    let h = Harness::start_with_upstream(&policies(), ROUTES, Some(socket())).await;
    let fx = h.finxul_token("finxul-ai-backend");
    let pong = h.gh_token("waltervargas/pong", "waltervargas");
    let secret = format!("finxul-ai-it{id}-p");

    // 1. Finxul creates the project key secret.
    let labels = urlencode(r#"{"finxul.ai/test":"1"}"#);
    let (s, b) = h
        .send("POST", &format!("{P}/secrets/create?name={secret}&replace=true&labels={labels}"), Some(&fx), "sk-test")
        .await;
    assert_eq!(s, StatusCode::OK, "secret create: {b}");

    // 2. Finxul can read it back; 3. a workflow can't.
    let reveal = format!("{P}/secrets/{secret}/json?showsecret=true");
    let (s, body) = h.send("GET", &reveal, Some(&fx), "").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["SecretData"], "sk-test");
    assert_eq!(h.send("GET", &reveal, Some(&pong), "").await.0, StatusCode::FORBIDDEN);

    // 4. Finxul restarts a labelled consumer (stop + start).
    let consumer = format!("it{id}-consumer");
    let (s, _) = direct("POST", &format!("{P}/containers/create"), Some(json!({
        "name": consumer, "image": ALPINE, "command": ["sleep", "300"],
        "labels": {"finxul.ai/project": "it/p", "finxul.ai/test": "1"}
    }))).await;
    assert_eq!(s, 201, "consumer create");
    assert!(direct("POST", &format!("{P}/containers/{consumer}/start"), None).await.0 < 300);
    let (s, _) = h.send("POST", &format!("{P}/containers/{consumer}/stop?timeout=1"), Some(&fx), "").await;
    assert_eq!(s, StatusCode::NO_CONTENT, "finxul stop consumer");
    let (s, _) = h.send("POST", &format!("{P}/containers/{consumer}/start"), Some(&fx), "").await;
    assert_eq!(s, StatusCode::NO_CONTENT, "finxul start consumer");

    // 5. ...but not an unlabelled container.
    let plain = format!("it{id}-plain");
    let (s, _) = direct("POST", &format!("{P}/containers/create"), Some(json!({
        "name": plain, "image": ALPINE, "command": ["sleep", "300"], "labels": {"finxul.ai/test": "1"}
    }))).await;
    assert_eq!(s, 201);
    let (s, _) = h.send("POST", &format!("{P}/containers/{plain}/stop?timeout=1"), Some(&fx), "").await;
    assert_eq!(s, StatusCode::FORBIDDEN, "finxul stop unlabelled");

    // 6. Finxul creates a volume (body field "Name", as finxul-podman sends it).
    let body = json!({"Name": format!("finxul-it{id}-v"), "Label": {"finxul.ai/test": "1"}}).to_string();
    let (s, _) = h.send("POST", &format!("{P}/volumes/create"), Some(&fx), body).await;
    assert_eq!(s, StatusCode::CREATED, "volume create");

    // 7. A workflow can't mount the project key without a secrets:use permit.
    let body = json!({
        "name": format!("waltervargas-pong-it{id}"), "image": ALPINE,
        "secret_env": {"K": secret}, "labels": {"finxul.ai/test": "1"}
    })
    .to_string();
    let (s, _) = h.send("POST", &format!("{P}/containers/create"), Some(&pong), body).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "pong mount finxul key");
    assert_eq!(
        direct("GET", &format!("{P}/containers/waltervargas-pong-it{id}/exists"), None).await.0,
        404
    );
}

fn urlencode(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

#[tokio::test]
async fn it_podman_secrets_and_restarts_through_permitd() {
    if std::env::var("PERMITD_IT").as_deref() != Ok("1") {
        eprintln!("skipped: PERMITD_IT unset");
        return;
    }
    let id = rand6();
    let result = tokio::spawn(scenario(id.clone())).await;
    cleanup(&id).await;
    if let Err(e) = result {
        std::panic::resume_unwind(e.into_panic());
    }
}
