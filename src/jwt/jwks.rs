use jsonwebtoken::jwk::JwkSet;
use reqwest::Client;
use serde::Deserialize;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use crate::error::AppError;

/// Minimum interval between refetches triggered by an unknown `kid`.
const UNKNOWN_KID_REFETCH: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// JWKS for one issuer, located through OIDC discovery and cached.
pub struct JwksCache {
    issuer: String,
    client: Client,
    ttl: Duration,
    state: Mutex<CacheState>,
}

struct CacheState {
    keys: JwkSet,
    fetched_at: Option<Instant>,
    last_unknown_kid_fetch: Option<Instant>,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

impl JwksCache {
    /// Discovery happens lazily, on the first key lookup.
    pub fn discover(issuer: &str, ttl_secs: u64) -> Self {
        Self {
            issuer: issuer.to_string(),
            client: Client::builder()
                .timeout(HTTP_TIMEOUT)
                .build()
                .expect("reqwest client"),
            ttl: Duration::from_secs(ttl_secs),
            state: Mutex::new(CacheState {
                keys: JwkSet { keys: vec![] },
                fetched_at: None,
                last_unknown_kid_fetch: None,
            }),
        }
    }

    pub async fn get_key(&self, kid: &str) -> Option<jsonwebtoken::DecodingKey> {
        let mut st = self.state.lock().await;
        let stale = st.fetched_at.is_none_or(|t| t.elapsed() >= self.ttl);
        if stale {
            self.refresh(&mut st).await;
        }
        if let Some(k) = Self::find_key(&st.keys, kid) {
            return Some(k);
        }
        // Unknown kid: maybe a key rollover. Refetch, at most once per minute.
        if !stale
            && st
                .last_unknown_kid_fetch
                .is_none_or(|t| t.elapsed() >= UNKNOWN_KID_REFETCH)
        {
            st.last_unknown_kid_fetch = Some(Instant::now());
            self.refresh(&mut st).await;
            return Self::find_key(&st.keys, kid);
        }
        None
    }

    /// On failure the previous keys are kept.
    async fn refresh(&self, st: &mut CacheState) {
        match self.fetch().await {
            Ok(keys) => {
                st.keys = keys;
                st.fetched_at = Some(Instant::now());
            }
            Err(e) => tracing::warn!(issuer = %self.issuer, error = %e, "JWKS refresh failed"),
        }
    }

    async fn fetch(&self) -> Result<JwkSet, AppError> {
        let base = self.issuer.trim_end_matches('/');
        let url = format!("{base}/.well-known/openid-configuration");
        let disc: Discovery = self.get_json(&url).await?;
        if disc.issuer != self.issuer {
            return Err(AppError::JwksFetch(format!(
                "discovery issuer {:?} does not match configured issuer",
                disc.issuer
            )));
        }
        check_jwks_uri(&disc.jwks_uri)?;
        self.get_json(&disc.jwks_uri).await
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<T, AppError> {
        let resp = self
            .client
            .get(url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| AppError::JwksFetch(e.without_url().to_string()))?;
        resp.json::<T>()
            .await
            .map_err(|e| AppError::JwksFetch(e.without_url().to_string()))
    }

    fn find_key(jwks: &JwkSet, kid: &str) -> Option<jsonwebtoken::DecodingKey> {
        jwks.keys
            .iter()
            .find(|k| k.common.key_id.as_deref() == Some(kid))
            .and_then(|jwk| jsonwebtoken::DecodingKey::from_jwk(jwk).ok())
    }
}

/// `jwks_uri` must be https, except on loopback (tests).
fn check_jwks_uri(uri: &str) -> Result<(), AppError> {
    let url = reqwest::Url::parse(uri).map_err(|e| AppError::JwksFetch(e.to_string()))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1") | Some("localhost"));
    if url.scheme() == "https" || (url.scheme() == "http" && loopback) {
        Ok(())
    } else {
        Err(AppError::JwksFetch(format!("jwks_uri must be https: {uri}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwks_uri_scheme_rules() {
        assert!(check_jwks_uri("https://example.com/keys").is_ok());
        assert!(check_jwks_uri("http://127.0.0.1:9/keys").is_ok());
        assert!(check_jwks_uri("http://localhost/keys").is_ok());
        assert!(check_jwks_uri("http://example.com/keys").is_err());
        assert!(check_jwks_uri("file:///etc/passwd").is_err());
    }
}
