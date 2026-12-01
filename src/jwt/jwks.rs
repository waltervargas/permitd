use jsonwebtoken::jwk::JwkSet;
use reqwest::Client;
use serde::Deserialize;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};

use crate::error::AppError;

/// Minimum interval between refetches triggered by an unknown `kid`.
const UNKNOWN_KID_REFETCH: Duration = Duration::from_secs(60);
/// After any refresh attempt (failed or not), wait this long before retrying a stale cache.
const REFRESH_BACKOFF: Duration = Duration::from_secs(30);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// JWKS for one issuer, located through OIDC discovery and cached.
///
/// Keys sit behind an `RwLock` that is never held across network I/O. At most one
/// refresh runs at a time (`refresh` mutex); while it runs, other requests verify
/// against the cached keys instead of queueing behind the fetch. Only the very
/// first lookup, with nothing cached yet, waits for it.
pub struct JwksCache {
    issuer: String,
    client: Client,
    ttl: Duration,
    keys: RwLock<Cached>,
    refresh: Mutex<RefreshState>,
}

struct Cached {
    keys: JwkSet,
    fetched_at: Option<Instant>,
}

#[derive(Default)]
struct RefreshState {
    last_attempt: Option<Instant>,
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
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("reqwest client"),
            ttl: Duration::from_secs(ttl_secs),
            keys: RwLock::new(Cached {
                keys: JwkSet { keys: vec![] },
                fetched_at: None,
            }),
            refresh: Mutex::new(RefreshState::default()),
        }
    }

    pub async fn get_key(&self, kid: &str) -> Option<jsonwebtoken::DecodingKey> {
        let (found, stale, never) = {
            let c = self.keys.read().await;
            (
                Self::find_key(&c.keys, kid),
                c.fetched_at.is_none_or(|t| t.elapsed() >= self.ttl),
                c.fetched_at.is_none(),
            )
        };
        if found.is_some() && !stale {
            return found;
        }
        // A refresh may help. Never queue behind one in progress unless nothing is cached.
        let mut rs = if never {
            self.refresh.lock().await
        } else {
            match self.refresh.try_lock() {
                Ok(rs) => rs,
                Err(_) => return found,
            }
        };
        // Re-check: a refresh may have finished while we waited.
        {
            let c = self.keys.read().await;
            let fresh = c.fetched_at.is_some_and(|t| t.elapsed() < self.ttl);
            if fresh && let Some(k) = Self::find_key(&c.keys, kid) {
                return Some(k);
            }
        }
        let backing_off = rs.last_attempt.is_some_and(|t| t.elapsed() < REFRESH_BACKOFF);
        let should_fetch = if stale {
            !backing_off
        } else {
            // Fresh cache, unknown kid: maybe a key rollover. At most once a minute.
            rs.last_unknown_kid_fetch
                .is_none_or(|t| t.elapsed() >= UNKNOWN_KID_REFETCH)
        };
        if !should_fetch {
            return found;
        }
        if !stale {
            rs.last_unknown_kid_fetch = Some(Instant::now());
        }
        rs.last_attempt = Some(Instant::now());
        match self.fetch().await {
            Ok(keys) => {
                let mut c = self.keys.write().await;
                c.keys = keys;
                c.fetched_at = Some(Instant::now());
                Self::find_key(&c.keys, kid)
            }
            Err(e) => {
                // Keep serving the previous keys.
                tracing::warn!(issuer = %self.issuer, error = %e, "JWKS refresh failed");
                found
            }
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
            .map_err(|e| AppError::JwksFetch(e.without_url().to_string()))?;
        if !resp.status().is_success() {
            return Err(AppError::JwksFetch(format!("HTTP {}", resp.status())));
        }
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
