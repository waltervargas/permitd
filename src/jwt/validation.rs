use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, Validation, decode};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

use crate::config::IssuerConfig;
use crate::error::AppError;
use crate::jwt::jwks::JwksCache;
use crate::jwt::principal::Principal;

struct Issuer {
    config: IssuerConfig,
    jwks: JwksCache,
}

/// Verifies tokens from any configured issuer and maps them to a `Principal`.
pub struct MultiIssuerValidator {
    issuers: Vec<Issuer>,
}

impl MultiIssuerValidator {
    pub fn new(issuers: Vec<IssuerConfig>, ttl_secs: u64) -> Self {
        Self {
            issuers: issuers
                .into_iter()
                .map(|config| Issuer {
                    jwks: JwksCache::discover(&config.issuer, ttl_secs),
                    config,
                })
                .collect(),
        }
    }

    pub async fn validate(&self, token: &str) -> Result<Principal, AppError> {
        // The unverified `iss` is used only to choose which issuer verifies the token.
        let iss = unverified_iss(token).ok_or(AppError::Unauthorized)?;
        let issuer = self
            .issuers
            .iter()
            .find(|i| i.config.issuer == iss)
            .ok_or_else(|| {
                tracing::warn!(iss = %iss.chars().take(200).collect::<String>(), "Unknown token issuer");
                AppError::Unauthorized
            })?;
        let cfg = &issuer.config;

        let header = jsonwebtoken::decode_header(token).map_err(|_| AppError::Unauthorized)?;
        if header.alg != Algorithm::RS256 {
            return Err(AppError::Unauthorized);
        }
        let kid = header.kid.ok_or(AppError::Unauthorized)?;
        let key = issuer.jwks.get_key(&kid).await.ok_or(AppError::Unauthorized)?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&cfg.issuer]);
        validation.set_audience(&[&cfg.audience]);
        validation.validate_nbf = true;
        let mut required = vec!["exp", "iss", "aud"];
        if cfg.max_lifetime_secs.is_some() {
            required.push("iat");
        }
        validation.set_required_spec_claims(&required);
        let claims = decode::<Map<String, Value>>(token, &key, &validation)
            .map_err(|e| {
                tracing::debug!(error = %e, "JWT verification failed");
                AppError::Unauthorized
            })?
            .claims;

        if let Some(max) = cfg.max_lifetime_secs {
            let exp = claims.get("exp").and_then(Value::as_u64);
            let iat = claims.get("iat").and_then(Value::as_u64);
            match (exp, iat) {
                (Some(exp), Some(iat)) if exp >= iat && exp - iat <= max => {}
                _ => return Err(AppError::Unauthorized),
            }
        }

        map_claims(cfg, &claims)
    }
}

fn unverified_iss(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.get("iss")?.as_str().map(str::to_string)
}

fn claim_str(claims: &Map<String, Value>, name: &str) -> Result<Option<String>, AppError> {
    match claims.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(AppError::Unauthorized),
    }
}

fn map_claims(cfg: &IssuerConfig, claims: &Map<String, Value>) -> Result<Principal, AppError> {
    let id = claim_str(claims, &cfg.id_claim)?.ok_or(AppError::Unauthorized)?;
    let mut attrs = BTreeMap::new();
    for (attr, claim) in &cfg.attributes {
        let value = match claim_str(claims, claim)? {
            Some(v) => v,
            None if cfg.optional_attributes.contains(attr) => String::new(),
            None => {
                tracing::warn!(claim = %claim, issuer = %cfg.issuer, "Token is missing a required claim");
                return Err(AppError::Unauthorized);
            }
        };
        attrs.insert(attr.clone(), value);
    }
    Ok(Principal {
        entity_type: cfg.principal_type.clone(),
        id,
        issuer: cfg.issuer.clone(),
        attrs,
    })
}
