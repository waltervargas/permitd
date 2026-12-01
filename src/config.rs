use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub upstream: UpstreamConfig,
    pub oidc: OidcConfig,
    pub cedar: CedarConfig,
    pub routes: RoutesConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
}

fn default_listen_addr() -> String { "0.0.0.0:8080".to_string() }

#[derive(Debug, Deserialize)]
pub struct UpstreamConfig {
    pub socket_path: String,
}

#[derive(Debug, Deserialize)]
pub struct OidcConfig {
    /// Legacy single-issuer form (GitHub Actions). Deprecated: use `[[oidc.issuers]]`.
    #[serde(default)]
    pub issuer: Option<String>,
    /// Legacy audience for `issuer`.
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default = "default_jwks_ttl")]
    pub jwks_cache_ttl_secs: u64,
    #[serde(default)]
    pub issuers: Vec<IssuerConfig>,
}

/// One trusted OIDC issuer and how its tokens become a Cedar principal.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct IssuerConfig {
    pub issuer: String,
    #[serde(default = "default_audience")]
    pub audience: String,
    /// Cedar entity type, e.g. `Permitd::Workflow`.
    pub principal_type: String,
    /// Claim used as the entity id.
    pub id_claim: String,
    /// Cedar attribute name -> claim name.
    pub attributes: BTreeMap<String, String>,
    /// Attributes that become `""` when their claim is absent. All others are required.
    #[serde(default)]
    pub optional_attributes: Vec<String>,
    /// Reject tokens whose `exp - iat` exceeds this.
    #[serde(default)]
    pub max_lifetime_secs: Option<u64>,
}

/// The GitHub Actions mapping used by the legacy `[oidc] issuer = ...` form.
pub fn github_actions_issuer(issuer: &str, audience: &str) -> IssuerConfig {
    let attributes = [
        ("repository", "repository"),
        ("repository_owner", "repository_owner"),
        ("ref", "ref"),
        ("workflow_ref", "job_workflow_ref"),
        ("actor", "actor"),
        ("environment", "environment"),
        ("runner_environment", "runner_environment"),
    ]
    .into_iter()
    .map(|(a, c)| (a.to_string(), c.to_string()))
    .collect();
    IssuerConfig {
        issuer: issuer.to_string(),
        audience: audience.to_string(),
        principal_type: "Permitd::Workflow".to_string(),
        id_claim: "repository".to_string(),
        attributes,
        optional_attributes: vec!["environment".to_string()],
        max_lifetime_secs: None,
    }
}

impl OidcConfig {
    /// The trusted issuers, translating the legacy single-issuer form.
    pub fn issuers(&self) -> Result<Vec<IssuerConfig>, crate::error::AppError> {
        use crate::error::AppError;
        let legacy = self.issuer.is_some() || self.audience.is_some();
        match (legacy, self.issuers.is_empty()) {
            (true, false) => Err(AppError::Config(
                "[oidc] has both legacy `issuer`/`audience` and [[oidc.issuers]]; use only [[oidc.issuers]]".into(),
            )),
            (true, true) => {
                let issuer = self.issuer.as_deref().ok_or_else(|| {
                    AppError::Config("[oidc] `audience` given without `issuer`".into())
                })?;
                let audience = self.audience.clone().unwrap_or_else(default_audience);
                Ok(vec![github_actions_issuer(issuer, &audience)])
            }
            (false, true) => Err(AppError::Config("[oidc] defines no issuer".into())),
            (false, false) => {
                let mut seen = std::collections::HashSet::new();
                for i in &self.issuers {
                    if !seen.insert(i.issuer.as_str()) {
                        return Err(AppError::Config(format!("duplicate issuer {}", i.issuer)));
                    }
                }
                Ok(self.issuers.clone())
            }
        }
    }

    pub fn is_legacy(&self) -> bool {
        self.issuer.is_some()
    }
}

fn default_audience() -> String { "permitd".to_string() }
fn default_jwks_ttl() -> u64 { 3600 }

#[derive(Debug, Deserialize)]
pub struct CedarConfig {
    pub schema_path: String,
    pub policy_dir: String,
}

#[derive(Debug, Deserialize)]
pub struct RoutesConfig {
    pub mapping_file: String,
}

#[derive(Debug, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_format")]
    pub format: String,
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_true")]
    pub log_authorized: bool,
    #[serde(default = "default_true")]
    pub log_denied: bool,
    #[serde(default)]
    pub log_jwt_claims: bool,
}

fn default_log_format() -> String { "json".to_string() }
fn default_log_level() -> String { "info".to_string() }
fn default_true() -> bool { true }

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: default_log_format(),
            level: default_log_level(),
            log_authorized: true,
            log_denied: true,
            log_jwt_claims: false,
        }
    }
}

impl AppConfig {
    pub fn load(path: &str) -> Result<Self, crate::error::AppError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| crate::error::AppError::Config(format!("Failed to read {}: {}", path, e)))?;
        toml::from_str(&content)
            .map_err(|e| crate::error::AppError::Config(format!("Failed to parse config: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_config() {
        let toml_str = r#"
[server]
listen_addr = "0.0.0.0:8080"

[upstream]
socket_path = "/run/podman/podman.sock"

[oidc]
issuer = "https://token.actions.githubusercontent.com"
audience = "permitd"
jwks_cache_ttl_secs = 3600

[cedar]
schema_path = "/etc/permitd/schema.cedarschema"
policy_dir = "/etc/permitd/policies/"

[routes]
mapping_file = "/etc/permitd/routes.toml"

[logging]
format = "json"
level = "info"
log_authorized = true
log_denied = true
log_jwt_claims = false
"#;
        let config: AppConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.server.listen_addr, "0.0.0.0:8080");
        assert_eq!(config.upstream.socket_path, "/run/podman/podman.sock");
        assert_eq!(config.oidc.issuer.as_deref(), Some("https://token.actions.githubusercontent.com"));
        assert_eq!(config.oidc.audience.as_deref(), Some("permitd"));
        assert_eq!(config.cedar.schema_path, "/etc/permitd/schema.cedarschema");
        assert_eq!(config.routes.mapping_file, "/etc/permitd/routes.toml");
        assert_eq!(config.logging.format, "json");
    }

    #[test]
    fn legacy_oidc_config_maps_to_github_issuer() {
        let config: AppConfig = toml::from_str(include_str!("../tests/fixtures/legacy_config.toml")).unwrap();
        assert_eq!(
            config.oidc.issuers().unwrap(),
            vec![github_actions_issuer("https://token.actions.githubusercontent.com", "permitd")]
        );
    }

    const BASE: &str = r#"
[server]
[upstream]
socket_path = "/s"
[cedar]
schema_path = "/a"
policy_dir = "/b"
[routes]
mapping_file = "/c"
"#;

    const MULTI: &str = r#"
[oidc]
jwks_cache_ttl_secs = 3600

[[oidc.issuers]]
issuer = "https://token.actions.githubusercontent.com"
audience = "permitd"
principal_type = "Permitd::Workflow"
id_claim = "repository"
attributes = { repository = "repository", repository_owner = "repository_owner", ref = "ref", workflow_ref = "job_workflow_ref", actor = "actor", environment = "environment", runner_environment = "runner_environment" }
optional_attributes = ["environment"]

[[oidc.issuers]]
issuer = "https://ai.walt3r.dev"
audience = "permitd"
principal_type = "Permitd::Service"
id_claim = "sub"
attributes = { issuer = "iss", sub = "sub" }
max_lifetime_secs = 3600
"#;

    #[test]
    fn multi_issuer_config_parses() {
        let config: AppConfig = toml::from_str(&format!("{BASE}{MULTI}")).unwrap();
        let issuers = config.oidc.issuers().unwrap();
        assert_eq!(issuers.len(), 2);
        assert_eq!(
            issuers[0],
            github_actions_issuer("https://token.actions.githubusercontent.com", "permitd")
        );
        assert_eq!(issuers[1].principal_type, "Permitd::Service");
        assert_eq!(issuers[1].max_lifetime_secs, Some(3600));
    }

    #[test]
    fn mixed_legacy_and_list_is_error() {
        let mixed = MULTI.replace(
            "jwks_cache_ttl_secs = 3600",
            "jwks_cache_ttl_secs = 3600\nissuer = \"https://x\"",
        );
        let config: AppConfig = toml::from_str(&format!("{BASE}{mixed}")).unwrap();
        assert!(config.oidc.issuers().is_err());
    }

    #[test]
    fn no_issuer_is_error() {
        let config: AppConfig =
            toml::from_str(&format!("{BASE}\n[oidc]\njwks_cache_ttl_secs = 5\n")).unwrap();
        assert!(config.oidc.issuers().is_err());
    }

    #[test]
    fn example_config_is_multi_issuer() {
        let config: AppConfig = toml::from_str(include_str!("../examples/config.toml")).unwrap();
        let issuers = config.oidc.issuers().unwrap();
        assert_eq!(issuers.len(), 2);
        assert_eq!(issuers[1].issuer, "https://ai.walt3r.dev");
        assert!(!config.oidc.is_legacy());
    }
}
