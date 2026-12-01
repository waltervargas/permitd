mod cedar;
mod cli;
mod config;
mod error;
mod jwt;
mod proxy;
mod routing;
mod server;
#[cfg(test)]
mod it_podman;

use clap::Parser;
use cli::{Cli, Commands};
use std::collections::BTreeMap;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { config: config_path } => {
            if let Err(e) = serve(&config_path).await {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Validate {
            schema,
            policies,
            routes,
        } => {
            if let Err(e) = validate(&schema, &policies, routes.as_deref()) {
                eprintln!("Validation failed: {}", e);
                std::process::exit(1);
            }
            println!("Validation passed.");
        }
        Commands::Check {
            config: config_path,
            principal,
            action,
            resource,
            resource_type,
            git_ref,
            owner,
            principal_type,
            attr,
        } => {
            if let Err(e) = check(
                &config_path,
                &principal,
                &action,
                &resource,
                &resource_type,
                &git_ref,
                owner.as_deref(),
                &principal_type,
                &attr,
            ) {
                eprintln!("Check failed: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Routes { mapping, format } => {
            if let Err(e) = list_routes(&mapping, &format) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
    }
}

async fn serve(config_path: &str) -> Result<(), error::AppError> {
    let config = config::AppConfig::load(config_path)?;
    init_logging(&config.logging);

    tracing::info!("Loading Cedar schema and policies...");
    let cedar_engine =
        cedar::engine::CedarEngine::load(&config.cedar.schema_path, &config.cedar.policy_dir)?;

    tracing::info!("Loading route mappings...");
    let route_mapping = routing::mapping::RouteMapping::load(&config.routes.mapping_file)?;
    let route_matcher = routing::matcher::RouteMatcher::new(route_mapping.routes);

    let issuers = config.oidc.issuers()?;
    if config.oidc.is_legacy() {
        tracing::warn!("[oidc] issuer/audience is deprecated; use [[oidc.issuers]]");
    }
    for i in &issuers {
        tracing::info!(issuer = %i.issuer, principal_type = %i.principal_type, audience = %i.audience, "Trusted issuer");
    }
    let jwt_validator =
        jwt::validation::MultiIssuerValidator::new(issuers, config.oidc.jwks_cache_ttl_secs);

    let proxy = proxy::upstream::UnixSocketProxy::new(config.upstream.socket_path.clone());

    let state = Arc::new(server::handler::AppState {
        jwt_validator,
        cedar_engine,
        route_matcher,
        proxy,
        log_authorized: config.logging.log_authorized,
        log_denied: config.logging.log_denied,
        log_jwt_claims: config.logging.log_jwt_claims,
    });

    let app = server::app(state);

    let listener = tokio::net::TcpListener::bind(&config.server.listen_addr)
        .await
        .map_err(|e| {
            error::AppError::Config(format!(
                "Failed to bind {}: {}",
                config.server.listen_addr, e
            ))
        })?;

    tracing::info!("permitd listening on {}", config.server.listen_addr);
    axum::serve(listener, app).await.map_err(error::AppError::Io)
}

fn validate(
    schema_path: &str,
    policy_dir: &str,
    routes_path: Option<&str>,
) -> Result<(), error::AppError> {
    cedar::engine::CedarEngine::load(schema_path, policy_dir)?;
    println!("Cedar schema and policies: OK");
    if let Some(routes) = routes_path {
        routing::mapping::RouteMapping::load(routes)?;
        println!("Route mapping: OK");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check(
    config_path: &str,
    principal: &str,
    action: &str,
    resource: &str,
    resource_type: &str,
    git_ref: &str,
    owner: Option<&str>,
    principal_type: &str,
    extra_attrs: &[String],
) -> Result<(), error::AppError> {
    let config = config::AppConfig::load(config_path)?;
    let engine =
        cedar::engine::CedarEngine::load(&config.cedar.schema_path, &config.cedar.policy_dir)?;
    let mut attrs: BTreeMap<String, String> = match principal_type {
        "Workflow" => {
            let owner = owner.unwrap_or_else(|| principal.split('/').next().unwrap_or(principal));
            [
                ("repository", principal.to_string()),
                ("repository_owner", owner.to_string()),
                ("ref", git_ref.to_string()),
                ("workflow_ref", format!("{principal}/.github/workflows/check.yml@{git_ref}")),
                ("actor", "permitd-check".to_string()),
                ("environment", String::new()),
                ("runner_environment", "self-hosted".to_string()),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect()
        }
        "Service" => [
            ("issuer".to_string(), "https://ai.walt3r.dev".to_string()),
            ("sub".to_string(), principal.to_string()),
        ]
        .into_iter()
        .collect(),
        other => {
            return Err(error::AppError::Config(format!(
                "--principal-type must be Workflow or Service, got {other}"
            )));
        }
    };
    for kv in extra_attrs {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| error::AppError::Config(format!("--attr expects key=value: {kv}")))?;
        attrs.insert(k.to_string(), v.to_string());
    }
    let p = jwt::principal::Principal {
        entity_type: format!("Permitd::{principal_type}"),
        id: principal.to_string(),
        issuer: attrs.get("issuer").cloned().unwrap_or_default(),
        attrs,
    };
    let r = cedar::entities::ResourceRef::new(resource_type, resource);
    match cedar::eval::evaluate(&engine, &p, action, &r, true) {
        Ok(()) => {
            println!(
                "ALLOW: {} -> {} on {}::{}",
                principal, action, resource_type, resource
            );
            Ok(())
        }
        Err(error::AppError::Forbidden) => {
            println!(
                "DENY: {} -> {} on {}::{}",
                principal, action, resource_type, resource
            );
            std::process::exit(1);
        }
        Err(e) => Err(e),
    }
}

fn list_routes(mapping_path: &str, format: &str) -> Result<(), error::AppError> {
    let mapping = routing::mapping::RouteMapping::load(mapping_path)?;
    match format {
        "json" => println!(
            "{}",
            serde_json::to_string_pretty(&mapping.routes)
                .map_err(|e| error::AppError::Config(e.to_string()))?
        ),
        _ => {
            println!(
                "{:<8} {:<50} {:<25} {:<12} EXTRACT",
                "METHOD", "PATTERN", "ACTION", "RESOURCE"
            );
            println!("{}", "-".repeat(110));
            for r in &mapping.routes {
                println!(
                    "{:<8} {:<50} {:<25} {:<12} {}",
                    r.method, r.path_pattern, r.action, r.resource_type, r.resource_from
                );
            }
        }
    }
    Ok(())
}

fn init_logging(config: &config::LoggingConfig) {
    use tracing_subscriber::EnvFilter;
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&config.level));
    match config.format.as_str() {
        "json" => tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init(),
        _ => tracing_subscriber::fmt().with_env_filter(filter).init(),
    }
}
