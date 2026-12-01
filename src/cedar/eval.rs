use cedar_policy::{Context, Decision, Request};

use crate::cedar::engine::CedarEngine;
use crate::cedar::entities::{ResourceRef, build_entities, uid};
use crate::error::AppError;
use crate::jwt::principal::Principal;

pub fn evaluate(
    engine: &CedarEngine,
    p: &Principal,
    action: &str,
    r: &ResourceRef,
    log_denied: bool,
) -> Result<(), AppError> {
    let (principal_uid, entities) = build_entities(p, r, engine.schema.as_ref())?;
    let action_uid = uid("Permitd::Action", action)?;
    let request = Request::new(
        principal_uid,
        action_uid,
        r.uid()?,
        Context::empty(),
        engine.schema.as_ref(),
    )
    .map_err(|e| AppError::CedarPolicy(format!("Invalid request: {e}")))?;

    let response = engine
        .authorizer
        .is_authorized(&request, &engine.policy_set, &entities);
    let errors: Vec<String> = response.diagnostics().errors().map(|e| e.to_string()).collect();
    if !errors.is_empty() {
        // Cedar skips a policy that errors, which can drop a forbid. Any error denies.
        tracing::error!(
            principal = %p.id,
            action = %action,
            resource_id = %r.id,
            policy_errors = ?errors,
            "Cedar policy evaluation errors; denying"
        );
        return Err(AppError::Forbidden);
    }
    match response.decision() {
        Decision::Allow => Ok(()),
        Decision::Deny => {
            if log_denied {
                let reasons: Vec<String> =
                    response.diagnostics().reason().map(|id| id.to_string()).collect();
                tracing::warn!(
                    principal = %p.id,
                    principal_type = %p.entity_type,
                    actor = %p.attrs.get("actor").map(String::as_str).unwrap_or(""),
                    action = %action,
                    resource_type = %r.type_name,
                    resource_id = %r.id,
                    matching_policies = ?reasons,
                    policy_errors = ?errors,
                    "Authorization denied"
                );
            }
            Err(AppError::Forbidden)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cedar::engine::CedarEngine;

    fn workflow(repo: &str) -> Principal {
        Principal {
            entity_type: "Permitd::Workflow".into(),
            id: repo.into(),
            issuer: "https://token.actions.githubusercontent.com".into(),
            attrs: [
                ("repository", repo),
                ("repository_owner", repo.split('/').next().unwrap()),
                ("ref", "refs/heads/main"),
                ("workflow_ref", "x"),
                ("actor", "username"),
                ("environment", ""),
                ("runner_environment", "github-hosted"),
            ]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        }
    }

    const POLICY: &str = r#"permit(principal is Permitd::Workflow, action == Permitd::Action::"containers:list", resource) when { principal.repository_owner == "myorg" };"#;

    #[test]
    fn test_permit_matching_policy() {
        let engine = CedarEngine::from_str(include_str!("../../schema.cedarschema"), POLICY).unwrap();
        let r = evaluate(&engine, &workflow("myorg/app"), "containers:list", &ResourceRef::new("Container", "*"), true);
        assert!(r.is_ok(), "Expected permit, got: {r:?}");
    }

    #[test]
    fn test_deny_no_matching_policy() {
        let engine = CedarEngine::from_str(include_str!("../../schema.cedarschema"), POLICY).unwrap();
        let r = evaluate(&engine, &workflow("otherorg/app"), "containers:list", &ResourceRef::new("Container", "*"), true);
        assert!(r.is_err());
    }

    #[test]
    fn evaluation_error_denies() {
        // Strict validation accepts Long overflow; Cedar skips an erroring forbid.
        let policies = r#"
permit(principal, action, resource);
forbid(principal, action, resource) when { 9223372036854775807 + 1 > 0 };"#;
        let engine = CedarEngine::from_str(include_str!("../../schema.cedarschema"), policies).unwrap();
        let r = evaluate(&engine, &workflow("myorg/app"), "containers:list", &ResourceRef::new("Container", "*"), true);
        assert!(matches!(r, Err(AppError::Forbidden)), "{r:?}");
    }
}
