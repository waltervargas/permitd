use cedar_policy::{Authorizer, PolicySet, Schema, ValidationMode, Validator};

use crate::error::AppError;

pub struct CedarEngine {
    pub authorizer: Authorizer,
    pub policy_set: PolicySet,
    pub schema: Option<Schema>,
}

impl CedarEngine {
    pub fn from_str(schema_str: &str, policies_str: &str) -> Result<Self, AppError> {
        let (schema, _warnings) = Schema::from_cedarschema_str(schema_str)
            .map_err(|e| AppError::CedarSchema(format!("{}", e)))?;
        let policy_set: PolicySet = policies_str
            .parse()
            .map_err(|e: cedar_policy::ParseErrors| AppError::CedarPolicy(format!("{}", e)))?;
        // Strict validation: a policy that would error at evaluation time is skipped by
        // Cedar, which silently disables forbid guardrails. Refuse to load such policies.
        let result = Validator::new(schema.clone()).validate(&policy_set, ValidationMode::Strict);
        for w in result.validation_warnings() {
            tracing::warn!(warning = %w, "Cedar validation warning");
        }
        if !result.validation_passed() {
            let errors: Vec<String> = result.validation_errors().map(|e| e.to_string()).collect();
            return Err(AppError::CedarPolicy(format!(
                "policy validation failed: {}",
                errors.join("; ")
            )));
        }
        Ok(Self {
            authorizer: Authorizer::new(),
            policy_set,
            schema: Some(schema),
        })
    }

    pub fn load(schema_path: &str, policy_dir: &str) -> Result<Self, AppError> {
        let schema_str = std::fs::read_to_string(schema_path)
            .map_err(|e| AppError::CedarSchema(format!("Failed to read schema: {}", e)))?;
        let mut all_policies = String::new();
        for entry in std::fs::read_dir(policy_dir)
            .map_err(|e| AppError::CedarPolicy(format!("Failed to read policy dir: {}", e)))?
        {
            let entry = entry.map_err(|e| AppError::CedarPolicy(e.to_string()))?;
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "cedar") {
                let content = std::fs::read_to_string(&path).map_err(|e| {
                    AppError::CedarPolicy(format!("Failed to read {}: {}", path.display(), e))
                })?;
                all_policies.push_str(&content);
                all_policies.push('\n');
            }
        }
        Self::from_str(&schema_str, &all_policies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_schema() {
        let schema_str = include_str!("../../schema.cedarschema");
        let engine = CedarEngine::from_str(schema_str, "").unwrap();
        assert!(engine.schema.is_some());
    }

    #[test]
    fn strict_validation_rejects_untyped_attribute_access() {
        let schema = include_str!("../../schema.cedarschema");
        // `actor` does not exist on Permitd::Service, so strict validation must refuse it.
        let p = r#"forbid(principal, action, resource) unless { principal.actor == "x" };"#;
        let err = CedarEngine::from_str(schema, p).err().expect("must reject");
        assert!(err.to_string().contains("actor"), "{err}");
    }

    #[test]
    fn schema_has_service_secret_and_container_tags() {
        let schema = include_str!("../../schema.cedarschema");
        let p = r#"
permit(principal is Permitd::Service, action == Permitd::Action::"secrets:reveal", resource is Permitd::Secret)
  when { principal.sub == "finxul-ai-backend" && resource.name like "finxul-*" };
permit(principal is Permitd::Service, action == Permitd::Action::"containers:restart", resource is Permitd::Container)
  when { resource.hasTag("finxul.ai/project") };"#;
        CedarEngine::from_str(schema, p).unwrap();
    }

    #[test]
    fn test_load_policy() {
        let schema_str = include_str!("../../schema.cedarschema");
        let policy_str = r#"permit(principal is Permitd::Workflow, action == Permitd::Action::"containers:list", resource) when { principal.repository_owner == "myorg" };"#;
        let engine = CedarEngine::from_str(schema_str, policy_str).unwrap();
        assert!(engine.policy_set.policies().count() > 0);
    }
}
