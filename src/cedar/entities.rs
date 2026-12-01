use cedar_policy::{
    Entities, Entity, EntityId, EntityTypeName, EntityUid, RestrictedExpression, Schema,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

use crate::error::AppError;
use crate::jwt::principal::Principal;

/// The resource a request acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRef {
    /// Unqualified type, e.g. `Container` (becomes `Permitd::Container`).
    pub type_name: String,
    pub id: String,
    /// Cedar entity tags (container labels).
    pub tags: BTreeMap<String, String>,
}

impl ResourceRef {
    pub fn new(type_name: &str, id: &str) -> Self {
        Self {
            type_name: type_name.to_string(),
            id: id.to_string(),
            tags: BTreeMap::new(),
        }
    }

    pub fn uid(&self) -> Result<EntityUid, AppError> {
        uid(&format!("Permitd::{}", self.type_name), &self.id)
    }
}

pub fn uid(type_name: &str, id: &str) -> Result<EntityUid, AppError> {
    let t = EntityTypeName::from_str(type_name)
        .map_err(|e| AppError::CedarPolicy(format!("Invalid entity type {type_name}: {e}")))?;
    Ok(EntityUid::from_type_name_and_id(t, EntityId::new(id)))
}

pub fn principal_uid(p: &Principal) -> Result<EntityUid, AppError> {
    uid(&p.entity_type, &p.id)
}

pub fn build_entities(
    p: &Principal,
    r: &ResourceRef,
    schema: Option<&Schema>,
) -> Result<(EntityUid, Entities), AppError> {
    let principal_uid = principal_uid(p)?;
    let attrs: HashMap<String, RestrictedExpression> = p
        .attrs
        .iter()
        .map(|(k, v)| (k.clone(), RestrictedExpression::new_string(v.clone())))
        .collect();
    let principal = Entity::new(principal_uid.clone(), attrs, HashSet::new())
        .map_err(|e| AppError::CedarPolicy(format!("Failed to create principal: {e}")))?;

    let resource_attrs = HashMap::from([(
        "name".to_string(),
        RestrictedExpression::new_string(r.id.clone()),
    )]);
    let tags: HashMap<String, RestrictedExpression> = r
        .tags
        .iter()
        .map(|(k, v)| (k.clone(), RestrictedExpression::new_string(v.clone())))
        .collect();
    let resource = Entity::new_with_tags(r.uid()?, resource_attrs, HashSet::new(), tags)
        .map_err(|e| AppError::CedarPolicy(format!("Failed to create resource: {e}")))?;

    let entities = Entities::from_entities([principal, resource], schema)
        .map_err(|e| AppError::CedarPolicy(format!("Failed to create entities: {e}")))?;
    Ok((principal_uid, entities))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn workflow(repo: &str) -> Principal {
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

    #[test]
    fn test_build_entities() {
        let (uid, _entities) =
            build_entities(&workflow("myorg/app"), &ResourceRef::new("Container", "test"), None)
                .unwrap();
        assert!(uid.to_string().contains("myorg/app"));
    }

    #[test]
    fn principal_not_matching_schema_is_rejected() {
        let schema = cedar_policy::Schema::from_cedarschema_str(include_str!("../../schema.cedarschema"))
            .unwrap()
            .0;
        let mut p = workflow("myorg/app");
        p.attrs.remove("actor");
        assert!(build_entities(&p, &ResourceRef::new("Container", "x"), Some(&schema)).is_err());
    }
}
