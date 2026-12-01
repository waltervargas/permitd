use std::collections::BTreeMap;

/// A verified token, mapped to a Cedar principal by its issuer's config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Cedar entity type, e.g. `Permitd::Workflow`.
    pub entity_type: String,
    /// Entity id (value of the issuer's `id_claim`).
    pub id: String,
    /// The `iss` the token was verified against.
    pub issuer: String,
    /// Cedar attribute name -> string value.
    pub attrs: BTreeMap<String, String>,
}
