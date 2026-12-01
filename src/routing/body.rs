use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::Value;
use std::fmt;

use crate::error::AppError;

/// Normalize a JSON object key the way Go's `encoding/json` matches field names
/// (case-insensitive, Unicode simple folding). For ASCII field names the only
/// non-ASCII runes that fold onto ASCII letters are U+017F (ſ -> s) and U+212A (K -> k).
pub fn fold_key(k: &str) -> String {
    k.chars()
        .map(|c| match c {
            '\u{17F}' => 's',
            '\u{212A}' => 'k',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// A JSON object's entries in order, keeping duplicate keys (serde_json's Map would drop them).
#[derive(Debug)]
pub struct Entries(pub Vec<(String, Value)>);

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Entries;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Entries, A::Error> {
                let mut out = Vec::new();
                while let Some((k, v)) = m.next_entry::<String, Value>()? {
                    out.push((k, v));
                }
                Ok(Entries(out))
            }
        }
        d.deserialize_map(V)
    }
}

impl Entries {
    pub fn parse(body: &[u8]) -> Result<Entries, AppError> {
        serde_json::from_slice(body)
            .map_err(|e| AppError::BadRequest(format!("body is not a JSON object: {e}")))
    }

    /// The single entry whose key folds to `key`'s fold. Several are ambiguous (Go keeps the last).
    pub fn field(&self, key: &str) -> Result<Option<&Value>, AppError> {
        let want = fold_key(key);
        let mut hits = self.0.iter().filter(|(k, _)| fold_key(k) == want);
        let first = hits.next().map(|(_, v)| v);
        if hits.next().is_some() {
            return Err(AppError::BadRequest(format!("ambiguous body field {key:?}")));
        }
        Ok(first)
    }
}

/// A top-level string field, matched as podman (Go) matches it.
pub fn json_string_field(body: &[u8], key: &str) -> Result<Option<String>, AppError> {
    match Entries::parse(body)?.field(key)? {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(AppError::BadRequest(format!("body field {key:?} is not a string"))),
    }
}

/// Every secret a libpod container-create body would mount: `secrets[].Source`
/// and every value of `secret_env` (podman v5.4.2 `pkg/specgen`). Keys are matched
/// as Go matches them; ambiguity or a non-string reference is a bad request.
pub fn container_secret_refs(body: &[u8]) -> Result<Vec<String>, AppError> {
    let top = Entries::parse(body)?;
    let mut refs = Vec::new();
    match top.field("secrets")? {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                let entries = Entries::parse(item.to_string().as_bytes())?;
                match entries.field("source")? {
                    Some(Value::String(s)) => refs.push(s.clone()),
                    // A secret without a source names nothing podman can resolve; refuse it.
                    _ => return Err(AppError::BadRequest("secrets[] entry without a string Source".into())),
                }
            }
        }
        Some(_) => return Err(AppError::BadRequest("`secrets` is not an array".into())),
    }
    match top.field("secret_env")? {
        None | Some(Value::Null) => {}
        Some(obj @ Value::Object(_)) => {
            // Re-parse to keep duplicate env names visible (they would override each other in Go).
            let entries = Entries::parse(obj.to_string().as_bytes())?;
            for (_, v) in &entries.0 {
                match v {
                    Value::String(s) => refs.push(s.clone()),
                    _ => return Err(AppError::BadRequest("`secret_env` value is not a string".into())),
                }
            }
        }
        Some(_) => return Err(AppError::BadRequest("`secret_env` is not an object".into())),
    }
    Ok(refs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::AppError;

    fn bad(r: Result<impl std::fmt::Debug, AppError>) {
        assert!(matches!(r, Err(AppError::BadRequest(_))), "{r:?}");
    }

    #[test]
    fn body_field_case_variants_are_ambiguous() {
        bad(json_string_field(br#"{"name":"finxul-a","Name":"evil"}"#, "name"));
    }

    #[test]
    fn exact_duplicate_keys_are_ambiguous() {
        bad(json_string_field(br#"{"name":"finxul-a","name":"evil"}"#, "name"));
    }

    #[test]
    fn body_field_unicode_fold_matches_go() {
        assert_eq!(fold_key("ſecret_env"), fold_key("secret_env"));
        assert_eq!(fold_key("\u{212A}ey"), "key");
        bad(json_string_field(br#"{"name":"a","nAmE":"b"}"#, "name"));
        // Go would fill one field from both keys; permitd must see that as ambiguous.
        bad(json_string_field("{\"nake\":\"a\",\"na\u{212A}e\":\"c\"}".as_bytes(), "nake"));
        bad(json_string_field("{\"secret\":\"a\",\"\u{17F}ecret\":\"c\"}".as_bytes(), "secret"));
    }

    #[test]
    fn body_capitalized_key_found() {
        assert_eq!(
            json_string_field(br#"{"Name":"finxul-x-pgdata","Label":{}}"#, "name").unwrap().as_deref(),
            Some("finxul-x-pgdata")
        );
        assert_eq!(json_string_field(br#"{"image":"x"}"#, "name").unwrap(), None);
    }

    #[test]
    fn body_non_object_rejected() {
        bad(json_string_field(b"[]", "name"));
        bad(json_string_field(b"not json", "name"));
        bad(json_string_field(br#"{"name":5}"#, "name"));
    }

    #[test]
    fn secret_refs_collected() {
        let refs = container_secret_refs(
            br#"{"name":"x","secrets":[{"Source":"a","Target":"t"},{"source":"b"}],"secret_env":{"K":"c","L":"d"}}"#,
        )
        .unwrap();
        assert_eq!(refs, vec!["a", "b", "c", "d"]);
        assert!(container_secret_refs(br#"{"name":"x"}"#).unwrap().is_empty());
        bad(container_secret_refs(br#"{"secrets":[{"Source":"a","SOURCE":"b"}]}"#));
        bad(container_secret_refs(br#"{"secrets":[{"target":"a"}]}"#));
        bad(container_secret_refs(br#"{"secret_env":{"K":5}}"#));
        bad(container_secret_refs(br#"{"secret_env":[]}"#));
    }
}
