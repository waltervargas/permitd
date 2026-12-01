use percent_encoding::percent_decode_str;

use crate::error::AppError;

/// Query parameters decoded the way Go's `url.ParseQuery` decodes them.
#[derive(Debug, Clone, Default)]
pub struct QueryParams {
    pairs: Vec<(String, String)>,
}

/// Percent-decode a query component (`+` is a space). Invalid escapes or non-UTF-8 are errors.
fn decode_component(raw: &str) -> Result<String, AppError> {
    let spaced = raw.replace('+', " ");
    decode_percent(&spaced)
}

/// Strict percent-decoding: `%` must be followed by two hex digits; result must be UTF-8.
pub fn decode_percent(raw: &str) -> Result<String, AppError> {
    let bytes = raw.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%'
            && !(bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
        {
            return Err(AppError::BadRequest(format!("invalid percent-escape in {raw:?}")));
        }
    }
    percent_decode_str(raw)
        .decode_utf8()
        .map(|c| c.into_owned())
        .map_err(|_| AppError::BadRequest(format!("{raw:?} is not UTF-8 after decoding")))
}

impl QueryParams {
    pub fn parse(raw: &str) -> Result<QueryParams, AppError> {
        if raw.contains(';') {
            // Go rejects `;` separators; podman would drop the pair.
            return Err(AppError::BadRequest("`;` in query string".into()));
        }
        let mut pairs = Vec::new();
        for part in raw.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            pairs.push((decode_component(k)?, decode_component(v)?));
        }
        Ok(QueryParams { pairs })
    }

    /// The value of `key` (exact, decoded). More than one value is ambiguous: podman's
    /// decoder keeps the last one, so permitd refuses rather than authorize the first.
    pub fn single(&self, key: &str) -> Result<Option<String>, AppError> {
        let mut values = self.pairs.iter().filter(|(k, _)| k == key);
        let first = values.next().map(|(_, v)| v.clone());
        if values.next().is_some() {
            return Err(AppError::BadRequest(format!("duplicate query parameter {key:?}")));
        }
        Ok(first)
    }

    /// Whether `key` is present, comparing decoded keys case-insensitively.
    pub fn has_key(&self, key: &str) -> bool {
        self.pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::AppError;

    #[test]
    fn duplicate_query_param_rejected() {
        let q = QueryParams::parse("name=finxul-ai-ok&name=evil").unwrap();
        assert!(matches!(q.single("name"), Err(AppError::BadRequest(_))));
    }

    #[test]
    fn query_values_percent_decoded() {
        let q = QueryParams::parse("name=finxul%2Dai%2Dx&a=b+c").unwrap();
        assert_eq!(q.single("name").unwrap().as_deref(), Some("finxul-ai-x"));
        assert_eq!(q.single("a").unwrap().as_deref(), Some("b c"));
        assert_eq!(q.single("missing").unwrap(), None);
    }

    #[test]
    fn has_key_decodes_and_ignores_case() {
        assert!(QueryParams::parse("show%73ecret=1").unwrap().has_key("showsecret"));
        assert!(QueryParams::parse("ShowSecret=1").unwrap().has_key("showsecret"));
        assert!(QueryParams::parse("showsecret").unwrap().has_key("showsecret"));
        assert!(!QueryParams::parse("x=showsecret").unwrap().has_key("showsecret"));
    }

    #[test]
    fn malformed_query_rejected() {
        // Go's url.ParseQuery rejects these pairs; podman would drop them, permitd must not guess.
        assert!(QueryParams::parse("name=%zz").is_err());
        assert!(QueryParams::parse("name=a;name=b").is_err());
        assert!(QueryParams::parse("name=%ff").is_err()); // not UTF-8
    }
}
