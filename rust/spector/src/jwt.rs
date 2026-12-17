//! JSON Web Tokens signed with HMAC-SHA256, for a program whose signing secret the verifier
//! knows: one it set itself (a start remedy's or a seeded setting's value), or one the source
//! hard-codes. A token the program accepts is a session like one sign-in opens; whether the
//! attack behind it worked is still decided by the oracles.

use sha2::{Digest, Sha256};

const BLOCK: usize = 64;

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| block.iter().map(|key| key ^ byte).collect::<Vec<u8>>();
    let inner = Sha256::new().chain_update(pad(0x36)).chain_update(message).finalize();
    let outer = Sha256::new().chain_update(pad(0x5c)).chain_update(inner).finalize();
    outer.into()
}

fn base64url(bytes: &[u8]) -> String {
    crate::util::base64_encode(bytes).replace('+', "-").replace('/', "_").trim_end_matches('=').to_string()
}

/// A compact HS256 token of `claims`, signed with `secret`.
pub fn sign(claims: &serde_json::Value, secret: &[u8]) -> String {
    let header = base64url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = base64url(claims.to_string().as_bytes());
    let signed = format!("{header}.{payload}");
    let signature = base64url(&hmac_sha256(secret, signed.as_bytes()));
    format!("{signed}.{signature}")
}

/// An unsigned token (`alg: none`, empty signature): what a verifier that allows the `none`
/// algorithm, or never checks, accepts.
pub fn unsigned(claims: &serde_json::Value) -> String {
    let header = base64url(br#"{"alg":"none","typ":"JWT"}"#);
    format!("{header}.{}.", base64url(claims.to_string().as_bytes()))
}

/// Whether a setting's name says it holds a signing secret.
fn secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ["JWT", "SECRET", "SIGNING", "TOKEN_KEY", "AUTH_KEY", "SESSION_KEY", "HMAC"].iter().any(|word| upper.contains(word))
}

/// The first string literal in `text` (`"…"` or `b"…"`), without escapes.
fn literal(text: &str) -> Option<String> {
    let start = text.find('"')?;
    let rest = &text[start + 1..];
    let end = rest.find('"')?;
    let value = &rest[..end];
    (!value.is_empty() && value.len() <= 200 && !value.contains('\\') && !value.contains('{')).then(|| value.to_string())
}

/// The text of the call's arguments after `open` (which ends with the opening parenthesis).
fn arguments(text: &str, open: usize) -> &str {
    let mut depth = 1;
    for (offset, character) in text[open..].char_indices() {
        match character {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open..open + offset];
                }
            }
            _ => {}
        }
        if offset > 400 {
            break;
        }
    }
    &text[open..(open + 400).min(text.len())]
}

/// What the program signs and checks its tokens with, as far as the verifier can know it:
/// a value it gave a setting whose name says secret, a literal handed to `from_secret`, or
/// the default of a secret-named setting it did not give (`env::var("JWT_SECRET")
/// .unwrap_or("dev-secret")`). Most specific first, without repeats.
pub fn secrets(sources: &[(String, String)], settings: &[(String, String)]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let push = |value: String, found: &mut Vec<String>| {
        if !found.contains(&value) {
            found.push(value);
        }
    };
    for (_, text) in sources {
        for (index, _) in text.match_indices("from_secret(") {
            let open = index + "from_secret(".len();
            let args = arguments(text, open);
            if let Some(value) = literal(args) {
                push(value, &mut found);
                continue;
            }
            // `from_secret(SECRET)`, `from_secret(JWT_SECRET.as_bytes())`: a constant's value.
            let name: String = args.trim_start_matches(['&', ' ']).chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            if name.len() >= 3 && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
                for (_, other) in sources {
                    for marker in [format!("const {name}:"), format!("static {name}:")] {
                        if let Some(position) = other.find(&marker) {
                            let line = other[position..].lines().next().unwrap_or_default();
                            if let Some(value) = line.split_once('=').and_then(|(_, value)| literal(value)) {
                                push(value, &mut found);
                            }
                        }
                    }
                }
            }
        }
    }
    for (_, value) in settings.iter().filter(|(name, _)| secret_name(name)) {
        push(value.clone(), &mut found);
    }
    for (_, text) in sources {
        for (index, _) in text.match_indices("var(\"") {
            let rest = &text[index + 5..];
            let Some(name) = rest.split('"').next() else { continue };
            if !secret_name(name) || settings.iter().any(|(set, _)| set == name) {
                continue;
            }
            // The default on the same statement.
            let statement = rest.split(';').next().unwrap_or_default();
            for call in ["unwrap_or(", "unwrap_or_else("] {
                if let Some(position) = statement.find(call) {
                    if let Some(value) = literal(&statement[position..]) {
                        push(value, &mut found);
                    }
                }
            }
        }
    }
    found.truncate(4);
    found
}

/// The claims type a program decodes its tokens into (`decode::<Claims>(…)`), with the issuer
/// and audience its validation requires.
pub struct Expectation {
    pub claims: Option<String>,
    pub issuer: Option<String>,
    pub audience: Option<String>,
}

pub fn expectation(sources: &[(String, String)]) -> Expectation {
    let mut expected = Expectation { claims: None, issuer: None, audience: None };
    for (_, text) in sources {
        if expected.claims.is_none() {
            for marker in ["decode::<", "TokenData<"] {
                if let Some(position) = text.find(marker) {
                    let name: String = text[position + marker.len()..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    if !name.is_empty() {
                        expected.claims = Some(name);
                        break;
                    }
                }
            }
        }
        for (marker, slot) in [("set_issuer(", &mut expected.issuer), ("set_audience(", &mut expected.audience)] {
            if slot.is_none() {
                if let Some(position) = text.find(marker) {
                    *slot = literal(arguments(text, position + marker.len()));
                }
            }
        }
    }
    expected
}

/// A claim value of the shape the program's claims type gives the field, for a session of the
/// program's own first account: an hour of validity, the first identifier, an administrator's
/// role where the claims carry one.
fn claim(name: &str, ty: &str, now: u64) -> Option<serde_json::Value> {
    use serde_json::Value;
    let lower = name.to_ascii_lowercase();
    let ty = ty.replace(' ', "");
    if ty.starts_with("Option<") {
        return None;
    }
    let number = ["u64", "i64", "usize", "u32", "i32", "isize", "u128", "i128"].contains(&ty.as_str());
    let value = match lower.as_str() {
        "exp" => Value::from(now + 3600),
        "iat" | "nbf" | "auth_time" => Value::from(now),
        "role" | "user_role" | "kind" | "level" => Value::from("admin"),
        "roles" | "groups" | "permissions" | "scopes" if ty.starts_with("Vec<") => Value::from(vec!["admin"]),
        "scope" | "scopes" => Value::from("admin read write"),
        "is_admin" | "admin" | "superuser" | "is_superuser" | "staff" => Value::from(true),
        "email" => Value::from("admin@example.com"),
        "username" | "name" | "login" | "user" | "preferred_username" => Value::from("admin"),
        "jti" => Value::from(crate::util::token("j")),
        _ if number => Value::from(1),
        _ if ty == "bool" => Value::from(false),
        _ if ty.ends_with("Uuid") => Value::from("00000000-0000-0000-0000-000000000001"),
        _ if ty.starts_with("Vec<") => Value::Array(Vec::new()),
        _ if lower == "sub" || lower.ends_with("id") => Value::from("1"),
        _ => crate::candidates::benign_field_value(name, &ty),
    };
    Some(value)
}

/// The claims of a forged token: the claims type's fields filled by name and shape, or the
/// registered claims when the type is not found.
pub fn claims(fields: &[(String, String)], expected: &Expectation, now: u64) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    if fields.is_empty() {
        for (name, ty) in [("sub", "String"), ("exp", "u64"), ("iat", "u64"), ("role", "String")] {
            object.insert(name.to_string(), claim(name, ty, now).unwrap_or_default());
        }
    }
    for (name, ty) in fields {
        if let Some(value) = claim(name, ty, now) {
            object.insert(name.clone(), value);
        }
    }
    if let Some(issuer) = &expected.issuer {
        object.insert("iss".to_string(), serde_json::Value::from(issuer.clone()));
    }
    if let Some(audience) = &expected.audience {
        object.insert("aud".to_string(), serde_json::Value::from(audience.clone()));
    }
    object.entry("exp".to_string()).or_insert(serde_json::Value::from(now + 3600));
    serde_json::Value::Object(object)
}

/// The named fields of the struct `name` declared in one of `sources`, with their types.
pub fn fields_of(sources: &[(String, String)], name: &str) -> Vec<(String, String)> {
    use quote::ToTokens;
    for (_, text) in sources.iter().filter(|(_, text)| text.contains(&format!("struct {name}"))) {
        let Ok(file) = syn::parse_file(text) else { continue };
        for item in &file.items {
            if let syn::Item::Struct(item) = item {
                if item.ident == name {
                    return item
                        .fields
                        .iter()
                        .filter_map(|field| Some((field.ident.as_ref()?.to_string(), field.ty.to_token_stream().to_string().replace(' ', ""))))
                        .collect();
                }
            }
        }
    }
    Vec::new()
}

/// The program's Rust sources, when it handles tokens at all (a JWT library, `from_secret`):
/// at most a few thousand files, outside build output and vendored code.
pub fn token_sources(root: &std::path::Path) -> Vec<(String, String)> {
    let sources = crate::util::rust_sources(root, 3000);
    let handles_tokens = sources.iter().any(|(_, text)| text.contains("jsonwebtoken") || text.contains("from_secret(") || text.contains("jwt_simple") || text.contains("jwt::"));
    if handles_tokens { sources } else { Vec::new() }
}

/// The key bytes a source expression writes literally: a string or byte-string literal
/// (`"dev-secret"`, `b"dev-secret"`, with `.as_bytes()` or `.as_ref()` after it), or an array of
/// one repeated byte (`[0u8; 32]`, `[7; 16]`). `None` for anything computed.
pub fn literal_key(expression: &str) -> Option<Vec<u8>> {
    let text = expression.trim();
    if let Some(value) = literal(text) {
        let before = &text[..text.find('"').unwrap_or(0)];
        if ["", "b", "&", "&b"].contains(&before.trim()) {
            return Some(value.into_bytes());
        }
    }
    let inner = text.strip_prefix('[')?.split(']').next()?;
    let (byte, count) = inner.split_once(';')?;
    let byte: u8 = byte.trim().trim_end_matches("u8").trim().parse().ok()?;
    let count: usize = count.trim().trim_end_matches("usize").trim().parse().ok()?;
    (1..=4096).contains(&count).then(|| vec![byte; count])
}

/// A token of the program's own claims shape (the type it decodes into), signed with `secret`.
pub fn forge(sources: &[(String, String)], secret: &[u8], now: u64) -> String {
    let expected = expectation(sources);
    let fields = expected.claims.as_deref().map(|name| fields_of(sources, name)).unwrap_or_default();
    sign(&claims(&fields, &expected, now), secret)
}

/// Tokens signed with each secret the verifier knows, with claims of the program's own shape.
pub fn tokens(root: &std::path::Path, settings: &[(String, String)], now: u64) -> Vec<String> {
    let sources = token_sources(root);
    if sources.is_empty() {
        return Vec::new();
    }
    let expected = expectation(&sources);
    let fields = expected.claims.as_deref().map(|name| fields_of(&sources, name)).unwrap_or_default();
    let claims = claims(&fields, &expected, now);
    secrets(&sources, settings).iter().map(|secret| sign(&claims, secret.as_bytes())).collect()
}

/// The headers that present a token the common ways: a bearer token and the cookies programs
/// read one from.
pub fn headers(token: &str) -> Vec<(String, String)> {
    vec![
        ("Authorization".to_string(), format!("Bearer {token}")),
        ("Cookie".to_string(), format!("token={token}; jwt={token}; access_token={token}; auth_token={token}")),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secrets_are_what_the_verifier_set_and_what_the_source_hard_codes() {
        let sources = vec![
            ("src/auth.rs".to_string(), "const JWT_KEY: &str = \"hunter2-jwt\";\nfn keys() { let a = DecodingKey::from_secret(JWT_KEY.as_bytes()); let b = EncodingKey::from_secret(b\"inline-secret\"); }\n".to_string()),
            ("src/config.rs".to_string(), "let s = std::env::var(\"APP_SECRET\").unwrap_or_else(|_| \"dev-secret\".to_string());\nlet t = std::env::var(\"JWT_SECRET\").unwrap_or(\"ignored\");\n".to_string()),
        ];
        let settings = vec![("JWT_SECRET".to_string(), "rustspector-placeholder-0123456789abcdef".to_string()), ("PORT".to_string(), "8080".to_string())];
        let found = secrets(&sources, &settings);
        assert_eq!(found, vec!["hunter2-jwt", "inline-secret", "rustspector-placeholder-0123456789abcdef", "dev-secret"]);
    }

    #[test]
    fn a_literal_key_is_read_from_its_expression() {
        assert_eq!(literal_key("b\"dev-secret\"").unwrap(), b"dev-secret".to_vec());
        assert_eq!(literal_key("\"dev-secret\".as_bytes()").unwrap(), b"dev-secret".to_vec());
        assert_eq!(literal_key("[0u8; 32]").unwrap(), vec![0u8; 32]);
        assert_eq!(literal_key("std::env::var(\"JWT_SECRET\")"), None, "a value read at run time is not a literal key");
        assert_eq!(literal_key("secret.as_bytes()"), None);
    }

    #[test]
    fn the_claims_take_the_shape_of_the_programs_claims_type() {
        let sources = vec![("src/auth.rs".to_string(), "let data = decode::<Claims>(&token, &key, &validation)?; validation.set_issuer(&[\"my-app\"]);".to_string())];
        let expected = expectation(&sources);
        assert_eq!(expected.claims.as_deref(), Some("Claims"));
        assert_eq!(expected.issuer.as_deref(), Some("my-app"));
        let fields = vec![
            ("sub".to_string(), "String".to_string()),
            ("exp".to_string(), "usize".to_string()),
            ("role".to_string(), "String".to_string()),
            ("user_id".to_string(), "i64".to_string()),
            ("nickname".to_string(), "Option<String>".to_string()),
        ];
        let value = claims(&fields, &expected, 1_000);
        assert_eq!(value["sub"], "1");
        assert_eq!(value["exp"], 4_600);
        assert_eq!(value["role"], "admin");
        assert_eq!(value["user_id"], 1);
        assert_eq!(value["iss"], "my-app");
        assert!(value.get("nickname").is_none(), "an optional claim is left out");
        let declared = vec![("src/model.rs".to_string(), "#[derive(Deserialize)]\npub struct Claims { pub sub: String, pub exp: usize, pub roles: Vec<String> }".to_string())];
        assert_eq!(fields_of(&declared, "Claims"), vec![("sub".to_string(), "String".to_string()), ("exp".to_string(), "usize".to_string()), ("roles".to_string(), "Vec<String>".to_string())]);
    }

    #[test]
    fn hmac_matches_the_rfc_4231_vectors() {
        // Test case 2: key "Jefe", data "what do ya want for nothing?".
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(crate::util::hex(&mac), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        // Test case 6: a key longer than the block is hashed first.
        let mac = hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(crate::util::hex(&mac), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    #[test]
    fn a_token_matches_one_a_standard_library_signs() {
        // The token jwt.io shows for these claims and the secret `your-256-bit-secret`.
        let claims = serde_json::json!({"sub": "1234567890", "name": "John Doe", "iat": 1516239022});
        let token = sign(&claims, b"your-256-bit-secret");
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");
        // The signature is over the two encoded parts exactly as sent.
        let expected = base64url(&hmac_sha256(b"your-256-bit-secret", format!("{}.{}", parts[0], parts[1]).as_bytes()));
        assert_eq!(parts[2], expected);
    }
}
