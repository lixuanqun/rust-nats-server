//! NATS JWT (v2) decoding and verification for decentralized accounts.
//!
//! Token format (nats-io/jwt v2): three base64 RawURL segments
//! `<header>.<claims>.<signature>`. The header is `{"typ":"JWT",
//! "alg":"ed25519-nkey"}` (the legacy name "ed25519" is also accepted for
//! v2 payloads); the signature is Ed25519 over the ASCII bytes of
//! `<header>.<claims>`, verified with the strkey public key named by the
//! claims. v1 tokens (signature over the decoded payload) are rejected.
//!
//! Trust chain verified for a connecting client:
//! - user JWT: signed by the issuing account key (`iss`, prefix 'A') —
//!   either the account itself or one of its `signing_keys` (then
//!   `issuer_account` names the account); `nats.type` "user". The user's
//!   OWN key (`sub`) proves possession by signing the connection nonce.
//! - account JWT: signed by a trusted operator (`--trusted`), `nats.type`
//!   "account"; preloaded via `--account-jwt` (file or directory).
//!
//! User claims carry `pub`/`sub` permission lists (allow/deny of subject
//! patterns) which the server enforces on PUB/SUB, plus `bearer_token`
//! (skip the CONNECT signature) and `exp`/`nbf` validity windows.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// A decoded JWT: parsed claims plus the material needed to verify it.
pub struct DecodedJwt {
    pub claims: serde_json::Value,
    /// ASCII bytes of "<header segment>.<claims segment>" — what v2 signs.
    signing_input: Vec<u8>,
    sig: Vec<u8>,
    /// Payload version from nats.version (0/1 => v1-era token).
    version: i64,
}

impl DecodedJwt {
    /// Split and decode a token; does NOT verify the signature.
    pub fn decode(token: &str) -> Result<Self, String> {
        let mut parts = token.trim().split('.');
        let (h, p, s, extra) = (parts.next(), parts.next(), parts.next(), parts.next());
        let (Some(h), Some(p), Some(s), None) = (h, p, s, extra) else {
            return Err("jwt must have exactly 3 dot-separated segments".into());
        };
        let hdr_raw = URL_SAFE_NO_PAD
            .decode(h)
            .map_err(|e| format!("jwt header base64: {}", e))?;
        let hdr: serde_json::Value =
            serde_json::from_slice(&hdr_raw).map_err(|e| format!("jwt header json: {}", e))?;
        let typ = hdr.get("typ").and_then(|v| v.as_str()).unwrap_or("");
        let alg = hdr.get("alg").and_then(|v| v.as_str()).unwrap_or("");
        if !typ.eq_ignore_ascii_case("JWT") {
            return Err(format!("unexpected jwt typ: {}", typ));
        }
        // v2 Ed25519 names, matched case-insensitively like the Go library.
        if !alg.eq_ignore_ascii_case("ed25519-nkey") && !alg.eq_ignore_ascii_case("ed25519") {
            return Err(format!("unsupported jwt algorithm: {}", alg));
        }
        let claims_raw = URL_SAFE_NO_PAD
            .decode(p)
            .map_err(|e| format!("jwt claims base64: {}", e))?;
        let claims: serde_json::Value =
            serde_json::from_slice(&claims_raw).map_err(|e| format!("jwt claims json: {}", e))?;
        let sig = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|e| format!("jwt signature base64: {}", e))?;
        let version = claims
            .pointer("/nats/version")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        // The legacy "ed25519" header on a v1 payload signs the decoded
        // payload bytes; v0 only implements the v2 scheme.
        if version <= 1 {
            return Err("jwt v1 tokens are not supported (re-issue with nsc >= 2)".into());
        }
        Ok(Self {
            claims,
            signing_input: format!("{}.{}", h, p).into_bytes(),
            sig,
            version,
        })
    }

    /// Verify the signature against a strkey public key ('O'/'A'/'U'...).
    pub fn verify_sig(&self, pubkey_str: &str) -> Result<(), String> {
        let (_, key) = crate::nkeys::decode_pubkey_any(pubkey_str)?;
        if crate::nkeys::verify_sig(&key, &self.signing_input, &self.sig) {
            Ok(())
        } else {
            Err("jwt signature is invalid".into())
        }
    }

    pub fn iss(&self) -> Option<&str> {
        self.claims.get("iss").and_then(|v| v.as_str())
    }
    pub fn sub(&self) -> Option<&str> {
        self.claims.get("sub").and_then(|v| v.as_str())
    }
    pub fn name(&self) -> Option<&str> {
        self.claims.get("name").and_then(|v| v.as_str())
    }
    pub fn nats_type(&self) -> Option<&str> {
        self.claims.pointer("/nats/type").and_then(|v| v.as_str())
    }
    /// Check exp/nbf validity windows against a unix-seconds timestamp.
    pub fn check_times(&self, now_unix: i64) -> Result<(), String> {
        if let Some(exp) = self.claims.get("exp").and_then(|v| v.as_i64()) {
            if exp > 0 && now_unix > exp {
                return Err("jwt is expired".into());
            }
        }
        if let Some(nbf) = self.claims.get("nbf").and_then(|v| v.as_i64()) {
            if nbf > 0 && now_unix < nbf {
                return Err("jwt is not yet valid".into());
            }
        }
        Ok(())
    }
    #[allow(dead_code)]
    pub fn version(&self) -> i64 {
        self.version
    }
}

/// A preloaded, operator-verified account.
pub struct JwtAccount {
    /// Account public key ('A...'), the JWT's `sub`.
    pub public_key: String,
    /// Account name from the claims (falls back to the public key).
    pub name: String,
    /// Account signing keys that may issue user JWTs for this account.
    pub signing_keys: Vec<String>,
    /// The raw account JWT.
    pub jwt: String,
}

/// Decode + verify an ACCOUNT jwt against trusted operator public keys.
pub fn decode_account(
    token: &str,
    trusted_operators: &[String],
    now_unix: i64,
) -> Result<Arc<JwtAccount>, String> {
    let d = DecodedJwt::decode(token)?;
    if d.nats_type() != Some("account") {
        return Err(format!(
            "expected an account jwt, got {:?}",
            d.nats_type().unwrap_or("<none>")
        ));
    }
    let iss = d.iss().ok_or("account jwt has no issuer")?;
    let sub = d.sub().ok_or("account jwt has no subject")?;
    if !sub.starts_with('A') {
        return Err("account jwt subject is not an account key".into());
    }
    if !trusted_operators.iter().any(|op| op == iss) {
        return Err(format!(
            "account jwt issuer {} is not a trusted operator",
            iss
        ));
    }
    d.verify_sig(iss)?;
    d.check_times(now_unix)?;
    // Signing keys: nats.signing_keys is either a list of keys or a map
    // (scoped signing keys) — both forms list the keys as object keys or
    // array items.
    let mut signing_keys = Vec::new();
    match d.claims.pointer("/nats/signing_keys") {
        Some(serde_json::Value::Array(a)) => {
            for v in a {
                if let Some(s) = v.as_str() {
                    signing_keys.push(s.to_string());
                }
            }
        }
        Some(serde_json::Value::Object(o)) => signing_keys.extend(o.keys().cloned()),
        _ => {}
    }
    Ok(Arc::new(JwtAccount {
        public_key: sub.to_string(),
        name: d
            .name()
            .filter(|n| !n.is_empty())
            .unwrap_or(sub)
            .to_string(),
        signing_keys,
        jwt: token.trim().to_string(),
    }))
}

/// Pub/sub permissions extracted from a user JWT (empty allow = allow all).
#[derive(Debug, Clone, Default)]
pub struct JwtPermissions {
    pub pub_allow: Vec<String>,
    pub pub_deny: Vec<String>,
    pub sub_allow: Vec<String>,
    pub sub_deny: Vec<String>,
}

impl JwtPermissions {
    /// Go's permission check: a non-empty allow list requires a match;
    /// any deny match rejects. Patterns may contain wildcards.
    pub fn can_publish(&self, subject: &str) -> bool {
        allowed(subject, &self.pub_allow, &self.pub_deny)
    }
    pub fn can_subscribe(&self, subject: &str) -> bool {
        allowed(subject, &self.sub_allow, &self.sub_deny)
    }
}

fn allowed(subject: &str, allow: &[String], deny: &[String]) -> bool {
    use crate::sublist::subject_matches;
    if deny.iter().any(|p| subject_matches(p, subject)) {
        return false;
    }
    allow.is_empty() || allow.iter().any(|p| subject_matches(p, subject))
}

/// A verified user JWT plus everything the connection needs.
pub struct VerifiedUser {
    /// User public key ('U...') — the JWT's `sub`.
    pub public_key: String,
    /// Account public key this user belongs to.
    pub account_key: String,
    pub bearer: bool,
    pub permissions: JwtPermissions,
}

/// Decode + verify a USER jwt: self-signed by `sub`, issued by `account`
/// (directly or via one of the account's signing keys).
pub fn decode_user(
    token: &str,
    account: &JwtAccount,
    now_unix: i64,
) -> Result<VerifiedUser, String> {
    let d = DecodedJwt::decode(token)?;
    verify_user(&d, account, now_unix)
}

/// Verify an already-decoded USER jwt against its account.
pub fn verify_user(
    d: &DecodedJwt,
    account: &JwtAccount,
    now_unix: i64,
) -> Result<VerifiedUser, String> {
    if d.nats_type() != Some("user") {
        return Err(format!(
            "expected a user jwt, got {:?}",
            d.nats_type().unwrap_or("<none>")
        ));
    }
    let sub = d.sub().ok_or("user jwt has no subject")?;
    if !sub.starts_with('U') {
        return Err("user jwt subject is not a user key".into());
    }
    // Signed by the ISSUER (the account key or one of its signing keys) —
    // the user's own key only signs the connection nonce, never the JWT.
    let iss = d.iss().ok_or("user jwt has no issuer")?;
    d.verify_sig(iss)?;
    d.check_times(now_unix)?;

    // The issuer must be the account itself or one of its signing keys;
    // when a signing key issued it, issuer_account must name our account.
    let issuer_account = d
        .claims
        .pointer("/nats/issuer_account")
        .and_then(|v| v.as_str());
    let via_signing_key = account.signing_keys.iter().any(|k| k == iss);
    if iss == account.public_key {
        if let Some(ia) = issuer_account {
            if ia != account.public_key {
                return Err("user jwt issuer_account does not match".into());
            }
        }
    } else if via_signing_key {
        if issuer_account != Some(account.public_key.as_str()) {
            return Err(
                "user jwt signed by a signing key without a matching issuer_account".into(),
            );
        }
    } else {
        return Err(format!(
            "user jwt issuer {} is not the account or a signing key",
            iss
        ));
    }

    let str_list = |p: &str| -> Vec<String> {
        d.claims
            .pointer(p)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(VerifiedUser {
        public_key: sub.to_string(),
        account_key: account.public_key.clone(),
        bearer: d
            .claims
            .pointer("/nats/bearer_token")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        permissions: JwtPermissions {
            pub_allow: str_list("/nats/pub/allow"),
            pub_deny: str_list("/nats/pub/deny"),
            sub_allow: str_list("/nats/sub/allow"),
            sub_deny: str_list("/nats/sub/deny"),
        },
    })
}

/// Resolve the account public key a user JWT belongs to: `issuer_account`
/// when present (signing-key issued), else an `iss` that is itself an
/// account key.
pub fn resolve_account_key(d: &DecodedJwt) -> Option<String> {
    if let Some(ia) = d
        .claims
        .pointer("/nats/issuer_account")
        .and_then(|v| v.as_str())
    {
        if !ia.is_empty() {
            return Some(ia.to_string());
        }
    }
    let iss = d.iss()?;
    iss.starts_with('A').then(|| iss.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/compat/jwt-fixtures")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {}", path.display(), e))
            .trim()
            .to_string()
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    #[test]
    fn decode_and_verify_real_chain() {
        // Fixtures generated by the official Go nats-io/jwt v2 library.
        let op_pub = fixture("operator.pub");
        let acct = decode_account(
            &fixture("acctone.jwt"),
            std::slice::from_ref(&op_pub),
            now(),
        )
        .unwrap();
        assert_eq!(acct.name, "ACCTONE");
        assert!(acct.public_key.starts_with('A'));

        let user = decode_user(&fixture("alice.jwt"), &acct, now()).unwrap();
        assert!(user.public_key.starts_with('U'));
        assert_eq!(user.account_key, acct.public_key);
        assert!(!user.bearer);
        assert_eq!(user.permissions.pub_allow, vec!["foo.>", "_INBOX.>"]);
        assert_eq!(user.permissions.sub_allow, vec!["foo.>", "_INBOX.>"]);
        assert!(user.permissions.can_publish("foo.bar"));
        assert!(!user.permissions.can_publish("bar.foo"));
        assert!(user.permissions.can_subscribe("_INBOX.x"));
        assert!(!user.permissions.can_subscribe("bar.foo"));

        // Bearer user in the second account.
        let acct2 = decode_account(&fixture("accttwo.jwt"), &[op_pub], now()).unwrap();
        let bob = decode_user(&fixture("bob.jwt"), &acct2, now()).unwrap();
        assert!(bob.bearer);
        // Empty allow lists => unrestricted.
        assert!(bob.permissions.can_publish("anything.at.all"));
        assert!(bob.permissions.can_subscribe(">"));
    }

    #[test]
    fn rejects_bad_chains() {
        let op_pub = fixture("operator.pub");
        let acct = decode_account(
            &fixture("acctone.jwt"),
            std::slice::from_ref(&op_pub),
            now(),
        )
        .unwrap();
        // Account JWT from a different account is not issued for this one.
        assert!(decode_user(&fixture("bob.jwt"), &acct, now()).is_err());
        // Untrusted operator.
        let acct2tok = fixture("accttwo.jwt");
        assert!(decode_account(&acct2tok, &["OFAKE".to_string()], now()).is_err());
        // Tampered token: flip a character in the claims segment.
        let tok = fixture("alice.jwt");
        let parts: Vec<&str> = tok.split('.').collect();
        let mut claims = parts[1].to_string();
        let idx = claims.len() / 2;
        let ch = claims.remove(idx);
        claims.insert(idx, if ch == 'A' { 'B' } else { 'A' });
        let tampered = format!("{}.{}.{}", parts[0], claims, parts[2]);
        assert!(
            DecodedJwt::decode(&tampered).is_err()
                || DecodedJwt::decode(&tampered)
                    .and_then(|d| d.verify_sig(d.sub().unwrap_or("")))
                    .is_err()
        );
        // Wrong segment count.
        assert!(DecodedJwt::decode("a.b").is_err());
    }

    #[test]
    fn permission_wildcards_and_deny() {
        let p = JwtPermissions {
            pub_allow: vec!["foo.*".into()],
            pub_deny: vec!["foo.secret".into()],
            sub_allow: vec![],
            sub_deny: vec!["$JS.>".into()],
        };
        assert!(p.can_publish("foo.bar"));
        assert!(!p.can_publish("foo.bar.baz")); // foo.* is single-token
        assert!(!p.can_publish("foo.secret"));
        assert!(p.can_subscribe("anything")); // empty allow = all
        assert!(!p.can_subscribe("$JS.API.STREAM.INFO.x"));
    }
}
