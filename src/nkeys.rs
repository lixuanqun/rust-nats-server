//! NATS NKey support: strkey decoding, nonce generation and Ed25519
//! signature verification (challenge-response auth).
//!
//! Wire details (matching nats-io/nkeys and nats-server):
//! - strkey: `[prefix byte][32-byte key][crc16 little-endian]`, base32
//!   (RFC 4648 standard alphabet, no padding). User public keys use
//!   prefix `20 << 3` and start with 'U'.
//! - crc16: CRC-16/XMODEM (poly 0x1021, init 0).
//! - nonce: 11 random bytes, base64 RawURL (15 chars). The client signs
//!   the nonce STRING's ASCII bytes, not the decoded raw bytes.
//! - sig: base64 of the 64-byte Ed25519 signature. Like the Go server,
//!   RawURL is tried first with Std as fallback.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;

/// Prefix byte for user public keys (base32-encodes to 'U').
pub const USER_PREFIX: u8 = 20 << 3;
/// Prefix byte for account public keys (base32-encodes to 'A').
pub const ACCOUNT_PREFIX: u8 = 0;
/// Prefix byte for operator public keys (base32-encodes to 'O').
pub const OPERATOR_PREFIX: u8 = 14 << 3;
/// Raw nonce length; base64 RawURL of this is 15 chars.
pub const NONCE_RAW_LEN: usize = 11;

const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// CRC-16/XMODEM (poly 0x1021, init 0), as used by nkeys strkey.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Decode an unpadded base32 (RFC 4648 standard alphabet) strkey body.
pub fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer: u64 = 0;
    let mut bits: u32 = 0;
    for &b in input.as_bytes() {
        if b == b'=' {
            continue;
        }
        let v = B32_ALPHABET
            .iter()
            .position(|&c| c == b.to_ascii_uppercase())
            .ok_or_else(|| format!("invalid base32 character: {:?}", b as char))?
            as u64;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Ok(out)
}

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let mut buffer: u64 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buffer = (buffer << 8) | b as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decode a user public key strkey ("U...") into its raw 32 bytes.
pub fn decode_user_pubkey(s: &str) -> Result<[u8; 32], String> {
    let raw = base32_decode(s)?;
    if raw.len() != 35 {
        return Err(format!("invalid nkey length: {}", raw.len()));
    }
    if raw[0] != USER_PREFIX {
        return Err("not a user nkey (must start with 'U')".into());
    }
    let expected = u16::from_le_bytes([raw[33], raw[34]]);
    if crc16(&raw[..33]) != expected {
        return Err("invalid nkey checksum".into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw[1..33]);
    Ok(out)
}

/// Decode any public-key strkey ('O'/'A'/'U'/...) into its prefix byte and
/// raw 32 bytes. Used by JWT chain verification.
pub fn decode_pubkey_any(s: &str) -> Result<(u8, [u8; 32]), String> {
    let raw = base32_decode(s)?;
    if raw.len() != 35 {
        return Err(format!("invalid nkey length: {}", raw.len()));
    }
    let expected = u16::from_le_bytes([raw[33], raw[34]]);
    if crc16(&raw[..33]) != expected {
        return Err("invalid nkey checksum".into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw[1..33]);
    Ok((raw[0], out))
}

/// Encode raw 32 public key bytes as a user strkey ("U...").
pub fn encode_user_pubkey(key: &[u8; 32]) -> String {
    let mut raw = Vec::with_capacity(35);
    raw.push(USER_PREFIX);
    raw.extend_from_slice(key);
    let crc = crc16(&raw);
    raw.extend_from_slice(&crc.to_le_bytes());
    base32_encode(&raw)
}

/// Generate a fresh connection nonce: 11 random bytes, base64 RawURL.
pub fn generate_nonce() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut raw = [0u8; NONCE_RAW_LEN];
    SystemRandom::new()
        .fill(&mut raw)
        .expect("system CSPRNG failed");
    URL_SAFE_NO_PAD.encode(raw)
}

/// Decode a CONNECT `sig` field: RawURL first, Std fallback (Go parity).
pub fn decode_sig(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .map_err(|e| format!("invalid sig base64: {}", e))
}

/// Verify an Ed25519 signature over the nonce bytes.
pub fn verify_sig(pubkey: &[u8; 32], nonce: &[u8], sig: &[u8]) -> bool {
    use ring::signature::{UnparsedPublicKey, ED25519};
    let pk = UnparsedPublicKey::new(&ED25519, pubkey);
    pk.verify(nonce, sig).is_ok()
}

/// Decode a strkey seed ("S...") into the raw 32-byte Ed25519 private key.
/// Seeds decode to 36 bytes: 2 prefix bytes (version 18 = seed) + key +
/// CRC16; the key sits at [2..34].
pub fn decode_seed(s: &str) -> Result<[u8; 32], String> {
    let raw = base32_decode(s.trim())?;
    if raw.len() != 36 {
        return Err(format!("seed decodes to {} bytes, expected 36", raw.len()));
    }
    let crc = u16::from_le_bytes([raw[34], raw[35]]);
    if crc16(&raw[..34]) != crc {
        return Err("bad seed CRC16".into());
    }
    if raw[0] >> 3 != 18 {
        return Err("not a seed (strkey version mismatch)".into());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw[2..34]);
    Ok(key)
}

/// Sign `nonce` with a raw Ed25519 seed; returns the CONNECT `sig`
/// encoding (base64 RawURL), matching Go nkeys' Sign output format.
pub fn sign_nonce(seed: &[u8; 32], nonce: &[u8]) -> Result<String, String> {
    use ring::signature::Ed25519KeyPair;
    let kp = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|e| format!("unusable signing key: {}", e))?;
    Ok(URL_SAFE_NO_PAD.encode(kp.sign(nonce).as_ref()))
}

/// Public key ("U...") derived from a raw seed — used to pair a signed
/// nonce with its identity in CONNECT.
pub fn pubkey_from_seed(seed: &[u8; 32]) -> Result<String, String> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let kp = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|e| format!("unusable signing key: {}", e))?;
    let mut pk = [0u8; 32];
    pk.copy_from_slice(kp.public_key().as_ref());
    Ok(encode_user_pubkey(&pk))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cross-implementation vector: a real user key generated by the
    // official Go nkeys library (nkeys.CreateUser), plus a signature it
    // produced over a fixed nonce (uk.Sign(nonce)).
    const REAL_USER_KEY: &str = "UB2R5GKQSP4LVK2S7QQ462JVFEOLWYP2W7OFTXGK54TY47KBKDBG5Y66";
    const REAL_NONCE: &str = "dB1tSF4WbLKJXm4";
    const REAL_SIG: &str =
        "eF6od2brEzpbH-lmf2gmHOW0Gy_5EZJuyA_MF6wI9rfwc9Ts8v3keRDnTHFhjTP7NVQh6DY1_DatdR-58LSuDw";

    #[test]
    fn crc16_xmodem_known_value() {
        // CRC-16/XMODEM check value for "123456789".
        assert_eq!(crc16(b"123456789"), 0x31C3);
        assert_eq!(crc16(b""), 0);
    }

    #[test]
    fn decode_real_user_key() {
        let raw = decode_user_pubkey(REAL_USER_KEY).expect("valid nkey must decode");
        assert_eq!(raw.len(), 32);
        // Round-trip must reproduce the exact strkey.
        assert_eq!(encode_user_pubkey(&raw), REAL_USER_KEY);
    }

    #[test]
    fn verify_go_nkeys_signature() {
        // The signature was produced by the official Go nkeys library;
        // verifying it here pins cross-implementation compatibility of
        // strkey decoding, base64 handling and Ed25519 verification.
        let pk = decode_user_pubkey(REAL_USER_KEY).unwrap();
        let sig = decode_sig(REAL_SIG).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(
            verify_sig(&pk, REAL_NONCE.as_bytes(), &sig),
            "must verify Go nkeys signature"
        );
        // A tampered nonce must fail.
        assert!(!verify_sig(&pk, b"dB1tSF4WbLKJXm5", &sig));
    }

    #[test]
    fn reject_bad_nkeys() {
        assert!(decode_user_pubkey("").is_err());
        assert!(decode_user_pubkey("not-an-nkey").is_err());
        // Wrong prefix (account key 'A...').
        let mut raw = [7u8; 32];
        raw[0] = 1;
        let acct_like = {
            let mut buf = Vec::with_capacity(35);
            buf.push(0u8); // account prefix
            buf.extend_from_slice(&raw[1..]);
            let crc = crc16(&buf);
            buf.extend_from_slice(&crc.to_le_bytes());
            base32_encode(&buf)
        };
        assert!(acct_like.starts_with('A'));
        assert!(decode_user_pubkey(&acct_like).is_err());
        // Corrupted checksum.
        let mut chars: Vec<char> = REAL_USER_KEY.chars().collect();
        let last_idx = chars.len() - 1;
        chars[last_idx] = if chars[last_idx] == 'A' { 'B' } else { 'A' };
        let corrupted: String = chars.into_iter().collect();
        assert!(decode_user_pubkey(&corrupted).is_err());
    }

    #[test]
    fn nonce_format() {
        let n = generate_nonce();
        assert_eq!(n.len(), 15, "nonce must be 15 base64 chars");
        assert!(n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        // Nonces must be unique.
        assert_ne!(n, generate_nonce());
    }

    #[test]
    fn sig_base64_fallbacks() {
        // RawURL (no padding, -_) is the canonical client encoding.
        let raw = vec![0xfb, 0xff, 0xbe];
        let url = URL_SAFE_NO_PAD.encode(&raw);
        assert_eq!(decode_sig(&url).unwrap(), raw);
        // Std with padding also accepted (Go server fallback).
        let std = STANDARD.encode(&raw);
        assert_eq!(decode_sig(&std).unwrap(), raw);
        assert!(decode_sig("!!!not base64!!!").is_err());
    }

    #[test]
    fn ed25519_sign_verify_roundtrip() {
        // ring 0.17's Ed25519KeyPair cannot export its public key, so the
        // test generates and signs with ed25519-dalek (dev-dep) and verifies
        // with the production code path (ring inside verify_sig).
        use ed25519_dalek::{Signer, SigningKey};
        let seed = [42u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pubkey: [u8; 32] = sk.verifying_key().to_bytes();
        let nonce = generate_nonce();
        let sig = sk.sign(nonce.as_bytes());

        assert!(verify_sig(&pubkey, nonce.as_bytes(), &sig.to_bytes()));
        // Wrong nonce must fail.
        let other = generate_nonce();
        assert!(!verify_sig(&pubkey, other.as_bytes(), &sig.to_bytes()));
        // Wrong key must fail.
        let mut bad = pubkey;
        bad[0] ^= 0xff;
        assert!(!verify_sig(&bad, nonce.as_bytes(), &sig.to_bytes()));
        // strkey round-trip of the generated pubkey.
        let encoded = encode_user_pubkey(&pubkey);
        assert!(encoded.starts_with('U'));
        assert_eq!(decode_user_pubkey(&encoded).unwrap(), pubkey);
    }

    // Cross-validation with REAL Go-generated fixtures: alice.seed must
    // derive alice's public key (the `sub` of her Go-issued user JWT) and
    // its nonce signature must verify with ring.
    #[test]
    fn seed_sign_verify_roundtrip_real_fixture() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/compat/jwt-fixtures");
        let seed_str = std::fs::read_to_string(dir.join("alice.seed")).unwrap();
        let alice_jwt = std::fs::read_to_string(dir.join("alice.jwt")).unwrap();
        let d = crate::jwt::DecodedJwt::decode(alice_jwt.trim()).unwrap();
        let expected_pub = d.sub().unwrap().to_string();

        let seed = decode_seed(seed_str.trim()).unwrap();
        assert_eq!(pubkey_from_seed(&seed).unwrap(), expected_pub);

        let nonce = generate_nonce();
        let sig = sign_nonce(&seed, nonce.as_bytes()).unwrap();
        let pk = decode_user_pubkey(&expected_pub).unwrap();
        assert!(verify_sig(
            &pk,
            nonce.as_bytes(),
            &decode_sig(&sig).unwrap()
        ));
    }

    #[test]
    fn decode_seed_rejects_non_seed() {
        // A public key is not a seed (version bits differ).
        assert!(decode_seed("UCYPHDYYZLBY3VXWKMKWH5M7CZAZALLU4GEGPGQTM5TZVX6KFEHUVS37").is_err());
        assert!(decode_seed("not-base32!").is_err());
    }
}
