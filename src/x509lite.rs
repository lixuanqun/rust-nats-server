//! Minimal X.509 DER field extraction for gateway TLS pinning and
//! cert-subject auth — no full parser, just the ASN.1 walks Go's
//! gateway auth needs (Go parity):
//!
//! * pinned certs: the fingerprint is the lower-hex SHA-256 of the peer
//!   leaf cert's DER `SubjectPublicKeyInfo` (Go's
//!   `sha256(PeerCertificates[0].RawSubjectPublicKeyInfo)`);
//! * `tls map`: one username candidate is the pkix subject RDN string
//!   (Go's `cert.Subject.ToRDNSequence().String()` — reverse DER order,
//!   `TYPE=value` joined with `,`, multi-valued RDNs with `+`, the pkix
//!   short names for known OIDs, RFC 2253-style escaping).
//!
//! Anything unexpected yields `None` — callers fail closed.

use ring::digest;

/// DER TLV cursor over a byte slice.
struct Cursor<'a> {
    der: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// Next TLV: (tag, content, tlv_start, tlv_end).
    fn tlv(&mut self) -> Option<(u8, &'a [u8], usize, usize)> {
        let start = self.pos;
        let tag = *self.der.get(start)?;
        let mut p = start + 1;
        let len0 = *self.der.get(p)?;
        p += 1;
        let len = if len0 & 0x80 == 0 {
            len0 as usize
        } else {
            let n = (len0 & 0x7f) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            let mut v = 0usize;
            for _ in 0..n {
                v = (v << 8) | (*self.der.get(p)? as usize);
                p += 1;
            }
            v
        };
        let end = p.checked_add(len)?;
        if end > self.der.len() {
            return None;
        }
        self.pos = end;
        Some((tag, &self.der[p..end], start, end))
    }
}

/// The TBSCertificate content bytes: Certificate SEQUENCE → its first
/// element (the TBS SEQUENCE) → content.
fn tbs_body(der: &[u8]) -> Option<&[u8]> {
    let mut c = Cursor { der, pos: 0 };
    let (tag, cert, _, _) = c.tlv()?; // Certificate ::= SEQUENCE
    if tag != 0x30 {
        return None;
    }
    let mut cb = Cursor { der: cert, pos: 0 };
    let (tag, tbs, _, _) = cb.tlv()?; // TBSCertificate ::= SEQUENCE
    if tag != 0x30 {
        return None;
    }
    Some(tbs)
}

/// The DER bytes of the certificate's SubjectPublicKeyInfo (the exact
/// input Go hashes for pinned_certs).
pub fn spki(der: &[u8]) -> Option<&[u8]> {
    let tbsder = tbs_body(der)?;
    let mut tbs = Cursor {
        der: tbsder,
        pos: 0,
    };
    // version [0] EXPLICIT — optional (absent in v1 certs)
    let (t0, _, _, _) = tbs.tlv()?;
    if t0 == 0xa0 {
        let (t1, _, _, _) = tbs.tlv()?; // certificateSerialNumber
        if t1 != 0x02 {
            return None;
        }
    } else if t0 != 0x02 {
        return None;
    }
    for _ in 0..4 {
        // signature, issuer, validity, subject — all SEQUENCEs
        let (t, _, _, _) = tbs.tlv()?;
        if t != 0x30 {
            return None;
        }
    }
    let (t, _, start, end) = tbs.tlv()?; // subjectPublicKeyInfo
    if t != 0x30 {
        return None;
    }
    Some(&tbsder[start..end])
}

/// Lower-hex SHA-256 of the cert's SubjectPublicKeyInfo (Go's pinned
/// cert key id).
pub fn spki_sha256_hex(der: &[u8]) -> Option<String> {
    let s = spki(der)?;
    let d = digest::digest(&digest::SHA256, s);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        out.push_str(&format!("{:02x}", b));
    }
    Some(out)
}

/// The subject Name as Go's pkix.RDNSequence.String() renders it:
/// RDNs in REVERSE DER order joined with ",", attributes inside one RDN
/// joined with "+", known OIDs as their short type names, values escaped
/// RFC 2253-style.
pub fn subject_rdn_string(der: &[u8]) -> Option<String> {
    let tbsder = tbs_body(der)?;
    let mut tbs = Cursor {
        der: tbsder,
        pos: 0,
    };
    let (t0, _, _, _) = tbs.tlv()?;
    if t0 == 0xa0 {
        let (t1, _, _, _) = tbs.tlv()?;
        if t1 != 0x02 {
            return None;
        }
    } else if t0 != 0x02 {
        return None;
    }
    // signature, issuer, validity
    for _ in 0..3 {
        let (t, _, _, _) = tbs.tlv()?;
        if t != 0x30 {
            return None;
        }
    }
    let (t, subject, _, _) = tbs.tlv()?; // subject Name (RDNSequence)
    if t != 0x30 {
        return None;
    }
    // RDNSequence ::= SEQUENCE OF RelativeDistinguishedName (SET)
    let mut rdns: Vec<Vec<(String, String)>> = Vec::new();
    let mut seq = Cursor {
        der: subject,
        pos: 0,
    };
    while seq.pos < seq.der.len() {
        let (t, rdn, _, _) = seq.tlv()?;
        if t != 0x31 {
            return None;
        }
        let mut atvs = Vec::new();
        let mut set = Cursor { der: rdn, pos: 0 };
        while set.pos < set.der.len() {
            let (t, atv, _, _) = set.tlv()?;
            if t != 0x30 {
                return None;
            }
            let mut a = Cursor { der: atv, pos: 0 };
            let (t, oid, _, _) = a.tlv()?; // AttributeType (OID)
            if t != 0x06 {
                return None;
            }
            let (t, val, _, _) = a.tlv()?; // AttributeValue (ANY)
                                           // DirectoryString family (and IA5/OCTET) all carry the text
                                           // as-is for the string types Go's pkix renders.
            if !matches!(t, 0x0c | 0x13 | 0x16 | 0x1e | 0x1f | 0x04 | 0x14) {
                return None;
            }
            atvs.push((oid_name(oid), String::from_utf8_lossy(val).into_owned()));
        }
        if atvs.is_empty() {
            return None;
        }
        rdns.push(atvs);
    }
    // Go renders the sequence in reverse (RFC 2253 order).
    let mut out = String::new();
    for rdn in rdns.iter().rev() {
        if !out.is_empty() {
            out.push(',');
        }
        for (i, (ty, v)) in rdn.iter().enumerate() {
            if i > 0 {
                out.push('+');
            }
            out.push_str(ty);
            out.push('=');
            out.push_str(&escape_rdn_value(v));
        }
    }
    Some(out)
}

/// pkix short type names (Go's oidInAttributeTypeNames); unknown OIDs
/// render as dotted decimals.
fn oid_name(oid: &[u8]) -> String {
    let arcs = decode_oid(oid);
    match arcs.as_slice() {
        [2, 5, 4, 3] => "CN".to_string(),
        [2, 5, 4, 5] => "SERIALNUMBER".to_string(),
        [2, 5, 4, 6] => "C".to_string(),
        [2, 5, 4, 7] => "L".to_string(),
        [2, 5, 4, 8] => "ST".to_string(),
        [2, 5, 4, 9] => "STREET".to_string(),
        [2, 5, 4, 10] => "O".to_string(),
        [2, 5, 4, 11] => "OU".to_string(),
        [2, 5, 4, 17] => "POSTALCODE".to_string(),
        [0, 9, 2342, 19200300, 100, 1, 1] => "UID".to_string(),
        [0, 9, 2342, 19200300, 100, 1, 25] => "DC".to_string(),
        _ => arcs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join("."),
    }
}

fn decode_oid(der: &[u8]) -> Vec<u64> {
    let mut arcs = Vec::new();
    let first = match der.first() {
        Some(b) => *b,
        None => return arcs,
    };
    arcs.push((first / 40) as u64);
    arcs.push((first % 40) as u64);
    let mut v: u64 = 0;
    for b in &der[1..] {
        v = (v << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            arcs.push(v);
            v = 0;
        }
    }
    arcs
}

/// Go's appendRDNsInString escaping: backslash-escape the RFC 2253
/// specials, a leading '#' and trailing spaces.
fn escape_rdn_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for (i, ch) in v.chars().enumerate() {
        let special = matches!(ch, '+' | '"' | '\\' | ',' | '<' | '>' | ';');
        let lead_hash = i == 0 && ch == '#';
        let trail_space = ch == ' ' && i + 1 == v.len();
        if special || lead_hash || trail_space {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal self-signed cert is generated by the integration tests;
    /// here we exercise the ASN.1 walkers on a hand-checked real DER
    /// (openssl-generated, embedded): CN=test-leaf subject, known SPKI.
    const CERT_B64: &str = include_str!("testdata/x509lite_cert.b64");
    const EXPECT_SPKI_SHA256: &str = include_str!("testdata/x509lite_spki_sha256.txt");
    const EXPECT_SUBJECT: &str = include_str!("testdata/x509lite_subject.txt");

    fn cert_der() -> Vec<u8> {
        use base64::Engine;
        let b64: String = CERT_B64.chars().filter(|c| !c.is_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap()
    }

    #[test]
    fn spki_fingerprint_matches_openssl() {
        let der = cert_der();
        let fp = spki_sha256_hex(&der).unwrap();
        assert_eq!(fp, EXPECT_SPKI_SHA256.trim());
        // The SPKI itself is a well-formed SEQUENCE starting with the
        // rsaEncryption algorithm for the fixture.
        let s = spki(&der).unwrap();
        assert_eq!(s[0], 0x30);
    }

    #[test]
    fn subject_string_matches_go_pkix() {
        let der = cert_der();
        assert_eq!(subject_rdn_string(&der).unwrap(), EXPECT_SUBJECT.trim());
    }

    #[test]
    fn rejects_garbage() {
        assert!(spki(b"").is_none());
        assert!(spki(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_none());
        assert!(subject_rdn_string(&[0xff; 8]).is_none());
    }

    #[test]
    fn escaping_matches_rfc2253() {
        assert_eq!(escape_rdn_value("a,b"), r"a\,b");
        assert_eq!(escape_rdn_value("#x"), r"\#x");
        assert_eq!(escape_rdn_value("x "), r"x\ ");
        assert_eq!(escape_rdn_value("plain"), "plain");
    }
}
