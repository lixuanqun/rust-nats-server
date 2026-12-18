//! Minimal X.509 DER field extraction for gateway TLS pinning and
//! cert-subject auth — no full parser, just the ASN.1 walks Go's
//! gateway auth needs (Go parity):
//!
//! * pinned certs: the fingerprint is the lower-hex SHA-256 of the peer
//!   leaf cert's DER `SubjectPublicKeyInfo` (Go's
//!   `sha256(PeerCertificates[0].RawSubjectPublicKeyInfo)`);
//! * `tls map` / `tls_check_known_urls`: the username candidates are
//!   tried in Go's `checkClientTLSCertSubject` order — email SANs, DNS
//!   SANs, URI SANs, the subject RDN string with DCs appended, then the
//!   plain RDN string. The RDN string replicates Go's
//!   `pkix.Name.ToRDNSequence().String()`: the subject is REBUILT from
//!   the parsed pkix fields (C, ST, L, STREET, POSTALCODE, O, OU, CN,
//!   SERIALNUMBER — in that sequence order, rendered reversed per RFC
//!   2253), so DCs and unknown OIDs never appear in it; NATS re-adds
//!   the DCs (in DER order) as the combined candidate
//!   (`getTLSAuthDCs`).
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

/// The DER bytes of the certificate's SubjectPublicKeyInfo (the exact
/// input Go hashes for pinned_certs).
pub fn spki(der: &[u8]) -> Option<&[u8]> {
    let tbsder = tbs_body(der)?;
    let mut tbs = Cursor {
        der: tbsder,
        pos: 0,
    };
    skip_version_serial(&mut tbs)?;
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

/// version [0] (optional) + certificateSerialNumber.
fn skip_version_serial(tbs: &mut Cursor<'_>) -> Option<()> {
    let (t0, _, _, _) = tbs.tlv()?;
    if t0 == 0xa0 {
        let (t1, _, _, _) = tbs.tlv()?;
        if t1 != 0x02 {
            return None;
        }
    } else if t0 != 0x02 {
        return None;
    }
    Some(())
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

/// The subject Name's RDNSequence content bytes.
fn subject_body(der: &[u8]) -> Option<&[u8]> {
    let tbsder = tbs_body(der)?;
    let mut tbs = Cursor {
        der: tbsder,
        pos: 0,
    };
    skip_version_serial(&mut tbs)?;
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
    Some(subject)
}

/// Parsed subject attribute values bucketed per pkix field, in DER
/// order (Go: x509 parsing fills Name this way; unknown OIDs and
/// non-string values are dropped, DCs are collected separately).
#[derive(Default)]
struct SubjectFields {
    c: Vec<String>,
    st: Vec<String>,
    l: Vec<String>,
    street: Vec<String>,
    postal: Vec<String>,
    o: Vec<String>,
    ou: Vec<String>,
    /// Go's Name keeps the LAST CN/serial value.
    cn: Option<String>,
    serial: Option<String>,
    dcs: Vec<String>,
}

fn subject_fields(der: &[u8]) -> Option<SubjectFields> {
    let subject = subject_body(der)?;
    let mut f = SubjectFields::default();
    let mut seq = Cursor {
        der: subject,
        pos: 0,
    };
    while seq.pos < seq.der.len() {
        let (t, rdn, _, _) = seq.tlv()?;
        if t != 0x31 {
            return None; // RelativeDistinguishedName ::= SET
        }
        let mut set = Cursor { der: rdn, pos: 0 };
        while set.pos < set.der.len() {
            let (t, atv, _, _) = set.tlv()?;
            if t != 0x30 {
                return None; // AttributeTypeAndValue ::= SEQUENCE
            }
            let mut a = Cursor { der: atv, pos: 0 };
            let (t, oid, _, _) = a.tlv()?;
            if t != 0x06 {
                return None;
            }
            let (t, val, _, _) = a.tlv()?;
            // Go's asn1 decodes the string types into Go strings and
            // ignores everything else — same here (best-effort UTF-8 for
            // the non-ASCII string types).
            if !matches!(t, 0x0c | 0x13 | 0x16 | 0x14 | 0x1a | 0x1c | 0x1e) {
                continue;
            }
            let v = String::from_utf8_lossy(val).into_owned();
            match decode_oid(oid).as_slice() {
                [2, 5, 4, 3] => f.cn = Some(v),
                [2, 5, 4, 5] => f.serial = Some(v),
                [2, 5, 4, 6] => f.c.push(v),
                [2, 5, 4, 7] => f.l.push(v),
                [2, 5, 4, 8] => f.st.push(v),
                [2, 5, 4, 9] => f.street.push(v),
                [2, 5, 4, 10] => f.o.push(v),
                [2, 5, 4, 11] => f.ou.push(v),
                [2, 5, 4, 17] => f.postal.push(v),
                [0, 9, 2342, 19200300, 100, 1, 25] => f.dcs.push(v),
                _ => {} // unknown OIDs: dropped, like Go's Name parsing
            }
        }
    }
    Some(f)
}

/// The subject Name as Go's pkix.RDNSequence.String() renders it: the
/// sequence is REBUILT from the parsed fields (C, ST, L, STREET,
/// POSTALCODE, O, OU, CN, SERIALNUMBER) and rendered reversed (RFC 2253),
/// values escaped Go's way. DCs and unknown OIDs never appear here.
pub fn subject_rdn_string(der: &[u8]) -> Option<String> {
    let f = subject_fields(der)?;
    let mut out = String::new();
    fn push(out: &mut String, ty: &str, v: &str) {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(ty);
        out.push('=');
        out.push_str(&escape_rdn_value(v));
    }
    if let Some(s) = &f.serial {
        push(&mut out, "SERIALNUMBER", s);
    }
    if let Some(cn) = &f.cn {
        push(&mut out, "CN", cn);
    }
    for v in f.ou.iter().rev() {
        push(&mut out, "OU", v);
    }
    for v in f.o.iter().rev() {
        push(&mut out, "O", v);
    }
    for v in f.postal.iter().rev() {
        push(&mut out, "POSTALCODE", v);
    }
    for v in f.street.iter().rev() {
        push(&mut out, "STREET", v);
    }
    for v in f.l.iter().rev() {
        push(&mut out, "L", v);
    }
    for v in f.st.iter().rev() {
        push(&mut out, "ST", v);
    }
    for v in f.c.iter().rev() {
        push(&mut out, "C", v);
    }
    Some(out)
}

/// The subject's DC values in DER order (Go: getTLSAuthDCs).
pub fn subject_dcs(der: &[u8]) -> Option<Vec<String>> {
    Some(subject_fields(der)?.dcs)
}

/// subjectAltName entries, bucketed like Go's cert fields.
#[derive(Default)]
pub struct SanNames {
    pub emails: Vec<String>,
    pub dns: Vec<String>,
    pub uris: Vec<String>,
}

/// Parse the subjectAltName extension (2.5.29.17): GeneralNames ::=
/// SEQUENCE OF GeneralName; the primitive context tags [1] rfc822Name,
/// [2] dNSName and [6] uniformResourceIdentifier carry IA5 strings
/// (IP addresses [7] and the exotic kinds are skipped, like Go's
/// EmailAddresses/DNSNames/URIs fields).
pub fn subject_alt_names(der: &[u8]) -> Option<SanNames> {
    let tbsder = tbs_body(der)?;
    let mut tbs = Cursor {
        der: tbsder,
        pos: 0,
    };
    skip_version_serial(&mut tbs)?;
    // signature, issuer, validity, subject, subjectPublicKeyInfo
    for _ in 0..5 {
        let (t, _, _, _) = tbs.tlv()?;
        if t != 0x30 {
            return None;
        }
    }
    // Optional issuerUniqueID [1] / subjectUniqueID [2], then
    // extensions [3] EXPLICIT SEQUENCE OF Extension.
    let mut exts: Option<&[u8]> = None;
    while tbs.pos < tbs.der.len() {
        let (t, body, _, _) = tbs.tlv()?;
        match t {
            0xa1 | 0xa2 => continue,
            0xa3 => {
                // [3] EXPLICIT wraps the extensions SEQUENCE.
                let mut inner = Cursor { der: body, pos: 0 };
                let (t2, seq, _, _) = inner.tlv()?;
                if t2 != 0x30 {
                    return None;
                }
                exts = Some(seq);
                break;
            }
            _ => return None,
        }
    }
    let mut out = SanNames::default();
    let Some(exts) = exts else {
        return Some(out);
    };
    let mut seq = Cursor { der: exts, pos: 0 };
    while seq.pos < seq.der.len() {
        let (t, ext, _, _) = seq.tlv()?;
        if t != 0x30 {
            return None;
        }
        let mut e = Cursor { der: ext, pos: 0 };
        let (t, oid, _, _) = e.tlv()?;
        if t != 0x06 {
            return None;
        }
        let is_san = decode_oid(oid).as_slice() == [2, 5, 29, 17];
        // critical BOOLEAN (optional), then the OCTET STRING value.
        let (t, mut val, _, _) = e.tlv()?;
        if t == 0x01 {
            let (t2, v2, _, _) = e.tlv()?;
            if t2 != 0x04 {
                return None;
            }
            val = v2;
        } else if t != 0x04 {
            return None;
        }
        if !is_san {
            continue;
        }
        // The OCTET STRING contains the DER GeneralNames SEQUENCE.
        let mut g = Cursor { der: val, pos: 0 };
        let (t, names, _, _) = g.tlv()?;
        if t != 0x30 {
            return None;
        }
        let mut n = Cursor { der: names, pos: 0 };
        while n.pos < n.der.len() {
            let (t, v, _, _) = n.tlv()?;
            match t {
                0x81 => out.emails.push(String::from_utf8_lossy(v).into_owned()),
                0x82 => out.dns.push(String::from_utf8_lossy(v).into_owned()),
                0x86 => out.uris.push(String::from_utf8_lossy(v).into_owned()),
                _ => {} // [0] otherName, [3] x400, [4] dirName, [5] EDIParty, [7] iPAddress, [8] registeredID
            }
        }
    }
    Some(out)
}

/// Gateway TLSMap / tls_check_known_urls username candidates in Go's
/// checkClientTLSCertSubject trial order: email SANs, DNS SANs, URI
/// SANs, then the RDN string with DCs appended (when the subject has
/// DCs), then the plain RDN string. The bool flags DNS-altname
/// candidates — only those take part in tls_check_known_urls matching
/// (Go's isDNSAltName). The LDAP-DN candidate is skipped: the gateway
/// auth fn rejects empty usernames, so it can never match.
pub fn tls_map_candidates(der: &[u8]) -> Option<Vec<(String, bool)>> {
    let mut out = Vec::new();
    if let Some(san) = subject_alt_names(der) {
        for e in san.emails {
            out.push((e, false));
        }
        for d in san.dns {
            out.push((d, true));
        }
        for u in san.uris {
            out.push((u, false));
        }
    }
    let rdn = subject_rdn_string(der)?;
    let dcs = subject_dcs(der).unwrap_or_default();
    if !dcs.is_empty() {
        let joined = dcs
            .iter()
            .map(|v| format!("DC={}", v))
            .collect::<Vec<_>>()
            .join(",");
        out.push((format!("{},{}", rdn, joined), false));
    }
    out.push((rdn, false));
    Some(out)
}

/// Go's dnsAltNameMatches + dnsAltNameLabels core (RFC 6125 §6.4.3):
/// a DNS-altname certificate candidate matches one configured host when
/// the label counts are equal, comparison is case-insensitive, and a
/// leftmost `*` matches exactly one label (wildcards nowhere else).
/// Shared by the gateway (`tls_check_known_urls` vs gateway remotes)
/// and route (`cluster tls verify_cert_and_check_known_urls` vs
/// configured routes) known-URLs checks.
pub fn dns_labels_match(dns: &str, host: &str) -> bool {
    let labels: Vec<String> = dns.to_lowercase().split('.').map(String::from).collect();
    let hl: Vec<String> = host.to_lowercase().split('.').map(String::from).collect();
    if hl.len() != labels.len() {
        return false;
    }
    let start = usize::from(labels.first().map(|l| l == "*").unwrap_or(false));
    labels[start..] == hl[start..]
}

fn decode_oid(oid: &[u8]) -> Vec<u64> {
    let mut arcs = Vec::new();
    let first = match oid.first() {
        Some(b) => *b,
        None => return arcs,
    };
    arcs.push((first / 40) as u64);
    arcs.push((first % 40) as u64);
    let mut v: u64 = 0;
    for b in &oid[1..] {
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
    /// here we exercise the ASN.1 walkers on hand-checked real DER
    /// (openssl-generated, embedded): CN=test-leaf subject, known SPKI.
    const CERT_B64: &str = include_str!("testdata/x509lite_cert.b64");
    const EXPECT_SPKI_SHA256: &str = include_str!("testdata/x509lite_spki_sha256.txt");
    const EXPECT_SUBJECT: &str = include_str!("testdata/x509lite_subject.txt");
    /// SAN/DC-bearing fixture + the candidate list printed by the REAL Go
    /// checkClientTLSCertSubject walk (crypto/x509 + NATS's getTLSAuthDCs
    /// logic), "<candidate>\t<isDNSAltName>" per line, in trial order.
    const SAN_CERT_B64: &str = include_str!("testdata/x509lite_san_cert.b64");
    const SAN_CANDIDATES: &str = include_str!("testdata/x509lite_san_candidates.txt");

    fn decode(b64: &str) -> Vec<u8> {
        use base64::Engine;
        let b64: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap()
    }

    #[test]
    fn spki_fingerprint_matches_openssl() {
        let der = decode(CERT_B64);
        let fp = spki_sha256_hex(&der).unwrap();
        assert_eq!(fp, EXPECT_SPKI_SHA256.trim());
        // The SPKI itself is a well-formed SEQUENCE starting with the
        // rsaEncryption algorithm for the fixture.
        let s = spki(&der).unwrap();
        assert_eq!(s[0], 0x30);
    }

    #[test]
    fn subject_string_matches_go_pkix() {
        let der = decode(CERT_B64);
        assert_eq!(subject_rdn_string(&der).unwrap(), EXPECT_SUBJECT.trim());
    }

    #[test]
    fn tls_candidates_match_go_order() {
        let der = decode(SAN_CERT_B64);
        let got = tls_map_candidates(&der).unwrap();
        let want: Vec<(String, bool)> = SAN_CANDIDATES
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let (c, d) = l.split_once('\t').unwrap();
                (c.to_string(), d == "true")
            })
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn san_buckets_match_go_fields() {
        let der = decode(SAN_CERT_B64);
        let san = subject_alt_names(&der).unwrap();
        assert_eq!(san.emails, vec!["gwuser@example.com"]);
        assert_eq!(san.dns, vec!["san.example.com", "*.wild.example"]);
        assert_eq!(san.uris, vec!["nats://gw.example"]);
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
