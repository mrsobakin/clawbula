//! `clawbula book`: reading certificate files for `book publish` and
//! human-readable formatting of the `book status` and `book publish` answers.

use std::fmt::Write;

use clawbula_core::cert::{CERTIFICATE_BANNER, Certificate, is_blank, pem_decode};
use serde_json::Value;

/// Reads the certificates to publish from a file's contents: one or more
/// `CLAWBULA CERTIFICATE` PEM blocks, or a single raw DER certificate.
/// Each is parsed locally so a bad file fails before reaching the daemon,
/// which still verifies it against its CAs.
pub fn read_certs(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let ders = if is_pem(data) {
        let mut out = Vec::new();
        let mut rest = data;
        while !is_blank(rest) {
            let (block, r) = pem_decode(rest);
            let Some(block) = block else {
                return Err(format!(
                    "certificate {}: not a PEM block (or trailing garbage)",
                    out.len() + 1
                ));
            };
            if block.kind != CERTIFICATE_BANNER {
                return Err(format!(
                    "certificate {}: a {:?} PEM block, not a {CERTIFICATE_BANNER:?}",
                    out.len() + 1,
                    block.kind
                ));
            }
            out.push(block.bytes);
            rest = r;
        }
        out
    } else {
        vec![data.to_vec()]
    };
    if ders.is_empty() {
        return Err("no certificate in the file".into());
    }
    for (i, der) in ders.iter().enumerate() {
        Certificate::unmarshal(der).map_err(|e| format!("certificate {}: {e}", i + 1))?;
    }
    Ok(ders)
}

/// PEM if it is text that has a BEGIN line; DER (binary, starting with a
/// SEQUENCE tag) never is.
fn is_pem(data: &[u8]) -> bool {
    std::str::from_utf8(data).is_ok_and(|s| s.contains("-----BEGIN ") || s.trim().is_empty())
}

fn str_of(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn yes_no(v: &Value) -> &'static str {
    if v.as_bool() == Some(true) {
        "yes"
    } else {
        "no"
    }
}

/// Formats Unix seconds as an RFC 3339 UTC date, e.g. `2026-12-06T09:30:00Z`.
pub fn date(secs: i64) -> String {
    // Howard Hinnant's civil_from_days; years outside 0..=9999 print raw.
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    if !(0..=9999).contains(&y) {
        return secs.to_string();
    }
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        tod / 3_600,
        tod / 60 % 60,
        tod % 60
    )
}

/// Left-aligned columns separated by two spaces, indented by two.
fn table(out: &mut String, head: &[&str], rows: &[Vec<String>]) {
    let mut w: Vec<usize> = head.iter().map(|h| h.len()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let line = |out: &mut String, cells: &[&str]| {
        let mut l = String::from(" ");
        for (i, c) in cells.iter().enumerate() {
            let _ = write!(l, " {c:<0$} ", w[i]);
        }
        let _ = writeln!(out, "{}", l.trim_end());
    };
    line(out, head);
    for r in rows {
        let cells: Vec<&str> = r.iter().map(String::as_str).collect();
        line(out, &cells);
    }
}

/// Renders a `book status` answer.
pub fn render_status(st: &Value) -> String {
    let mut o = String::new();
    if let Some(e) = st.get("error") {
        let _ = writeln!(o, "error: {}", str_of(e));
        return o;
    }
    let _ = writeln!(o, "book: {}", st["path"].as_str().unwrap_or("RAM only"));
    let _ = writeln!(o, "  require sync: {}", yes_no(&st["require_sync"]));
    let _ = writeln!(o, "  synced: {}", yes_no(&st["synced"]));
    let w = &st["walk"];
    if w.is_object() {
        let _ = writeln!(
            o,
            "  syncing: from {}, CA {}, {} pages, {} pending",
            str_of(&w["peer"]),
            str_of(&w["ca_id"]),
            w["pages"].as_u64().unwrap_or(0),
            w["pending"].as_u64().unwrap_or(0)
        );
    }

    let cas = st["cas"].as_array().cloned().unwrap_or_default();
    let _ = writeln!(o, "\nCAs: {}", cas.len());
    let rows: Vec<Vec<String>> = cas
        .iter()
        .map(|c| {
            let fp = str_of(&c["fingerprint"]);
            vec![
                str_of(&c["ca_id"]).to_string(),
                str_of(&c["name"]).to_string(),
                fp.get(..16).unwrap_or(fp).to_string(),
                yes_no(&c["synced"]).to_string(),
                yes_no(&c["active"]).to_string(),
                c["entries"].as_u64().unwrap_or(0).to_string(),
                str_of(&c["digest"]).to_string(),
            ]
        })
        .collect();
    if !rows.is_empty() {
        table(
            &mut o,
            &[
                "CA ID",
                "NAME",
                "FINGERPRINT",
                "SYNCED",
                "ACTIVE",
                "ENTRIES",
                "DIGEST",
            ],
            &rows,
        );
    }

    let entries = st["entries"].as_array().cloned().unwrap_or_default();
    let _ = writeln!(o, "\nentries: {}", entries.len());
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            let t = |k: &str| e[k].as_i64().map(date).unwrap_or_default();
            vec![
                str_of(&e["addr"]).to_string(),
                str_of(&e["name"]).to_string(),
                str_of(&e["ca_id"]).to_string(),
                str_of(&e["kind"]).to_string(),
                str_of(&e["status"]).replace('_', " "),
                t("not_before"),
                t("not_after"),
            ]
        })
        .collect();
    if !rows.is_empty() {
        table(
            &mut o,
            &[
                "ADDRESS",
                "NAME",
                "CA ID",
                "KIND",
                "STATUS",
                "NOT BEFORE",
                "NOT AFTER",
            ],
            &rows,
        );
    }
    o
}

/// Renders the `ok` report of a `book publish` answer.
pub fn render_publish(report: &Value) -> String {
    let mut o = String::new();
    let entries = report["entries"].as_array().cloned().unwrap_or_default();
    let n = entries.len();
    let _ = writeln!(
        o,
        "published {n} certificate{}:",
        if n == 1 { "" } else { "s" }
    );
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                str_of(&e["addr"]).to_string(),
                str_of(&e["name"]).to_string(),
                if e["revocation"].as_bool() == Some(true) {
                    "revocation"
                } else {
                    "cert"
                }
                .to_string(),
                str_of(&e["outcome"]).to_string(),
            ]
        })
        .collect();
    table(&mut o, &["ADDRESS", "NAME", "KIND", "OUTCOME"], &rows);
    let ev = report["evicted"].as_u64().unwrap_or(0);
    let _ = writeln!(o, "evicted: {ev} session{}", if ev == 1 { "" } else { "s" });
    let pushed: Vec<String> = report["pushed_to"]
        .as_array()
        .map(|a| a.iter().map(|x| str_of(x).to_string()).collect())
        .unwrap_or_default();
    if pushed.is_empty() {
        let _ = writeln!(o, "pushed to: no peer (none connected)");
    } else {
        let _ = writeln!(o, "pushed to: {}", pushed.join(", "));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use clawbula_core::cert::pem_encode;

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01T00:00:00Z");
        assert_eq!(date(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(date(1_796_550_645), "2026-12-06T09:50:45Z");
        assert_eq!(date(-1), "1969-12-31T23:59:59Z");
        assert_eq!(date(i64::MAX), i64::MAX.to_string());
        assert_eq!(date(253_402_300_799), "9999-12-31T23:59:59Z");
        assert_eq!(date(253_402_300_800), "253402300800");
    }

    #[test]
    fn renders_book_status() {
        let st = serde_json::json!({
            "path": null,
            "require_sync": true,
            "synced": false,
            "cas": [{
                "ca_id": "0a0b0c0d", "name": "ca", "fingerprint": "00112233445566778899aabbccddeeff",
                "synced": true, "active": true, "entries": 2, "digest": "aabbccddeeff001122334455"
            }],
            "entries": [
                {"addr": "10.1.0.2", "name": "a", "ca_id": "0a0b0c0d", "fingerprint": "ff",
                 "kind": "cert", "not_before": 0, "not_after": 951_782_400, "status": "usable"},
                {"addr": "10.1.0.30", "name": "gone", "ca_id": "0a0b0c0d", "fingerprint": "ee",
                 "kind": "revocation", "not_before": 0, "not_after": 86_400, "status": "not_yet_valid"}
            ],
            "walk": {"peer": "10.1.0.1", "ca_id": "0a0b0c0d", "pages": 3, "pending": 1}
        });
        let want = "\
book: RAM only
  require sync: yes
  synced: no
  syncing: from 10.1.0.1, CA 0a0b0c0d, 3 pages, 1 pending

CAs: 1
  CA ID     NAME  FINGERPRINT       SYNCED  ACTIVE  ENTRIES  DIGEST
  0a0b0c0d  ca    0011223344556677  yes     yes     2        aabbccddeeff001122334455

entries: 2
  ADDRESS    NAME  CA ID     KIND        STATUS         NOT BEFORE            NOT AFTER
  10.1.0.2   a     0a0b0c0d  cert        usable         1970-01-01T00:00:00Z  2000-02-29T00:00:00Z
  10.1.0.30  gone  0a0b0c0d  revocation  not yet valid  1970-01-01T00:00:00Z  1970-01-02T00:00:00Z
";
        assert_eq!(render_status(&st), want);
        let empty = serde_json::json!({
            "path": "/var/lib/clawbula/book", "require_sync": false, "synced": true,
            "cas": [], "entries": [], "walk": null
        });
        assert_eq!(
            render_status(&empty),
            "book: /var/lib/clawbula/book\n  require sync: no\n  synced: yes\n\nCAs: 0\n\nentries: 0\n"
        );
        assert_eq!(
            render_status(&serde_json::json!({"error": "nope"})),
            "error: nope\n"
        );
    }

    #[test]
    fn renders_publish() {
        let r = serde_json::json!({
            "entries": [
                {"addr": "10.1.0.30", "name": "gone", "fingerprint": "ee", "revocation": true, "outcome": "revoked"},
                {"addr": "10.1.0.2", "name": "a", "fingerprint": "ff", "revocation": false, "outcome": "unchanged"}
            ],
            "evicted": 1,
            "pushed_to": ["10.1.0.1", "10.1.0.9"]
        });
        let want = "\
published 2 certificates:
  ADDRESS    NAME  KIND        OUTCOME
  10.1.0.30  gone  revocation  revoked
  10.1.0.2   a     cert        unchanged
evicted: 1 session
pushed to: 10.1.0.1, 10.1.0.9
";
        assert_eq!(render_publish(&r), want);
        let r = serde_json::json!({
            "entries": [{"addr": "10.1.0.2", "name": "a", "fingerprint": "ff", "revocation": false, "outcome": "added"}],
            "evicted": 0,
            "pushed_to": []
        });
        let text = render_publish(&r);
        assert!(text.starts_with("published 1 certificate:\n"));
        assert!(text.ends_with("evicted: 0 sessions\npushed to: no peer (none connected)\n"));
    }

    #[test]
    fn reads_pem_and_der() {
        use clawbula_core::cert::test_helpers::{new_test_ca, new_test_cert};
        let (nb, na) = (1_700_000_000, 1_900_000_000);
        let ca = new_test_ca(nb, na, &[], &[], &[]);
        let host =
            |name, net: &str| new_test_cert(&ca, name, nb, na, &[net.parse().unwrap()], &[], &[]);
        let (da, db) = (
            host("a", "10.1.0.2/16").cert.marshal(),
            host("b", "10.1.0.3/16").cert.marshal(),
        );

        assert_eq!(read_certs(&da), Ok(vec![da.clone()]));
        let mut bundle = b"# two hosts\n".to_vec();
        bundle.extend(pem_encode(CERTIFICATE_BANNER, &da));
        bundle.extend(b"\n");
        bundle.extend(pem_encode(CERTIFICATE_BANNER, &db));
        assert_eq!(read_certs(&bundle), Ok(vec![da.clone(), db.clone()]));

        assert!(read_certs(b"").unwrap_err().contains("no certificate"));
        assert!(read_certs(b"  \n").unwrap_err().contains("no certificate"));
        assert!(
            read_certs(b"garbage")
                .unwrap_err()
                .contains("certificate 1")
        );
        let mut trailing = pem_encode(CERTIFICATE_BANNER, &da);
        trailing.extend(b"junk -----BEGIN \n");
        assert!(read_certs(&trailing).unwrap_err().contains("certificate 2"));
        let key = pem_encode("CLAWBULA X25519 PRIVATE KEY", &[0; 32]);
        assert!(read_certs(&key).unwrap_err().contains("not a"));
        let bad = pem_encode(CERTIFICATE_BANNER, b"not der");
        assert!(read_certs(&bad).unwrap_err().starts_with("certificate 1:"));
    }
}
