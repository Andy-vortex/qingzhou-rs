//! Parsing of probe responses.

use crate::line::normalize_ipv4;

/// The `ip=` line of a Cloudflare trace response (first such line only), as a canonical IPv4 address.
pub fn trace_ip(body: &str) -> Option<String> {
    let value = body
        .split('\n')
        .filter_map(|line| line.strip_prefix("ip="))
        .map(|rest| rest.split('\r').next().unwrap_or(""))
        .find(|value| !value.is_empty())?;
    normalize_ipv4(value)
}

/// The first dotted-quad in free text that is a valid IPv4 address. A candidate is a maximal run of digits and dots
/// shaped like `d{1,3}.d{1,3}.d{1,3}.d{1,3}`; runs touching more digits or dots are not candidates.
pub fn first_ipv4(body: &str) -> Option<String> {
    body.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .filter(|run| is_quad(run))
        .find_map(normalize_ipv4)
}

fn is_quad(run: &str) -> bool {
    let parts: Vec<&str> = run.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| (1..=3).contains(&p.len()))
}

/// The A-record addresses of a DNS-over-HTTPS JSON answer, distinct and in order. `None` when the body is not JSON;
/// an empty list when there is no answer section. Records that are not type 1 or carry no valid IPv4 are skipped.
pub fn parse_doh_answers(body: &str) -> Option<Vec<String>> {
    let doc: serde_json::Value = serde_json::from_str(body).ok()?;
    let Some(answers) = doc.get("Answer").and_then(|a| a.as_array()) else {
        return Some(Vec::new());
    };
    let mut out: Vec<String> = Vec::new();
    for answer in answers {
        if answer.get("type").and_then(serde_json::Value::as_i64) != Some(1) {
            continue;
        }
        if let Some(ip) = answer
            .get("data")
            .and_then(|d| d.as_str())
            .and_then(normalize_ipv4)
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VerifierTests.Trace_parsing
    #[test]
    fn trace_parsing() {
        let cases: [(&str, Option<&str>); 7] = [
            ("ip=\nip=203.0.113.11\n", Some("203.0.113.11")),
            (
                "fl=12\nh=1.1.1.1\nip=203.0.113.10\nts=1\n",
                Some("203.0.113.10"),
            ),
            ("<html>redirect</html>", None),
            ("ip=not-an-ip", None),
            ("ip=2001:db8::1", None),
            (
                "fl=1\r\nip=198.51.100.9\r\nloc=US\r\n",
                Some("198.51.100.9"),
            ),
            ("ip=bad\nip=203.0.113.10\n", None),
        ];
        for (body, expected) in cases {
            assert_eq!(trace_ip(body).as_deref(), expected, "{body}");
        }
    }

    /// VerifierTests.Echo_parsing
    #[test]
    fn echo_parsing() {
        let cases = [
            ("198.51.100.7", "198.51.100.7"),
            ("当前 IP：198.51.100.7  来自于：某地", "198.51.100.7"),
            ("999.1.1.1 then 192.0.2.8", "192.0.2.8"),
            ("1.2.3.4.5 or 203.0.113.9", "203.0.113.9"),
        ];
        for (body, expected) in cases {
            assert_eq!(first_ipv4(body).as_deref(), Some(expected), "{body}");
        }
        assert_eq!(first_ipv4("no address here"), None);
    }

    #[test]
    fn doh_answers() {
        let body = r#"{"Status":0,"Answer":[{"name":"a","type":5,"data":"b."},{"type":1,"data":"192.0.2.77"},{"type":1,"data":"192.0.2.77"},{"type":1,"data":"x"},{"type":"1","data":"192.0.2.9"}]}"#;
        assert_eq!(parse_doh_answers(body), Some(vec!["192.0.2.77".to_owned()]));
        assert_eq!(parse_doh_answers(r#"{"Status":3}"#), Some(vec![]));
        assert_eq!(parse_doh_answers("not json"), None);
    }
}
