use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::sync::Mutex;

pub const MAX_TRACKED_HOSTS: usize = 128;
pub const MAX_HOST_LABEL_BYTES: usize = 253;
pub const OTHER_HOST: &str = "other";

#[derive(Default)]
pub struct Metrics {
    hosts: Mutex<HashSet<String>>,
    requests: Mutex<HashMap<RequestKey, u64>>,
    hits: Mutex<HashMap<HitKey, u64>>,
}

#[derive(Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct RequestKey {
    host: String,
    mode: &'static str,
    decision: &'static str,
}

#[derive(Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct HitKey {
    host: String,
    rule: u32,
    name: String,
}

impl Metrics {
    pub fn host_label(&self, host: &str) -> String {
        let Some(name) = normalize_host(host) else {
            return OTHER_HOST.to_owned();
        };
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        if hosts.contains(name.as_ref()) {
            return name.into_owned();
        }
        if hosts.len() >= MAX_TRACKED_HOSTS {
            return OTHER_HOST.to_owned();
        }
        let name = name.into_owned();
        hosts.insert(name.clone());
        name
    }

    pub fn record_request(&self, host: &str, mode: &'static str, decision: &'static str) {
        let key = RequestKey {
            host: self.host_label(host),
            mode,
            decision,
        };
        let mut map = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(key).or_insert(0) += 1;
    }

    pub fn record_hit(&self, host: &str, rule: u32, name: &str) {
        let key = HitKey {
            host: self.host_label(host),
            rule,
            name: name.to_owned(),
        };
        let mut map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(key).or_insert(0) += 1;
    }

    pub fn render(&self) -> String {
        render_all(std::iter::once((None, self)))
    }
}

pub fn render_all<'a>(
    sets: impl Iterator<Item = (Option<&'a str>, &'a Metrics)> + Clone,
) -> String {
    let label = |project: Option<&str>| {
        project.map_or_else(String::new, |p| format!("project=\"{}\",", escape(p)))
    };
    let mut out = String::new();
    out.push_str("# HELP waf_requests_total Requests evaluated by the WAF.\n");
    out.push_str("# TYPE waf_requests_total counter\n");
    for (project, metrics) in sets.clone() {
        let mut requests: Vec<(RequestKey, u64)> = {
            let map = metrics.requests.lock().unwrap_or_else(|e| e.into_inner());
            map.iter().map(|(k, v)| (k.clone(), *v)).collect()
        };
        requests.sort();
        for (k, v) in &requests {
            let _ = writeln!(
                out,
                "waf_requests_total{{{}host=\"{}\",mode=\"{}\",decision=\"{}\"}} {}",
                label(project),
                escape(&k.host),
                k.mode,
                k.decision,
                v
            );
        }
    }
    out.push_str("# HELP waf_rule_hits_total Rule hits recorded by the WAF.\n");
    out.push_str("# TYPE waf_rule_hits_total counter\n");
    for (project, metrics) in sets {
        let mut hits: Vec<(HitKey, u64)> = {
            let map = metrics.hits.lock().unwrap_or_else(|e| e.into_inner());
            map.iter().map(|(k, v)| (k.clone(), *v)).collect()
        };
        hits.sort();
        for (k, v) in &hits {
            let _ = writeln!(
                out,
                "waf_rule_hits_total{{{}host=\"{}\",rule=\"{}\",name=\"{}\"}} {}",
                label(project),
                escape(&k.host),
                k.rule,
                escape(&k.name),
                v
            );
        }
    }
    out
}

fn normalize_host(raw: &str) -> Option<Cow<'_, str>> {
    let raw = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    let name = if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        let address = &rest[..end];
        let port = &rest[end + 1..];
        let literal = !address.is_empty()
            && address
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
        if !literal || !valid_port(port) {
            return None;
        }
        &raw[..end + 2]
    } else {
        let (name, port) = match raw.find(':') {
            Some(colon) => (&raw[..colon], &raw[colon..]),
            None => (raw, ""),
        };
        if !valid_port(port) {
            return None;
        }
        let name = name.strip_suffix('.').unwrap_or(name);
        let labels_ok = name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if !labels_ok {
            return None;
        }
        name
    };
    if name.is_empty() || name.len() > MAX_HOST_LABEL_BYTES {
        return None;
    }
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Cow::Owned(name.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(name))
    }
}

fn valid_port(port: &str) -> bool {
    match port.strip_prefix(':') {
        Some(digits) => digits.len() <= 5 && digits.bytes().all(|b| b.is_ascii_digit()),
        None => port.is_empty(),
    }
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_sorted_counters() {
        let m = Metrics::default();
        m.record_request("b.example", "enforce", "allow");
        m.record_request("a.example", "enforce", "block");
        m.record_request("a.example", "enforce", "block");
        m.record_hit("a.example", 942100, "sqli-union");
        let text = m.render();
        let a = text
            .find("host=\"a.example\",mode=\"enforce\",decision=\"block\"} 2")
            .unwrap();
        let b = text
            .find("host=\"b.example\",mode=\"enforce\",decision=\"allow\"} 1")
            .unwrap();
        assert!(a < b);
        assert!(text.contains(
            "waf_rule_hits_total{host=\"a.example\",rule=\"942100\",name=\"sqli-union\"} 1"
        ));
    }

    #[test]
    fn host_variants_share_one_series() {
        let m = Metrics::default();
        for host in [
            "app.example",
            "APP.Example",
            "app.example:443",
            "app.example:8080",
            "app.example.",
            " app.example ",
        ] {
            m.record_request(host, "enforce", "allow");
        }
        let text = m.render();
        assert!(text.contains("host=\"app.example\",mode=\"enforce\",decision=\"allow\"} 6"));
        assert_eq!(text.matches("waf_requests_total{").count(), 1);
    }

    #[test]
    fn ordinary_hosts_keep_their_own_label() {
        let m = Metrics::default();
        for host in [
            "example.com",
            "my-app-01.example.co.uk:8443",
            "xn--bcher-kva.example",
            "localhost:3000",
            "203.0.113.20",
            "[2001:db8::1]:8443",
            "under_score.internal",
        ] {
            m.record_request(host, "enforce", "allow");
        }
        let text = m.render();
        for label in [
            "host=\"example.com\"",
            "host=\"my-app-01.example.co.uk\"",
            "host=\"xn--bcher-kva.example\"",
            "host=\"localhost\"",
            "host=\"203.0.113.20\"",
            "host=\"[2001:db8::1]\"",
            "host=\"under_score.internal\"",
        ] {
            assert!(text.contains(label), "{label} missing in {text}");
        }
        assert!(!text.contains("host=\"other\""));
    }

    #[test]
    fn malformed_hosts_are_counted_as_other() {
        let m = Metrics::default();
        let long_port = format!("app.example:{}", "9".repeat(400_000));
        let long_name = format!("{}.example", "a.".repeat(200));
        for host in [
            "",
            "evil\"host",
            "app.example:80abc",
            "app.example/path",
            "-bad.example",
            "a..b",
            "caf\u{e9}.example",
            "[::1",
            "[not-an-address]",
            long_port.as_str(),
            long_name.as_str(),
        ] {
            m.record_request(host, "enforce", "block");
            m.record_hit(host, 942100, "sqli-union");
        }
        let text = m.render();
        assert!(text.contains("host=\"other\",mode=\"enforce\",decision=\"block\"} 11"));
        assert!(text.contains("host=\"other\",rule=\"942100\",name=\"sqli-union\"} 11"));
        assert_eq!(text.matches("waf_requests_total{").count(), 1);
        assert!(text.len() < 1024);
    }

    #[test]
    fn distinct_hosts_are_capped() {
        let m = Metrics::default();
        m.record_request("first.example", "enforce", "allow");
        for i in 0..10_000 {
            let host = format!("h{i}.attacker.example");
            m.record_request(&host, "enforce", "allow");
            m.record_hit(&host, 1, "r");
        }
        m.record_request("first.example", "enforce", "allow");
        let text = m.render();
        assert_eq!(
            text.matches("waf_requests_total{").count(),
            MAX_TRACKED_HOSTS + 1
        );
        assert_eq!(
            text.matches("waf_rule_hits_total{").count(),
            MAX_TRACKED_HOSTS
        );
        assert!(text.contains("host=\"first.example\",mode=\"enforce\",decision=\"allow\"} 2"));
        let overflow = 10_000 - (MAX_TRACKED_HOSTS - 1);
        assert!(text.contains(&format!(
            "host=\"other\",mode=\"enforce\",decision=\"allow\"}} {overflow}"
        )));
    }
}
