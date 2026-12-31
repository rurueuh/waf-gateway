use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use http_body_util::Full;
use hyper::Response;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub const DEFAULT_PAGE: &str = include_str!("../coraza/page.html");

pub fn request_id() -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(t);
    h.write_u64(n);
    let a = h.finish();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(a ^ t.rotate_left(29));
    h2.write_u64(n.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let b = h2.finish();
    format!(
        "{:08X}-{:08X}",
        (a >> 32) as u32 ^ b as u32,
        (b >> 32) as u32 ^ a as u32
    )
}

pub fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02} UTC")
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn render_page(template: &str, request_id: &str, host: &str, time: &str) -> String {
    template
        .replace("{{REQUEST_ID}}", &escape_html(request_id))
        .replace("{{HOST}}", &escape_html(host))
        .replace("{{TIME}}", &escape_html(time))
}

pub fn wants_json(headers: &HeaderMap) -> bool {
    let accept = headers
        .get(http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let json = accept.contains("application/json");
    let html = accept.contains("text/html");
    json && !html
}

pub fn block_response(
    request_id: &str,
    host: &str,
    json: bool,
    template: &str,
) -> Response<Full<Bytes>> {
    let builder = Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("x-waf-status", "block")
        .header("x-waf-request-id", request_id)
        .header(http::header::CACHE_CONTROL, "no-store");
    if json {
        let body = format!("{{\"blocked\":true,\"requestId\":\"{request_id}\"}}\n");
        return builder
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .expect("static block response");
    }
    let body = render_page(template, request_id, host, &utc_now());
    builder
        .header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Full::new(Bytes::from(body)))
        .expect("static block page")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn request_ids_are_unique_and_well_formed() {
        let ids: HashSet<String> = (0..2000).map(|_| request_id()).collect();
        assert_eq!(ids.len(), 2000);
        for id in &ids {
            assert_eq!(id.len(), 17, "{id}");
            assert!(
                id.chars().all(|c| c.is_ascii_hexdigit() || c == '-'),
                "{id}"
            );
        }
    }

    #[test]
    fn page_renders_placeholders_and_escapes() {
        let page = render_page(
            DEFAULT_PAGE,
            "ABCD1234-00FF00FF",
            "<evil>.example",
            "2026-01-01 00:00:00 UTC",
        );
        assert!(page.contains("ABCD1234-00FF00FF"));
        assert!(page.contains("&lt;evil&gt;.example"));
        assert!(!page.contains("{{"));
    }

    #[test]
    fn negotiates_json_only_for_json_clients() {
        let mut h = HeaderMap::new();
        assert!(!wants_json(&h));
        h.insert(http::header::ACCEPT, "application/json".parse().unwrap());
        assert!(wants_json(&h));
        h.insert(
            http::header::ACCEPT,
            "text/html,application/json;q=0.9".parse().unwrap(),
        );
        assert!(!wants_json(&h));
    }

    #[test]
    fn utc_now_has_expected_shape() {
        let t = utc_now();
        assert_eq!(t.len(), 23, "{t}");
        assert!(t.starts_with("20"));
        assert!(t.ends_with(" UTC"));
    }

    #[test]
    fn block_response_never_leaks_rule_ids() {
        let r = block_response("ID", "h", false, DEFAULT_PAGE);
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(r.headers().get("x-waf-rule").is_none());
        assert_eq!(r.headers().get("x-waf-request-id").unwrap(), "ID");
        let j = block_response("ID", "h", true, DEFAULT_PAGE);
        assert_eq!(
            j.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
    }
}
