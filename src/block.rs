use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use http_body_util::Full;
use hyper::Response;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub const DEFAULT_PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Request blocked</title>
<style>
  :root { color-scheme: light dark; --bg:#f5f6f8; --card:#ffffff; --fg:#1a1d24; --muted:#5b6474; --line:#e3e6ec; --accent:#b91c1c; }
  @media (prefers-color-scheme: dark) { :root { --bg:#0b0d12; --card:#13161d; --fg:#e6e8ee; --muted:#8b93a7; --line:#252a35; --accent:#f87171; } }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; background:var(--bg); color:var(--fg); font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
  main { width:100%; max-width:520px; background:var(--card); border:1px solid var(--line); border-radius:14px; padding:32px 32px 28px; }
  .badge { display:inline-flex; align-items:center; gap:8px; color:var(--accent); font-weight:700; font-size:13px; letter-spacing:.08em; text-transform:uppercase; }
  .badge svg { width:18px; height:18px; }
  h1 { margin:14px 0 8px; font-size:24px; line-height:1.25; }
  p { margin:0 0 14px; color:var(--muted); }
  dl { margin:22px 0 0; padding-top:18px; border-top:1px solid var(--line); display:grid; grid-template-columns:auto 1fr; gap:8px 16px; font-size:14px; }
  dt { color:var(--muted); }
  dd { margin:0; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; word-break:break-all; }
  dd.id { font-weight:700; font-size:15px; letter-spacing:.04em; user-select:all; }
  footer { margin-top:22px; font-size:12px; color:var(--muted); }
</style>
</head>
<body>
<main role="main">
  <span class="badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3z"/><path d="m9 9 6 6M15 9l-6 6"/></svg>Request blocked</span>
  <h1>This request was blocked by the web application firewall.</h1>
  <p>The request matched a security rule and was not delivered to the application. If you believe this is a mistake, contact the site owner and give them the request ID below.</p>
  <dl>
    <dt>Request ID</dt><dd class="id">{{REQUEST_ID}}</dd>
    <dt>Host</dt><dd>{{HOST}}</dd>
    <dt>Time</dt><dd>{{TIME}}</dd>
  </dl>
  <footer>Protected by waf-gateway</footer>
</main>
</body>
</html>
"#;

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
