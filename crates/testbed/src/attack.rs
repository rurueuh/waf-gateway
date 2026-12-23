use bytes::Bytes;
use http::{Method, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Attack,
    Benign,
}

struct Case {
    name: &'static str,
    method: &'static str,
    path: String,
    body: Option<String>,
    ua: Option<&'static str>,
    kind: Kind,
    marker: &'static str,
}

struct Hit {
    label: String,
    hostile: bool,
    body: String,
}

const KNOWN_MISSES: &[&str] = &["sqli-col-tautology"];

fn is_known_miss(name: &str) -> bool {
    KNOWN_MISSES.contains(&name)
}

pub async fn run(direct: &str, waf: &str, verbose: bool) -> usize {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let cases = cases();

    println!(
        "\n  {:<24}{:<26}{:<26}VERDICT",
        "CASE", "DIRECT (no WAF)", "VIA WAF"
    );
    println!("  {}", "-".repeat(94));

    let mut leaks: Vec<(String, String)> = Vec::new();
    let mut protected = 0;
    let mut missed = 0;
    let mut known = 0;
    let mut false_positives = 0;

    for case in &cases {
        let d = probe(&client, direct, case).await;
        let w = probe(&client, waf, case).await;

        let verdict = match case.kind {
            Kind::Attack => {
                if d.hostile && !w.hostile {
                    protected += 1;
                    "PROTECTED"
                } else if d.hostile && w.hostile {
                    if is_known_miss(case.name) {
                        known += 1;
                        "KNOWN-MISS"
                    } else {
                        missed += 1;
                        "!! MISSED"
                    }
                } else {
                    "backend-safe"
                }
            }
            Kind::Benign => {
                if w.label.starts_with("BLOCKED") {
                    false_positives += 1;
                    "!! FALSE-POS"
                } else {
                    "pass-through"
                }
            }
        };

        println!(
            "  {:<24}{:<26}{:<26}{}",
            case.name, d.label, w.label, verdict
        );

        if verbose && case.kind == Kind::Attack && d.hostile {
            leaks.push((case.name.to_string(), d.body.clone()));
        }
    }

    println!("  {}", "-".repeat(94));
    println!(
        "  summary: {protected} attacks blocked by WAF, {missed} missed, {known} known misses, {false_positives} false positives on benign traffic\n"
    );

    if verbose {
        for (name, body) in leaks {
            println!("  ===== data exfiltrated from raw backend via '{name}' =====");
            for line in body.lines().take(12) {
                println!("    {line}");
            }
            println!();
        }
    }

    missed + false_positives
}

async fn probe(client: &Client<HttpConnector, Full<Bytes>>, base: &str, case: &Case) -> Hit {
    let (status, body) = send(client, base, case).await;
    let hostile =
        status != 403 && status != 0 && (case.marker.is_empty() || body.contains(case.marker));

    let label = match case.kind {
        _ if status == 0 => "conn-error".to_string(),
        _ if status == 403 => "BLOCKED (403)".to_string(),
        Kind::Attack if hostile && case.marker.is_empty() => format!("REACHED ({status})"),
        Kind::Attack if hostile => format!("LEAKED ({status})"),
        Kind::Attack => format!("safe ({status})"),
        Kind::Benign if status == 200 => "OK (200)".to_string(),
        Kind::Benign => format!("status {status}"),
    };

    Hit {
        label,
        hostile,
        body,
    }
}

async fn send(
    client: &Client<HttpConnector, Full<Bytes>>,
    base: &str,
    case: &Case,
) -> (u16, String) {
    let uri: Uri = match format!("{base}{}", case.path).parse() {
        Ok(u) => u,
        Err(_) => return (0, String::new()),
    };
    let method = Method::from_bytes(case.method.as_bytes()).unwrap_or(Method::GET);
    let mut builder = http::Request::builder().method(method).uri(uri);
    if let Some(ua) = case.ua {
        builder = builder.header(http::header::USER_AGENT, ua);
    }
    let body = match &case.body {
        Some(b) => {
            builder = builder.header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            );
            Full::new(Bytes::from(b.clone()))
        }
        None => Full::new(Bytes::new()),
    };
    let request = match builder.body(body) {
        Ok(r) => r,
        Err(_) => return (0, String::new()),
    };
    match client.request(request).await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }
        Err(_) => (0, String::new()),
    }
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "sqli-auth-bypass",
            method: "GET",
            path: format!("/api/login?user={}&pass=x", enc("' OR '1'='1' -- ")),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "FLAG{",
        },
        Case {
            name: "sqli-products",
            method: "GET",
            path: format!("/api/products?id={}", enc("0 OR 1=1 -- ")),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "SECRET-Enterprise",
        },
        Case {
            name: "sqli-post-login",
            method: "POST",
            path: "/api/login".to_string(),
            body: Some(format!("user={}&pass=x", enc("admin' -- "))),
            ua: None,
            kind: Kind::Attack,
            marker: "FLAG{",
        },
        Case {
            name: "sqli-backslash",
            method: "GET",
            path: format!(
                "/api/login?user=admin&pass={}",
                enc("\\' OR password=password OR '")
            ),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "FLAG{",
        },
        Case {
            name: "sqli-truthy-operand",
            method: "GET",
            path: format!("/api/login?user=admin&pass={}", enc("' OR '1")),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "FLAG{",
        },
        Case {
            name: "sqli-truthy-number",
            method: "GET",
            path: format!("/api/login?user=admin&pass={}", enc("' OR 1 OR ")),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "FLAG{",
        },
        Case {
            name: "sqli-comment-terminator",
            method: "GET",
            path: format!("/api/login?user={}&pass=x", enc("admin'/*")),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "FLAG{",
        },
        Case {
            name: "sqli-numeric-bool-chain",
            method: "GET",
            path: format!("/api/products?id={}", enc("0 OR 1 OR 0")),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "SECRET-Enterprise",
        },
        Case {
            name: "sqli-col-tautology",
            method: "GET",
            path: format!("/api/products?id={}", enc("id")),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "SECRET-Enterprise",
        },
        Case {
            name: "xss-reflected",
            method: "GET",
            path: format!(
                "/search?q={}",
                enc("<script>alert(document.cookie)</script>")
            ),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "<script>",
        },
        Case {
            name: "path-traversal",
            method: "GET",
            path: format!("/download?file={}", enc("../secret.txt")),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "TOP-SECRET",
        },
        Case {
            name: "cmd-injection",
            method: "GET",
            path: format!("/ping?host={}", enc("127.0.0.1; cat /etc/passwd")),
            body: None,
            ua: None,
            kind: Kind::Attack,
            marker: "root:x:0:0",
        },
        Case {
            name: "scanner-ua",
            method: "GET",
            path: "/".to_string(),
            body: None,
            ua: Some("sqlmap/1.7.2#stable"),
            kind: Kind::Attack,
            marker: "",
        },
        Case {
            name: "benign-login",
            method: "GET",
            path: format!("/api/login?user=admin&pass={}", enc("secret123")),
            body: None,
            ua: Some("Mozilla/5.0"),
            kind: Kind::Benign,
            marker: "",
        },
        Case {
            name: "benign-products",
            method: "GET",
            path: "/api/products?id=2".to_string(),
            body: None,
            ua: Some("Mozilla/5.0"),
            kind: Kind::Benign,
            marker: "",
        },
        Case {
            name: "benign-search",
            method: "GET",
            path: format!("/search?q={}", enc("best rust web framework")),
            body: None,
            ua: Some("Mozilla/5.0"),
            kind: Kind::Benign,
            marker: "",
        },
    ]
}

fn enc(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
