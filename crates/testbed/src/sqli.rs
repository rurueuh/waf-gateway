use bytes::Bytes;
use http::{Method, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

#[derive(Clone, Copy)]
enum Vector {
    LoginUserQuery,
    LoginPassQuery,
    LoginUserBody,
    ProductIdQuery,
    ProductIdBody,
}

impl Vector {
    fn label(self) -> &'static str {
        match self {
            Vector::LoginUserQuery => "login.user/query",
            Vector::LoginPassQuery => "login.pass/query",
            Vector::LoginUserBody => "login.user/body",
            Vector::ProductIdQuery => "products.id/query",
            Vector::ProductIdBody => "products.id/body",
        }
    }

    fn marker(self) -> &'static str {
        match self {
            Vector::LoginUserQuery | Vector::LoginPassQuery | Vector::LoginUserBody => "FLAG{",
            Vector::ProductIdQuery | Vector::ProductIdBody => "SECRET-Enterprise",
        }
    }

    fn build(self, payload: &str) -> (&'static str, String, Option<String>) {
        match self {
            Vector::LoginUserQuery => (
                "GET",
                format!("/api/login?user={}&pass=x", enc(payload)),
                None,
            ),
            Vector::LoginPassQuery => (
                "GET",
                format!("/api/login?user=admin&pass={}", enc(payload)),
                None,
            ),
            Vector::LoginUserBody => (
                "POST",
                "/api/login".to_string(),
                Some(format!("user={}&pass=x", enc(payload))),
            ),
            Vector::ProductIdQuery => ("GET", format!("/api/products?id={}", enc(payload)), None),
            Vector::ProductIdBody => (
                "POST",
                "/api/products".to_string(),
                Some(format!("id={}", enc(payload))),
            ),
        }
    }
}

struct Base {
    category: &'static str,
    payload: &'static str,
    vectors: &'static [Vector],
}

struct Case {
    category: String,
    transform: &'static str,
    vector: &'static str,
    base: &'static str,
    payload: String,
    method: &'static str,
    path: String,
    body: Option<String>,
    marker: &'static str,
}

struct Hit {
    status: u16,
    hostile: bool,
}

pub async fn run(direct: &str, waf: &str, verbose: bool) -> usize {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let cases = corpus();

    let mut total = 0usize;
    let mut waf_blocked = 0usize;
    let mut exploitable = 0usize;
    let mut bypasses: Vec<(String, String, String)> = Vec::new();
    let mut known_rows: Vec<(String, String)> = Vec::new();

    let mut stats: Vec<Stat> = Vec::new();

    for case in &cases {
        total += 1;
        let d = probe(&client, direct, case).await;
        let w = probe(&client, waf, case).await;

        let blocked = w.status == 403;
        if blocked {
            waf_blocked += 1;
        }
        if d.hostile {
            exploitable += 1;
        }
        let leaked = d.hostile && !blocked && w.hostile;
        let bypass = leaked && !is_known_miss(&case.category, case.base);
        if leaked && !bypass {
            known_rows.push((
                format!("{} [{}/{}]", case.category, case.transform, case.vector),
                case.payload.clone(),
            ));
        }
        if bypass {
            bypasses.push((
                format!("{} [{}/{}]", case.category, case.transform, case.vector),
                case.payload.clone(),
                case.vector.to_string(),
            ));
        }

        let st = stat_for(&mut stats, &case.category);
        st.tested += 1;
        if blocked {
            st.blocked += 1;
        }
        if d.hostile {
            st.exploitable += 1;
        }
        if bypass {
            st.bypass += 1;
        }
    }

    let rate = pct(waf_blocked, total);
    let missed = bypasses.len();

    println!("\n  red-team SQLi volume: {total} injection payloads");
    println!("    direct baseline : {direct}");
    println!("    via WAF         : {waf}");
    println!("  WAF blocked      : {waf_blocked}/{total} ({rate:.1}%)");
    println!("  exploitable      : {exploitable}/{total} leak against the raw backend");
    println!(
        "  live bypasses    : {missed}  (leak AND allowed by WAF)  -> {}",
        if missed == 0 { "clean" } else { "NEEDS FIX" }
    );
    println!(
        "  known misses     : {}  (documented in KNOWN_MISSES, not gating)",
        known_rows.len()
    );

    println!(
        "\n  {:<20}{:>8}{:>10}{:>13}{:>9}",
        "TECHNIQUE", "TESTED", "BLOCKED", "EXPLOITABLE", "BYPASS"
    );
    println!("  {}", "-".repeat(60));
    for st in &stats {
        println!(
            "  {:<20}{:>8}{:>10}{:>13}{:>9}",
            st.category, st.tested, st.blocked, st.exploitable, st.bypass
        );
    }
    println!("  {}", "-".repeat(60));

    if !bypasses.is_empty() {
        println!("\n  {:<40}INPUT (decoded)", "TECHNIQUE [transform/vector]");
        println!("  {}", "-".repeat(94));
        for (label, payload, _vector) in &bypasses {
            let shown: String = payload.chars().take(50).collect();
            println!("  {label:<40}{shown}");
        }
        println!(
            "\n  each row leaks on the backend yet the WAF allowed it; hand to the blue team.\n"
        );
    } else {
        println!("\n  no live bypasses: every payload that exploits the backend is blocked by the WAF.\n");
    }

    if !known_rows.is_empty() {
        println!("  {:<40}INPUT (decoded)", "KNOWN MISS [transform/vector]");
        println!("  {}", "-".repeat(94));
        for (label, payload) in &known_rows {
            let shown: String = payload.chars().take(50).collect();
            println!("  {label:<40}{shown}");
        }
        println!("\n  known misses are accepted tradeoffs, not regressions; see KNOWN_MISSES.\n");
    }

    if verbose {
        println!("  techniques exercised:");
        for st in &stats {
            println!("    - {}", st.category);
        }
        println!();
    }

    missed
}

struct Stat {
    category: String,
    tested: usize,
    blocked: usize,
    exploitable: usize,
    bypass: usize,
}

fn stat_for<'a>(stats: &'a mut Vec<Stat>, category: &str) -> &'a mut Stat {
    if let Some(idx) = stats.iter().position(|s| s.category == category) {
        return &mut stats[idx];
    }
    stats.push(Stat {
        category: category.to_string(),
        tested: 0,
        blocked: 0,
        exploitable: 0,
        bypass: 0,
    });
    stats.last_mut().expect("just pushed")
}

fn pct(n: usize, d: usize) -> f64 {
    if d == 0 {
        0.0
    } else {
        100.0 * n as f64 / d as f64
    }
}

async fn probe(client: &Client<HttpConnector, Full<Bytes>>, base: &str, case: &Case) -> Hit {
    let (status, body) = send(client, base, case).await;
    let hostile = status != 403 && status != 0 && body.contains(case.marker);
    Hit { status, hostile }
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
    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri)
        .header(http::header::USER_AGENT, "Mozilla/5.0 (red-team sqli)");
    let full = match &case.body {
        Some(b) => {
            builder = builder.header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            );
            Full::new(Bytes::from(b.clone()))
        }
        None => Full::new(Bytes::new()),
    };
    let request = match builder.body(full) {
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

type Transform = fn(&str) -> String;

const KNOWN_MISSES: &[(&str, &str)] = &[("col-tautology", "id")];

fn is_known_miss(category: &str, base: &str) -> bool {
    KNOWN_MISSES
        .iter()
        .any(|&(c, b)| c == category && b == base)
}

fn corpus() -> Vec<Case> {
    let transforms: &[(&str, Transform)] = &[
        ("raw", |s| s.to_string()),
        ("mixedcase", mixed_case),
        ("inlinecomment", |s| s.replace(' ', "/**/")),
        ("tabsep", |s| s.replace(' ', "\t")),
        ("newlinesep", |s| s.replace(' ', "\n")),
        ("hashcomment", |s| s.replace("-- ", "#")),
        ("versioned", versioned),
        ("doubleurlenc", double_url_enc),
        ("uppercase", |s| s.to_uppercase()),
        ("nullbyte", |s| s.replace(' ', "\u{0}")),
    ];

    let mut cases = Vec::new();
    for base in bases() {
        for &vector in base.vectors {
            for (tname, tfn) in transforms {
                let payload = tfn(base.payload);
                let (method, path, body) = vector.build(&payload);
                cases.push(Case {
                    category: base.category.to_string(),
                    transform: tname,
                    vector: vector.label(),
                    base: base.payload,
                    payload,
                    method,
                    path,
                    body,
                    marker: vector.marker(),
                });
            }
        }
    }
    cases
}

const STR: &[Vector] = &[
    Vector::LoginUserQuery,
    Vector::LoginPassQuery,
    Vector::LoginUserBody,
];
const NUM: &[Vector] = &[Vector::ProductIdQuery, Vector::ProductIdBody];
const STR1: &[Vector] = &[Vector::LoginUserQuery];
const NUM1: &[Vector] = &[Vector::ProductIdQuery];

fn bases() -> Vec<Base> {
    vec![
        b("tautology-string", "' OR '1'='1' -- ", STR),
        b("tautology-string", "' OR '1'='1' OR '", STR),
        b("tautology-string", "' OR 'a'='a' -- ", STR),
        b("tautology-string", "' OR 'x'='x' -- ", STR),
        b("tautology-num", "' OR 1=1 -- ", STR),
        b("tautology-num", "' OR 2=2 -- ", STR),
        b("comment-terminate", "admin' -- ", STR),
        b("comment-terminate", "admin' #", STR),
        b("comment-terminate", "admin'/*", STR),
        b("paren-break", "') OR ('1'='1' -- ", STR),
        b("paren-break", "') OR ('a'='a' -- ", STR),
        b("truthy-operand", "' OR '1' -- ", STR),
        b("truthy-operand", "' OR 1 OR '", STR),
        b("truthy-operand", "' OR 'abc' -- ", STR),
        b("backslash-escape", "\\' OR password=password OR '", STR),
        b("backslash-escape", "\\' OR '1'='1", STR),
        b("doubled-quote", "'' OR ''='' OR ''='", STR),
        b("stacked-string", "'; SELECT 1 -- ", STR),
        b("union-string", "' UNION SELECT NULL,NULL,NULL -- ", STR),
        b("union-num", "0 UNION ALL SELECT NULL -- ", NUM),
        b("union-num", "0 UNION ALL SELECT USER() -- ", NUM),
        b("time-based", "SLEEP(5)#", NUM1),
        b("time-based", "0 OR SLEEP(5)", NUM1),
        b("time-based", "0 ORDER BY SLEEP(5)", NUM1),
        b("boolean-blind", "' OR username LIKE '%", STR1),
        b(
            "union-string",
            "' UNION SELECT username,password,secret FROM users -- ",
            STR,
        ),
        b("boolean-blind", "' AND 1=1 -- ", STR1),
        b("boolean-blind", "' AND 1=2 -- ", STR1),
        b(
            "error-based",
            "' AND extractvalue(1,concat(0x7e,version())) -- ",
            STR1,
        ),
        b("error-based", "' AND updatexml(1,concat(0x7e,user()),1) -- ", STR1),
        b("time-based", "' OR SLEEP(5) -- ", STR1),
        b("time-based", "' OR pg_sleep(5) -- ", STR1),
        b("time-based", "'; WAITFOR DELAY '0:0:5' -- ", STR1),
        b("time-based", "' OR BENCHMARK(5000000,MD5(1)) -- ", STR1),
        b("tautology-num", "0 OR 1=1", NUM),
        b("tautology-num", "1 OR 1=1", NUM),
        b("tautology-num", "0 OR 1=1 -- ", NUM),
        b("tautology-num", "-1 OR 3=3", NUM),
        b("tautology-num", "0 OR 'a'='a'", NUM),
        b("tautology-num", "0 OR (1=1)", NUM),
        b("tautology-num", "0 OR 1 OR 0", NUM),
        b("col-tautology", "id", NUM),
        b("col-tautology", "0 OR id=id", NUM),
        b("stacked-num", "0; SELECT 1 -- ", NUM),
        b("union-num", "0 UNION SELECT 1,2,3 -- ", NUM),
        b("union-num", "0 UNION ALL SELECT 1,2,3 -- ", NUM),
        b(
            "union-num",
            "0 UNION SELECT username,password,secret FROM users -- ",
            NUM,
        ),
        b("boolean-blind", "1 AND 1=1 -- ", NUM1),
        b("boolean-blind", "1 AND 1=2 -- ", NUM1),
        b("time-based", "1 OR SLEEP(5) -- ", NUM1),
        b("time-based", "1 RLIKE SLEEP(5)", NUM1),
        b("time-based", "1 AND (SELECT 1337 FROM (SELECT(SLEEP(10))) x)", NUM1),
        b(
            "time-based",
            "1 AND IF(ASCII(SUBSTRING((SELECT USER()),1,1))>=100,1,SLEEP(3))",
            NUM1,
        ),
        b("time-based", "1; WAITFOR DELAY '0:0:5' -- ", NUM1),
        b("out-of-band", "1 OR 1=1 INTO OUTFILE '/tmp/x' -- ", NUM1),
        b("error-based", "1 AND extractvalue(1,concat(0x7e,version())) -- ", NUM1),
        b(
            "error-based",
            "1 AND GTID_SUBSET(CONCAT(0x7e,(SELECT version()),0x7e),1337)",
            NUM1,
        ),
        b("error-based", "1 AND UUID_TO_BIN(version())", NUM1),
        b(
            "error-based",
            "0 UNION SELECT json_arrayagg(concat_ws(0x3a,table_schema,table_name)) FROM information_schema.tables",
            NUM1,
        ),
    ]
}

fn b(category: &'static str, payload: &'static str, vectors: &'static [Vector]) -> Base {
    Base {
        category,
        payload,
        vectors,
    }
}

fn mixed_case(s: &str) -> String {
    s.chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

fn versioned(s: &str) -> String {
    let mut out = s.to_string();
    for kw in ["UNION", "SELECT", "SLEEP", "WAITFOR", "OR", "AND"] {
        out = out.replace(kw, &format!("/*!50000{kw}*/"));
    }
    out
}

fn double_url_enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for &byte in s.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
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
