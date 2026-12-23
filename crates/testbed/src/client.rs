use bytes::Bytes;
use http::{Method, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

struct Sample {
    category: &'static str,
    text: &'static str,
}

pub async fn run(waf: &str, verbose: bool) -> usize {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let samples = corpus();

    let mut total = 0usize;
    let mut blocked = 0usize;
    let mut offenders: Vec<(String, String, u16)> = Vec::new();

    for sample in &samples {
        for vector in ["query", "body"] {
            total += 1;
            let (status, _) = probe(&client, waf, sample.text, vector).await;
            if status == 403 {
                blocked += 1;
                offenders.push((
                    format!("{} [{}]", sample.category, vector),
                    sample.text.to_string(),
                    status,
                ));
            }
        }
    }

    let rate = if total == 0 {
        0.0
    } else {
        100.0 * blocked as f64 / total as f64
    };

    println!("\n  white-team: {total} legitimate requests sent to {waf}");
    println!(
        "  false positives: {blocked}/{total} ({rate:.1}%)  -> {}",
        if blocked == 0 { "clean" } else { "NEEDS FIX" }
    );

    if !offenders.is_empty() {
        println!("\n  {:<28}{:<8}INPUT", "CATEGORY", "CODE");
        println!("  {}", "-".repeat(90));
        for (cat, text, status) in &offenders {
            let shown: String = text.chars().take(52).collect();
            println!("  {cat:<28}{status:<8}{shown}");
        }
        println!(
            "\n  each row is benign traffic the WAF wrongly blocked; hand to the blue team.\n"
        );
    } else if verbose {
        println!("\n  all categories passed:");
        let mut seen: Vec<&str> = Vec::new();
        for s in &samples {
            if !seen.contains(&s.category) {
                seen.push(s.category);
                println!("    - {}", s.category);
            }
        }
        println!();
    }

    blocked
}

async fn probe(
    client: &Client<HttpConnector, Full<Bytes>>,
    waf: &str,
    text: &str,
    vector: &str,
) -> (u16, String) {
    let (path, body) = if vector == "body" {
        (
            "/api/login".to_string(),
            Some(format!("field={}", enc(text))),
        )
    } else {
        (format!("/search?q={}", enc(text)), None)
    };
    send(client, waf, &path, body).await
}

async fn send(
    client: &Client<HttpConnector, Full<Bytes>>,
    base: &str,
    path: &str,
    body: Option<String>,
) -> (u16, String) {
    let uri: Uri = match format!("{base}{path}").parse() {
        Ok(u) => u,
        Err(_) => return (0, String::new()),
    };
    let method = if body.is_some() {
        Method::POST
    } else {
        Method::GET
    };
    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri)
        .header(http::header::USER_AGENT, "Mozilla/5.0 (white-team client)");
    let full = match body {
        Some(b) => {
            builder = builder.header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            );
            Full::new(Bytes::from(b))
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

fn corpus() -> Vec<Sample> {
    const ROWS: &[(&str, &str)] = &[
        ("apostrophes", "tom's hardware store"),
        ("apostrophes", "rock 'n' roll all night"),
        ("apostrophes", "guns n' roses tickets"),
        ("apostrophes", "l'hopital's rule explained"),
        ("apostrophes", "it's a wonderful life"),
        ("conjunctions", "cats and dogs living together"),
        ("conjunctions", "now or never"),
        ("conjunctions", "true or false quiz"),
        ("conjunctions", "coffee or tea this morning"),
        ("conjunctions", "black and white photography"),
        ("sql-english", "select the best plan for me"),
        ("sql-english", "drop shipping beginners guide"),
        ("sql-english", "order by phone or online"),
        ("sql-english", "union square farmers market"),
        ("sql-english", "having a great day today"),
        ("sql-english", "table for two reservation"),
        ("sql-english", "insert coin to continue"),
        ("sql-english", "update my mailing address"),
        ("sql-english", "group therapy sessions near me"),
        ("math-logic", "5 > 3 is a true statement"),
        ("math-logic", "solve for x = y in algebra"),
        ("math-logic", "price < 100 and rating > 4 stars"),
        ("math-logic", "the identity 1=1 is a tautology"),
        ("math-logic", "when a == b return early"),
        ("filenames", "my.report.2024.pdf"),
        ("filenames", "notes (final v2).txt"),
        ("filenames", "invoice-2024/Q3-summary.xlsx"),
        ("filenames", "vacation photo #12.jpg"),
        ("urls", "next=/account/settings/profile"),
        ("urls", "redirect=https://shop.example.com/cart"),
        ("urls", "callback=/oauth/done?state=abc"),
        ("unicode", "cafe munchen zurich"),
        ("unicode", "naive resume review"),
        ("unicode", "beijing travel guide 2024"),
        ("identity", "user+newsletter@example.com"),
        ("identity", "mention @jane_doe in the thread"),
        ("passwords", "Tr0ub4dour&3xtr4-safe"),
        ("passwords", "correct-horse-battery-staple"),
        ("passwords", "P@ssw0rd_2024!"),
        ("ecommerce", "shoes size 42 black leather"),
        ("ecommerce", "brand nike color red on sale"),
        ("ecommerce", "sort by price low to high"),
        ("prose-symbols", "Q&A session with the team"),
        ("prose-symbols", "the AT&T store downtown"),
        ("prose-symbols", "our R&D department roadmap"),
        ("prose-symbols", "reading a < b in the docs"),
        ("code-paste", "for (i = 0; i < n; i++) sum += i"),
        ("code-paste", "arr.map(x => x * 2).filter(y => y > 0)"),
        ("code-paste", "Math.floor(3.7) returns 3"),
        ("code-paste", "str.substring(0, 5) in JavaScript"),
        ("code-paste", "count++; update(view);"),
        ("code-paste", "break; case 2: return;"),
        ("code-paste", "rand() % 6 dice roll in C"),
        (
            "longtext",
            "how do I escape a single quote in a rust string literal",
        ),
        ("everyday-english", "flight delay compensation"),
        ("everyday-english", "shipping delay on my order"),
        ("everyday-english", "password reset delay explained"),
        ("apostrophes", "workers' union rights"),
        ("apostrophes", "students' union membership fees"),
        ("apostrophes", "l'union europeenne et ses membres"),
        ("math-logic", "2 = 2 and 3 = 3 are both true"),
        ("math-logic", "exp(2) calculator online"),
        ("math-logic", "char(65) is the letter A"),
        ("prose-parens", "latest version (2.0) release notes"),
        (
            "prose-parens",
            "meeting room on the 2nd floor (near the elevator)",
        ),
        ("prose-parens", "how much sleep (hours) do adults need"),
        ("prose-parens", "our database (PostgreSQL) setup guide"),
        ("prose-parens", "ascii (art) generator"),
        (
            "prose-dashes",
            "select a gift from our catalog -- free shipping",
        ),
        (
            "prose-dashes",
            "you're right -- select whatever you like from the menu",
        ),
        ("prose-dashes", "select 2, 3 from aisle 5 -- ask staff"),
        ("sql-english", "union members select from three options"),
        (
            "sql-english",
            "the union will select delegates from each region",
        ),
        ("sql-english", "select 1 or 2 from the menu"),
        ("everyday-english", "clear your cache; update your browser"),
        ("everyday-english", "thanks for stopping by; drop me a line"),
        ("everyday-english", "delete the app; create a new account"),
        ("code-paste", "int* p; delete p;"),
        ("code-paste", "await sleep(1000) in javascript"),
        ("math-logic", "2 or 3"),
        ("math-logic", "x = x"),
        ("apostrophes", "between 5 o'clock and 6"),
        ("sql-english", "credit union select checking account"),
        ("sql-english", "labor union select committee members"),
        ("sql-english", "teachers union select their new president"),
        ("code-paste", "benchmark(results)"),
        ("code-paste", "group_concat(names)"),
        ("code-paste", "sleep(8)"),
        ("code-paste", "print(sleep(1000)) in the loop"),
        ("code-paste", "eat, sleep(8), repeat daily"),
        ("code-paste", "while(sleep(500)) retry"),
        ("everyday-english", "work hard and sleep(8) well"),
        ("everyday-english", "you need food and sleep(8) daily"),
        ("everyday-english", "diet or sleep(8) matters most"),
    ];
    ROWS.iter()
        .map(|(category, text)| Sample { category, text })
        .collect()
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
