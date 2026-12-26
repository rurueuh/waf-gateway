use bytes::Bytes;
use http::{Method, Uri};
use http_body_util::Full;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

#[derive(Clone, Copy)]
enum Vector {
    SearchQuery,
    SearchMulti,
    LoginField,
    LoginPair,
    ProductId,
    DownloadFile,
    CommentBody,
    NameQuery,
}

impl Vector {
    fn all() -> [Vector; 8] {
        [
            Vector::SearchQuery,
            Vector::SearchMulti,
            Vector::LoginField,
            Vector::LoginPair,
            Vector::ProductId,
            Vector::DownloadFile,
            Vector::CommentBody,
            Vector::NameQuery,
        ]
    }

    fn label(self) -> &'static str {
        match self {
            Vector::SearchQuery => "search.q/query",
            Vector::SearchMulti => "search.q+params/query",
            Vector::LoginField => "login.field/body",
            Vector::LoginPair => "login.user/body",
            Vector::ProductId => "products.id/query",
            Vector::DownloadFile => "download.file/query",
            Vector::CommentBody => "login.comment/body",
            Vector::NameQuery => "search.name/query",
        }
    }

    fn build(self, text: &str) -> (&'static str, String, Option<String>) {
        let e = enc(text);
        match self {
            Vector::SearchQuery => ("GET", format!("/search?q={e}"), None),
            Vector::SearchMulti => (
                "GET",
                format!("/search?q={e}&sort=name&order=asc&page=3"),
                None,
            ),
            Vector::LoginField => ("POST", "/api/login".to_string(), Some(format!("field={e}"))),
            Vector::LoginPair => (
                "POST",
                "/api/login".to_string(),
                Some(format!("user={e}&pass=CorrectHorse9")),
            ),
            Vector::ProductId => ("GET", format!("/api/products?id={e}"), None),
            Vector::DownloadFile => ("GET", format!("/download?file={e}"), None),
            Vector::CommentBody => (
                "POST",
                "/api/login".to_string(),
                Some(format!("comment={e}&rating=5")),
            ),
            Vector::NameQuery => ("GET", format!("/search?q=hello&name={e}"), None),
        }
    }
}

struct Case {
    category: &'static str,
    vector: &'static str,
    text: &'static str,
    method: &'static str,
    path: String,
    body: Option<String>,
}

pub async fn run(waf: &str, verbose: bool) -> usize {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let cases = corpus();

    let mut total = 0usize;
    let mut blocked = 0usize;
    let mut offenders: Vec<(String, String, u16)> = Vec::new();
    let mut stats: Vec<Stat> = Vec::new();

    for case in &cases {
        total += 1;
        let status = send(&client, waf, case).await;
        let st = stat_for(&mut stats, case.category);
        st.tested += 1;
        if status == 403 {
            blocked += 1;
            st.blocked += 1;
            offenders.push((
                format!("{} [{}]", case.category, case.vector),
                case.text.to_string(),
                status,
            ));
        }
    }

    let rate = if total == 0 {
        0.0
    } else {
        100.0 * blocked as f64 / total as f64
    };

    println!("\n  white-team volume: {total} legitimate requests sent to {waf}");
    println!(
        "  false positives : {blocked}/{total} ({rate:.1}%)  -> {}",
        if blocked == 0 { "clean" } else { "NEEDS FIX" }
    );

    println!("\n  {:<20}{:>8}{:>10}", "CATEGORY", "TESTED", "BLOCKED");
    println!("  {}", "-".repeat(40));
    for st in &stats {
        println!("  {:<20}{:>8}{:>10}", st.category, st.tested, st.blocked);
    }
    println!("  {}", "-".repeat(40));

    if !offenders.is_empty() {
        println!("\n  {:<32}{:<8}INPUT", "CATEGORY [vector]", "CODE");
        println!("  {}", "-".repeat(94));
        for (cat, text, status) in &offenders {
            let shown: String = text.chars().take(50).collect();
            println!("  {cat:<32}{status:<8}{shown}");
        }
        println!(
            "\n  each row is benign traffic the WAF wrongly blocked; hand to the blue team.\n"
        );
    } else {
        println!("\n  no false positives: every legitimate request passed the WAF.\n");
    }

    if verbose {
        println!("  categories exercised:");
        for st in &stats {
            println!("    - {}", st.category);
        }
        println!();
    }

    blocked
}

struct Stat {
    category: String,
    tested: usize,
    blocked: usize,
}

fn stat_for<'a>(stats: &'a mut Vec<Stat>, category: &str) -> &'a mut Stat {
    if let Some(idx) = stats.iter().position(|s| s.category == category) {
        return &mut stats[idx];
    }
    stats.push(Stat {
        category: category.to_string(),
        tested: 0,
        blocked: 0,
    });
    stats.last_mut().expect("just pushed")
}

async fn send(client: &Client<HttpConnector, Full<Bytes>>, base: &str, case: &Case) -> u16 {
    let uri: Uri = match format!("{base}{}", case.path).parse() {
        Ok(u) => u,
        Err(_) => return 0,
    };
    let method = Method::from_bytes(case.method.as_bytes()).unwrap_or(Method::GET);
    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri)
        .header(http::header::USER_AGENT, "Mozilla/5.0 (white-team volume)");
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
        Err(_) => return 0,
    };
    match client.request(request).await {
        Ok(resp) => resp.status().as_u16(),
        Err(_) => 0,
    }
}

fn corpus() -> Vec<Case> {
    let mut cases = Vec::new();
    for (category, text) in ROWS {
        for vector in Vector::all() {
            let (method, path, body) = vector.build(text);
            cases.push(Case {
                category,
                vector: vector.label(),
                text,
                method,
                path,
                body,
            });
        }
    }
    cases
}

const ROWS: &[(&str, &str)] = &[
    ("apostrophes", "tom's hardware store"),
    ("apostrophes", "rock 'n' roll all night"),
    ("apostrophes", "guns n' roses tickets"),
    ("apostrophes", "l'hopital's rule explained"),
    ("apostrophes", "it's a wonderful life"),
    ("apostrophes", "workers' union rights"),
    ("apostrophes", "students' union membership fees"),
    ("apostrophes", "between 5 o'clock and 6"),
    ("apostrophes", "the dog's dinner and the cat's nap"),
    ("apostrophes", "she said 'hello' to everyone"),
    ("conjunctions", "cats and dogs living together"),
    ("conjunctions", "now or never"),
    ("conjunctions", "true or false quiz"),
    ("conjunctions", "coffee or tea this morning"),
    ("conjunctions", "black and white photography"),
    ("conjunctions", "this and that and the other"),
    ("sql-english", "select the best plan for me"),
    ("sql-english", "drop shipping beginners guide"),
    ("sql-english", "order by phone or online"),
    ("sql-english", "union square farmers market"),
    ("sql-english", "having a great day today"),
    ("sql-english", "table for two reservation"),
    ("sql-english", "insert coin to continue"),
    ("sql-english", "update my mailing address"),
    ("sql-english", "group therapy sessions near me"),
    ("sql-english", "credit union select checking account"),
    (
        "sql-english",
        "the union will select delegates from each region",
    ),
    ("sql-english", "select 1 or 2 from the menu"),
    ("sql-english", "please delete my old comment"),
    ("sql-english", "create a new folder for photos"),
    ("math-logic", "5 > 3 is a true statement"),
    ("math-logic", "solve for x = y in algebra"),
    ("math-logic", "price < 100 and rating > 4 stars"),
    ("math-logic", "the identity 1=1 is a tautology"),
    ("math-logic", "when a == b return early"),
    ("math-logic", "2 = 2 and 3 = 3 are both true"),
    ("math-logic", "the set {1, 2, 3} has three elements"),
    ("math-logic", "if x <= 10 then stop"),
    ("math-logic", "binary is 0 or 1"),
    ("math-logic", "2 or 3 people are coming"),
    ("filenames", "my.report.2024.pdf"),
    ("filenames", "notes (final v2).txt"),
    ("filenames", "invoice-2024-Q3-summary.xlsx"),
    ("filenames", "vacation-photo-12.jpg"),
    ("filenames", "budget_v3_reviewed.csv"),
    ("filenames", "meeting-notes-2024-08-17.md"),
    ("filenames", "presentation.final.pptx"),
    ("urls", "next=/account/settings/profile"),
    ("urls", "redirect=https://shop.example.com/cart"),
    ("urls", "callback=/oauth/done?state=abc"),
    ("urls", "https://example.com/path/to/page"),
    ("urls", "www.example.org/search?ref=home"),
    ("unicode", "cafe munchen zurich"),
    ("unicode", "naive resume review"),
    ("unicode", "beijing travel guide 2024"),
    ("unicode", "jose maria garcia lopez"),
    ("unicode", "smorgasbord and kobenhavn"),
    ("identity", "user+newsletter@example.com"),
    ("identity", "mention @jane_doe in the thread"),
    ("identity", "first.last@company.co.uk"),
    ("identity", "call me at +1 (555) 123-4567"),
    ("passwords", "Tr0ub4dour&3xtr4-safe"),
    ("passwords", "correct-horse-battery-staple"),
    ("passwords", "P@ssw0rd_2024!"),
    ("passwords", "xK9#mL2$vQ7&nR4"),
    ("ecommerce", "shoes size 42 black leather"),
    ("ecommerce", "brand nike color red on sale"),
    ("ecommerce", "sort by price low to high"),
    ("ecommerce", "add 3 items to my cart"),
    ("ecommerce", "gift card worth 50 dollars"),
    ("ecommerce", "free shipping on orders over 25"),
    ("prose-symbols", "Q&A session with the team"),
    ("prose-symbols", "the AT&T store downtown"),
    ("prose-symbols", "our R&D department roadmap"),
    ("prose-symbols", "reading a < b in the docs"),
    ("prose-symbols", "profit & loss statement 2024"),
    ("prose-symbols", "salt & pepper diner review"),
    ("code-paste", "for (i = 0; i < n; i++) sum += i"),
    ("code-paste", "arr.map(x => x * 2).filter(y => y > 0)"),
    ("code-paste", "Math.floor(3.7) returns 3"),
    ("code-paste", "str.substring(0, 5) in JavaScript"),
    ("code-paste", "count++; update(view);"),
    ("code-paste", "rand() % 6 dice roll in C"),
    ("code-paste", "let total = items.reduce((a, b) => a + b)"),
    ("code-paste", "SELECT is a keyword I keep forgetting"),
    ("code-paste", "git commit -m 'fix the parser'"),
    ("code-paste", "regex /^[a-z0-9]+$/ matches slugs"),
    ("prose-parens", "latest version (2.0) release notes"),
    (
        "prose-parens",
        "meeting room on the 2nd floor (near elevator)",
    ),
    ("prose-parens", "how much sleep (hours) do adults need"),
    ("prose-parens", "our database (PostgreSQL) setup guide"),
    ("prose-parens", "ascii (art) generator online"),
    (
        "prose-dashes",
        "select a gift from our catalog -- free shipping",
    ),
    ("prose-dashes", "you're right -- pick whatever you like"),
    ("prose-dashes", "the meeting -- which ran long -- is over"),
    ("prose-dashes", "wait -- did you save the file"),
    ("everyday-english", "flight delay compensation"),
    ("everyday-english", "shipping delay on my order"),
    ("everyday-english", "password reset delay explained"),
    (
        "everyday-english",
        "clear your cache and update your browser",
    ),
    ("everyday-english", "thanks for stopping by, drop me a line"),
    ("everyday-english", "how do I change my email address"),
    ("everyday-english", "the weather today is sunny and warm"),
    ("everyday-english", "please confirm your appointment time"),
    ("dates-times", "meeting on 2024-08-17 at 14:30"),
    ("dates-times", "born on 01/02/1990 in Paris"),
    ("dates-times", "the event runs from 9am to 5pm"),
    ("dates-times", "quarter ends on Sept 30, 2024"),
    ("addresses", "221B Baker Street, London"),
    ("addresses", "1600 Pennsylvania Ave NW"),
    ("addresses", "apartment 4B, building 12, floor 3"),
    ("addresses", "PO Box 1234, Springfield, IL"),
    ("json-snippets", "{\"name\": \"Alice\", \"age\": 30}"),
    ("json-snippets", "the key \"status\" was set to \"active\""),
    ("json-snippets", "an array like [1, 2, 3] is fine"),
    ("multilingual", "bonjour tout le monde comment ca va"),
    ("multilingual", "hola como estas amigo mio"),
    ("multilingual", "guten tag wie geht es ihnen"),
    ("multilingual", "konnichiwa arigato gozaimasu"),
    ("reviews", "5 stars, would buy again and again"),
    ("reviews", "not great, not terrible -- it's ok"),
    ("reviews", "the product arrived on time and works"),
    ("reviews", "shipping was slow but support was helpful"),
    ("names", "O'Brien and MacDonald partnership"),
    ("names", "Anne-Marie de la Cruz"),
    ("names", "Dr. Smith & Associates LLC"),
    ("names", "Jean-Luc Picard, captain"),
    ("search-terms", "best rust web framework 2024"),
    ("search-terms", "how to escape a quote in a string"),
    ("search-terms", "why is the sky blue for kids"),
    ("search-terms", "cheap flights to new york city"),
    ("search-terms", "what does union mean in set theory"),
];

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
