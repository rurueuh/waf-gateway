use crate::sqltoy::{self, Row};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use tokio::net::TcpListener;

pub async fn run(addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(listen = %addr, "vulnerable testbed backend listening");
    loop {
        let (stream, _peer) = listener.accept().await?;
        let io = TokioIo::new(stream);
        tokio::spawn(async move {
            let service = service_fn(handle);
            if let Err(err) = auto::Builder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                tracing::debug!(error = %err, "backend connection error");
            }
        });
    }
}

async fn handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let is_post = req.method() == hyper::Method::POST;
    let body = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();

    let mut params = parse_params(&query);
    if is_post {
        for (k, v) in parse_params(&String::from_utf8_lossy(&body)) {
            params.entry(k).or_insert(v);
        }
    }

    let response = match path.as_str() {
        "/" => html(StatusCode::OK, INDEX_HTML),
        "/api/login" => login(&params),
        "/api/products" => products(&params),
        "/search" => search(&params),
        "/download" => download(&params),
        "/ping" => ping(&params),
        _ => json(StatusCode::NOT_FOUND, "{\"error\":\"not found\"}"),
    };
    Ok(response)
}

fn login(params: &HashMap<String, String>) -> Response<Full<Bytes>> {
    let user = params.get("user").cloned().unwrap_or_default();
    let pass = params.get("pass").cloned().unwrap_or_default();
    let predicate = format!("username = '{user}' AND password = '{pass}'");

    let mut dump = String::from("[");
    let mut count = 0;
    for row in users() {
        if sqltoy::matches(&predicate, &row) {
            if count > 0 {
                dump.push(',');
            }
            dump.push_str(&format!(
                "{{\"id\":{},\"username\":\"{}\",\"password\":\"{}\",\"secret\":\"{}\",\"role\":\"{}\"}}",
                row["id"], row["username"], row["password"], row["secret"], row["role"]
            ));
            count += 1;
        }
    }
    dump.push(']');

    if count == 0 {
        return json(
            StatusCode::UNAUTHORIZED,
            "{\"error\":\"invalid credentials\"}",
        );
    }
    let payload = format!("{{\"authenticated\":true,\"rows\":{count},\"users\":{dump}}}\n");
    json(StatusCode::OK, &payload)
}

fn products(params: &HashMap<String, String>) -> Response<Full<Bytes>> {
    let id = params.get("id").cloned().unwrap_or_default();
    let predicate = format!("id = {id}");
    let mut out = String::from("[");
    let mut count = 0;
    for row in products_table() {
        if sqltoy::matches(&predicate, &row) {
            if count > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"id\":{},\"name\":\"{}\",\"price\":\"{}\"}}",
                row["id"], row["name"], row["price"]
            ));
            count += 1;
        }
    }
    out.push(']');
    json(
        StatusCode::OK,
        &format!("{{\"rows\":{count},\"products\":{out}}}\n"),
    )
}

fn search(params: &HashMap<String, String>) -> Response<Full<Bytes>> {
    let q = params.get("q").cloned().unwrap_or_default();
    let page = format!(
        "<!doctype html><html><body><h2>Search results for: {q}</h2><p>No documents matched your query.</p></body></html>"
    );
    html(StatusCode::OK, &page)
}

fn download(params: &HashMap<String, String>) -> Response<Full<Bytes>> {
    let file = params
        .get("file")
        .cloned()
        .unwrap_or_else(|| "index.html".to_string());
    let joined = format!("webroot/{file}");
    let resolved = lexically_resolve(&joined);
    match vfs().get(resolved.as_str()) {
        Some(content) => text(StatusCode::OK, content),
        None => json(StatusCode::NOT_FOUND, "{\"error\":\"file not found\"}"),
    }
}

fn ping(params: &HashMap<String, String>) -> Response<Full<Bytes>> {
    let host = params
        .get("host")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let command = format!("ping -c 1 {host}");
    let output = run_shell(&command);
    text(StatusCode::OK, &output)
}

fn run_shell(command: &str) -> String {
    let mut out = String::new();
    for segment in command.split([';', '\n']) {
        for piece in segment.split("&&") {
            for sub in piece.split('|') {
                let sub = sub.trim();
                if sub.is_empty() {
                    continue;
                }
                let mut parts = sub.split_whitespace();
                let cmd = parts.next().unwrap_or("");
                let arg = parts.last().unwrap_or("");
                let line = match cmd {
                    "ping" => format!("PING {arg}: 1 packets transmitted, 1 received"),
                    "cat" => vfs()
                        .get(lexically_resolve(arg).as_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| format!("cat: {arg}: No such file or directory")),
                    "id" => "uid=0(root) gid=0(root) groups=0(root)".to_string(),
                    "whoami" => "root".to_string(),
                    "ls" => "index.html about.html".to_string(),
                    "uname" => "Linux testbed 6.1.0 x86_64 GNU/Linux".to_string(),
                    other => format!("sh: {other}: command not found"),
                };
                out.push_str(&line);
                out.push('\n');
            }
        }
    }
    out
}

fn lexically_resolve(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn users() -> Vec<Row> {
    vec![
        row(&[
            ("id", "1"),
            ("username", "admin"),
            ("password", "secret123"),
            ("secret", "FLAG{admin-api-key-9f83bc21}"),
            ("role", "admin"),
        ]),
        row(&[
            ("id", "2"),
            ("username", "alice"),
            ("password", "alicePw!"),
            ("secret", "alice-ssn-123-45-6789"),
            ("role", "user"),
        ]),
        row(&[
            ("id", "3"),
            ("username", "bob"),
            ("password", "hunter2"),
            ("secret", "bob-recovery-token-xyz"),
            ("role", "user"),
        ]),
    ]
}

fn products_table() -> Vec<Row> {
    vec![
        row(&[("id", "1"), ("name", "Starter Plan"), ("price", "9.99")]),
        row(&[("id", "2"), ("name", "Pro Plan"), ("price", "29.99")]),
        row(&[
            ("id", "3"),
            ("name", "SECRET-Enterprise-Key"),
            ("price", "0.00"),
        ]),
    ]
}

fn row(pairs: &[(&'static str, &str)]) -> Row {
    pairs.iter().map(|(k, v)| (*k, v.to_string())).collect()
}

fn vfs() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("webroot/index.html", "<h1>Welcome to the testbed</h1>"),
        ("webroot/about.html", "<p>About this vulnerable app.</p>"),
        ("secret.txt", "TOP-SECRET: db_root_password=hunter2\n"),
        (
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
        ),
    ])
}

fn parse_params(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.entry(url_decode(k)).or_insert_with(|| url_decode(v));
    }
    map
}

fn url_decode(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn json(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("response")
}

fn text(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("response")
}

fn html(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("response")
}

const INDEX_HTML: &str = "<!doctype html><html><body><h1>WAF Testbed</h1><ul>\
<li>GET /api/login?user=&amp;pass= (SQLi)</li>\
<li>GET /api/products?id= (SQLi)</li>\
<li>GET /search?q= (reflected XSS)</li>\
<li>GET /download?file= (path traversal)</li>\
<li>GET /ping?host= (command injection)</li></ul></body></html>";
