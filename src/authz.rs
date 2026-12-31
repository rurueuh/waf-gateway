use crate::block;
use crate::error::ProxyError;
use crate::gate::{Gate, Limits, Refused, Share};
use crate::metrics::Metrics;
use crate::pipeline::{http_version, would_block};
use crate::proxy::status_response;
use crate::uploads;
use bytes::{Bytes, BytesMut};
use http::request::Parts;
use http::{HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use waf_core::{
    EngineConfig, ExecutionContext, Mode, Phase, Program, RequestView, RuleMeta, Verdict,
};
use waf_dsl::DslError;

const TOOL_BODY_LIMIT: usize = 1024 * 1024;
const LOGGED_URI_LIMIT: usize = 512;
const LOGGED_ID_LIMIT: usize = 128;
const EVENT_STREAM: &str = "text/event-stream";
const DRAIN: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct AuthzEngine {
    program: Arc<Program>,
    source: Arc<str>,
    config: EngineConfig,
    disabled: Arc<[u32]>,
    exceptions: Arc<[waf_dsl::PathException]>,
    binary_uploads: bool,
    metrics: Arc<Metrics>,
    block_page: Arc<str>,
    gate: Arc<Gate>,
    share: Arc<Share>,
}

impl AuthzEngine {
    pub fn new(
        program: Program,
        source: String,
        config: EngineConfig,
        disabled: Vec<u32>,
        block_page: Option<String>,
    ) -> Self {
        let gate = Gate::new(Limits::one_application());
        Self {
            share: Arc::new(gate.share()),
            gate: Arc::new(gate),
            program: Arc::new(program),
            source: Arc::from(source),
            config,
            disabled: Arc::from(disabled),
            exceptions: Arc::from(Vec::new()),
            binary_uploads: false,
            metrics: Arc::new(Metrics::default()),
            block_page: Arc::from(block_page.unwrap_or_else(|| block::DEFAULT_PAGE.to_owned())),
        }
    }

    pub fn with_exceptions(mut self, exceptions: Vec<waf_dsl::PathException>) -> Self {
        self.exceptions = Arc::from(exceptions);
        self
    }

    pub fn with_binary_uploads(mut self, allowed: bool) -> Self {
        self.binary_uploads = allowed;
        self
    }

    pub fn with_limits(mut self, limits: Limits) -> Self {
        let gate = Gate::new(limits);
        self.share = Arc::new(gate.share());
        self.gate = Arc::new(gate);
        self
    }

    pub fn program(&self) -> &Program {
        &self.program
    }

    pub fn config(&self) -> EngineConfig {
        self.config
    }

    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    pub(crate) fn program_arc(&self) -> Arc<Program> {
        self.program.clone()
    }

    pub(crate) fn block_page(&self) -> Arc<str> {
        self.block_page.clone()
    }

    pub(crate) fn gate(&self) -> Arc<Gate> {
        self.gate.clone()
    }

    fn compile_combined(&self, custom: &str) -> Result<Program, DslError> {
        self.compile_for(custom, &[], &[])
    }

    pub(crate) fn compile_for(
        &self,
        custom: &str,
        disabled: &[u32],
        exceptions: &[waf_dsl::PathException],
    ) -> Result<Program, DslError> {
        waf_dsl::parse(custom)?;
        let mut src = String::with_capacity(self.source.len() + custom.len() + 1);
        src.push_str(&self.source);
        src.push('\n');
        src.push_str(custom);
        let disabled = [&self.disabled[..], disabled].concat();
        let exceptions = [&self.exceptions[..], exceptions].concat();
        waf_dsl::compile_str_with_exceptions(
            &src,
            self.config.detector_threshold as i64,
            &disabled,
            &exceptions,
        )
    }
}

pub(crate) struct Scope<'a> {
    pub program: &'a Arc<Program>,
    pub config: EngineConfig,
    pub metrics: &'a Metrics,
    pub block_page: &'a str,
    pub project: Option<&'a str>,
    pub binary_uploads: bool,
    pub gate: &'a Gate,
    pub share: &'a Share,
}

struct Head {
    parts: Parts,
    fwd: Forwarded,
}

impl Head {
    fn size(&self) -> usize {
        let headers = self.parts.headers.values().map(|v| v.len() + 1);
        self.fwd.uri.len() + headers.sum::<usize>()
    }
}

pub(crate) fn warn_about_large_bodies(
    gate: &Gate,
    program: &Program,
    config: EngineConfig,
    project: Option<&str>,
) {
    let largest = gate.largest_body(program);
    if largest < config.max_body_inspect {
        tracing::warn!(
            project,
            max_body = config.max_body_inspect,
            largest,
            "these rules need more memory than allowed for the largest bodies, which are refused"
        );
    }
}

pub async fn serve_authz(addr: SocketAddr, engine: AuthzEngine) -> Result<(), ProxyError> {
    tracing::info!(
        listen = %addr,
        rules = engine.program.rules.len(),
        mode = mode_label(engine.config.mode),
        "waf-gateway forward-auth listening"
    );
    warn_about_large_bodies(&engine.gate, &engine.program, engine.config, None);
    serve_requests(addr, move |req| handle(engine.clone(), req)).await
}

pub(crate) async fn serve_requests<F, R>(addr: SocketAddr, handler: F) -> Result<(), ProxyError>
where
    F: Fn(Request<Incoming>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind(addr).await?;
    serve_until(listener, handler, shutdown_signal(), DRAIN).await
}

async fn serve_until<F, R>(
    listener: TcpListener,
    handler: F,
    stop: impl Future<Output = ()>,
    drain: Duration,
) -> Result<(), ProxyError>
where
    F: Fn(Request<Incoming>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let closing = Arc::new(AtomicBool::new(false));
    let graceful = GracefulShutdown::new();
    let deadline = async {
        stop.await;
        closing.store(true, Ordering::Relaxed);
        tracing::info!("stopping: open connections are closed after their next answer");
        tokio::time::sleep(drain).await;
    };
    tokio::pin!(deadline);
    loop {
        let (stream, _) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!(error = %err, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = &mut deadline => break,
        };
        let handler = handler.clone();
        let closing = closing.clone();
        let service = service_fn(move |req| {
            let answer = handler(req);
            let closing = closing.clone();
            async move {
                let mut response = answer.await;
                if closing.load(Ordering::Relaxed) {
                    response
                        .headers_mut()
                        .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                }
                Ok::<_, Infallible>(response)
            }
        });
        let connection = auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .into_owned();
        let connection = graceful.watch(connection);
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                tracing::debug!(error = %err, "connection terminated");
            }
        });
    }
    let _ = tokio::time::timeout(drain, graceful.shutdown()).await;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn handle(engine: AuthzEngine, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    match (method, path.as_str()) {
        (Method::GET, "/healthz") => text_response(StatusCode::OK, "ok\n"),
        (Method::GET, "/metrics") => text_response(StatusCode::OK, &engine.metrics.render()),
        (Method::GET, "/rules") => text_response(StatusCode::OK, &engine.source),
        (Method::POST, "/validate") => validate(&engine, req).await,
        (Method::POST, "/scan") => scan(&engine, req).await,
        (_, p) if p == "/check" || p.starts_with("/check/") => {
            let scope = Scope {
                program: &engine.program,
                config: engine.config,
                metrics: &engine.metrics,
                block_page: &engine.block_page,
                project: None,
                binary_uploads: engine.binary_uploads,
                gate: &engine.gate,
                share: &engine.share,
            };
            let mode = p.trim_start_matches("/check").trim_start_matches('/');
            check(scope, mode, req).await
        }
        _ => status_response(StatusCode::NOT_FOUND, "{\"error\":\"not found\"}\n"),
    }
}

pub struct Forwarded {
    pub method: Bytes,
    pub uri: Bytes,
    pub host: Bytes,
    pub scheme: Bytes,
    pub client: Bytes,
}

impl Forwarded {
    pub fn from_parts(parts: &Parts) -> Self {
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .map(|v| Bytes::copy_from_slice(v.as_bytes()))
        };
        let method = header("x-forwarded-method")
            .unwrap_or_else(|| Bytes::copy_from_slice(parts.method.as_str().as_bytes()));
        let uri = header("x-forwarded-uri").unwrap_or_else(|| {
            parts
                .uri
                .path_and_query()
                .map(|pq| Bytes::copy_from_slice(pq.as_str().as_bytes()))
                .unwrap_or_else(|| Bytes::from_static(b"/"))
        });
        let host = header("x-forwarded-host")
            .or_else(|| header("host"))
            .unwrap_or_default();
        let scheme = header("x-forwarded-proto").unwrap_or_else(|| Bytes::from_static(b"https"));
        let client = header("x-forwarded-for")
            .map(|v| {
                let first = v.split(|&b| b == b',').next().unwrap_or(&[]);
                Bytes::copy_from_slice(first.trim_ascii())
            })
            .unwrap_or_default();
        Self {
            method,
            uri,
            host,
            scheme,
            client,
        }
    }
}

pub fn forwarded_view(parts: &Parts, fwd: &Forwarded, body: Bytes) -> RequestView {
    let mut builder = RequestView::builder()
        .method(fwd.method.clone())
        .target(fwd.uri.clone())
        .version(http_version(parts.version))
        .host(fwd.host.clone())
        .scheme(fwd.scheme.clone())
        .remote_addr(fwd.client.clone());
    for (name, value) in parts.headers.iter() {
        if *name == http::header::HOST {
            continue;
        }
        builder = builder.header(
            Bytes::copy_from_slice(name.as_str().as_bytes()),
            Bytes::copy_from_slice(value.as_bytes()),
        );
    }
    builder.body(body).build()
}

pub fn evaluate_head(
    program: &Program,
    config: EngineConfig,
    parts: &Parts,
    fwd: &Forwarded,
) -> Verdict {
    let ctx = ExecutionContext::new(forwarded_view(parts, fwd, Bytes::new()), config);
    let mut verdict = Verdict::default();
    let enforce = config.mode == Mode::Enforce;
    program.execute_into(Phase::Uri, &ctx, &mut verdict);
    if enforce && verdict.is_blocking() {
        return verdict;
    }
    program.execute_into(Phase::Headers, &ctx, &mut verdict);
    verdict
}

pub fn evaluate_body(
    program: &Program,
    config: EngineConfig,
    parts: &Parts,
    fwd: &Forwarded,
    body: Bytes,
    verdict: &mut Verdict,
) {
    let ctx = ExecutionContext::new(forwarded_view(parts, fwd, body), config);
    program.execute_into(Phase::Body, &ctx, verdict);
    verdict.apply_anomaly_threshold(config.anomaly_block_threshold);
}

pub(crate) async fn check(
    scope: Scope<'_>,
    mode: &str,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let mode = match mode {
        "" => scope.config.mode,
        "monitor" => Mode::Monitor,
        "enforce" => Mode::Enforce,
        _ => return status_response(StatusCode::NOT_FOUND, "{\"error\":\"unknown mode\"}\n"),
    };
    let mut config = scope.config;
    config.mode = mode;
    let enforce = mode == Mode::Enforce;

    let expected = req
        .body()
        .size_hint()
        .upper()
        .map_or(config.max_body_inspect, |n| {
            usize::try_from(n).map_or(config.max_body_inspect, |n| n.min(config.max_body_inspect))
        });
    let held = match scope.gate.hold_body(scope.share, expected).await {
        Ok(held) => held,
        Err(refused) => return refuse(&scope, refused, expected, req.into_body(), &config).await,
    };

    let (parts, incoming) = req.into_parts();
    let fwd = Forwarded::from_parts(&parts);
    let head = Arc::new(Head { parts, fwd });
    let head_size = head.size();
    let evaluated = {
        let (program, head) = (scope.program.clone(), head.clone());
        let work = move || evaluate_head(&program, config, &head.parts, &head.fwd);
        let phase = (scope.program.as_ref(), Phase::Headers);
        scope
            .gate
            .inspect(scope.share, phase, head_size, 0, work)
            .await
    };
    let mut verdict = match evaluated {
        Ok(verdict) => verdict,
        Err(refused) => return refuse(&scope, refused, expected, incoming, &config).await,
    };
    if enforce && verdict.is_blocking() {
        discard(incoming, config.max_body_inspect).await;
    } else {
        let body = match buffer_prefix(incoming, config.max_body_inspect, expected).await {
            Ok(b) => b,
            Err(err) => {
                tracing::warn!(error = %err, "forwarded body read failed");
                return status_response(StatusCode::BAD_REQUEST, "{\"error\":\"body\"}\n");
            }
        };
        let read = body.len();
        if read > scope.gate.largest_body(scope.program) {
            tracing::warn!(
                project = scope.project,
                bytes = read,
                "body too large for these rules"
            );
            return Refused::TooLarge.response();
        }
        let copied = if scope.binary_uploads { read } else { 0 };
        let (program, seen) = (scope.program.clone(), head.clone());
        let work = move || {
            let body = if copied > 0 {
                uploads::without_binary_uploads(&seen.parts.headers, body)
            } else {
                body
            };
            evaluate_body(&program, config, &seen.parts, &seen.fwd, body, &mut verdict);
            drop(held);
            verdict
        };
        let phase = (scope.program.as_ref(), Phase::Body);
        verdict = match scope
            .gate
            .inspect(scope.share, phase, head_size + read, copied, work)
            .await
        {
            Ok(verdict) => verdict,
            Err(refused) => {
                tracing::warn!(project = scope.project, bytes = read, "body not inspected");
                return refused.response();
            }
        };
    }
    let Head { parts, fwd } = head.as_ref();

    let blocked = enforce && verdict.is_blocking();
    let flagged = would_block(&verdict);
    let decision = if blocked {
        "block"
    } else if flagged {
        "monitor"
    } else {
        "allow"
    };
    let host = lossy(&fwd.host);
    scope
        .metrics
        .record_request(&host, mode_label(mode), decision);
    for hit in &verdict.hits {
        scope
            .metrics
            .record_hit(&host, hit.rule_id, rule_name(scope.program, hit.rule_id));
    }

    let request_id = if verdict.hits.is_empty() {
        String::new()
    } else {
        block::request_id()
    };
    if !verdict.hits.is_empty() {
        let first = verdict.hits.first().map(|h| h.rule_id).unwrap_or(0);
        let rules = verdict
            .hits
            .iter()
            .map(|h| h.rule_id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let uri = truncate(&lossy(&fwd.uri), LOGGED_URI_LIMIT);
        let event = if blocked {
            "block"
        } else if flagged {
            "monitor"
        } else {
            "hit"
        };
        tracing::info!(
            event,
            request_id = %request_id,
            project = scope.project,
            host = %host,
            client = %lossy(&fwd.client),
            method = %lossy(&fwd.method),
            uri = %uri,
            rule = first,
            rule_name = rule_name(scope.program, first),
            rules = %rules,
            score = verdict.anomaly_score,
            mode = mode_label(mode),
            "waf decision"
        );
    }

    if blocked {
        return block::block_response(
            &request_id,
            &host,
            block::wants_json(&parts.headers),
            scope.block_page,
        );
    }
    if let Some(live) = Live::of(parts) {
        let path = fwd.uri.split(|&b| b == b'?').next().unwrap_or(&[]);
        tracing::info!(
            event = "live",
            kind = live.kind,
            id = %live.id,
            project = scope.project,
            host = %host,
            uri = %truncate(&lossy(path), LOGGED_URI_LIMIT),
            server = %live.server,
            "live connection"
        );
    }
    pass_response(&verdict, &request_id, flagged)
}

#[derive(Debug, PartialEq, Eq)]
struct Live {
    kind: &'static str,
    id: String,
    server: String,
}

impl Live {
    fn of(parts: &Parts) -> Option<Self> {
        let header = |name: &str| {
            let value = parts.headers.get(name)?;
            Some(truncate(&lossy(value.as_bytes()), LOGGED_ID_LIMIT))
        };
        let key = header("sec-websocket-key");
        let streams = || {
            parts.headers.get_all(http::header::ACCEPT).iter().any(|v| {
                lossy(v.as_bytes())
                    .to_ascii_lowercase()
                    .contains(EVENT_STREAM)
            })
        };
        let kind = if key.is_some() {
            "websocket"
        } else if streams() {
            "events"
        } else {
            return None;
        };
        Some(Self {
            kind,
            id: key.unwrap_or_default(),
            server: header("x-forwarded-server").unwrap_or_default(),
        })
    }
}

async fn refuse(
    scope: &Scope<'_>,
    refused: Refused,
    bytes: usize,
    body: Incoming,
    config: &EngineConfig,
) -> Response<Full<Bytes>> {
    tracing::warn!(project = scope.project, bytes, "body budget exhausted");
    discard(body, config.max_body_inspect).await;
    refused.response()
}

fn pass_response(verdict: &Verdict, request_id: &str, flagged: bool) -> Response<Full<Bytes>> {
    let rules = if verdict.hits.is_empty() {
        "none".to_owned()
    } else {
        verdict
            .hits
            .iter()
            .map(|h| h.rule_id.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    Response::builder()
        .status(StatusCode::OK)
        .header("x-waf-status", "pass")
        .header("x-waf-score", verdict.anomaly_score.to_string())
        .header("x-waf-flagged", if flagged { "true" } else { "false" })
        .header("x-waf-rules", rules)
        .header(
            "x-waf-request-id",
            if request_id.is_empty() {
                "none"
            } else {
                request_id
            },
        )
        .body(Full::new(Bytes::new()))
        .expect("static pass response")
}

#[derive(Serialize)]
struct RuleInfo {
    id: u32,
    name: String,
    phase: &'static str,
    severity: String,
    action: String,
    score: i32,
    msg: String,
    tags: Vec<String>,
}

impl From<&RuleMeta> for RuleInfo {
    fn from(r: &RuleMeta) -> Self {
        Self {
            id: r.id,
            name: r.name.clone(),
            phase: r.phase.name(),
            severity: format!("{:?}", r.severity).to_ascii_lowercase(),
            action: format!("{:?}", r.action).to_ascii_lowercase(),
            score: r.score,
            msg: r.message.clone(),
            tags: r.tags.clone(),
        }
    }
}

#[derive(Serialize)]
struct ValidateResponse {
    ok: bool,
    rules: Vec<RuleInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

async fn validate(engine: &AuthzEngine, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let custom = match read_text(req.into_body()).await {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let compiled = {
        let compiler = engine.clone();
        let work = move || compiler.compile_combined(&custom);
        engine.gate.run(&engine.share, TOOL_BODY_LIMIT, work).await
    };
    let compiled = match compiled {
        Ok(compiled) => compiled,
        Err(refused) => return refused.response(),
    };
    match compiled {
        Ok(program) => {
            let base: HashSet<u32> = engine.program.rules.iter().map(|r| r.id).collect();
            let rules = program
                .rules
                .iter()
                .filter(|r| !base.contains(&r.id))
                .map(RuleInfo::from)
                .collect();
            json_response(
                StatusCode::OK,
                &ValidateResponse {
                    ok: true,
                    rules,
                    error: None,
                },
            )
        }
        Err(err) => json_response(
            StatusCode::BAD_REQUEST,
            &ValidateResponse {
                ok: false,
                rules: Vec::new(),
                error: Some(err.to_string()),
            },
        ),
    }
}

#[derive(Deserialize)]
struct ScanRequest {
    #[serde(default)]
    rules: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default = "default_uri")]
    uri: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    client: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    body: String,
}

fn default_method() -> String {
    "GET".to_owned()
}

fn default_uri() -> String {
    "/".to_owned()
}

#[derive(Serialize)]
struct HitInfo {
    id: u32,
    name: String,
    action: String,
    severity: String,
    score: i32,
    msg: String,
}

#[derive(Serialize)]
struct ScanResponse {
    decision: &'static str,
    anomaly_score: i32,
    hits: Vec<HitInfo>,
}

async fn scan(engine: &AuthzEngine, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let raw = match read_text(req.into_body()).await {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let mut scan: ScanRequest = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(err) => {
            return status_response(
                StatusCode::BAD_REQUEST,
                &format!("{{\"error\":{}}}\n", serde_json::json!(err.to_string())),
            )
        }
    };
    let program: Arc<Program> = if scan.rules.trim().is_empty() {
        engine.program.clone()
    } else {
        let compiler = engine.clone();
        let rules = std::mem::take(&mut scan.rules);
        let work = move || compiler.compile_combined(&rules);
        match engine.gate.run(&engine.share, TOOL_BODY_LIMIT, work).await {
            Ok(Ok(p)) => Arc::new(p),
            Ok(Err(err)) => {
                return status_response(
                    StatusCode::BAD_REQUEST,
                    &format!("{{\"error\":{}}}\n", serde_json::json!(err.to_string())),
                )
            }
            Err(refused) => return refused.response(),
        }
    };
    let memory = program.scratch_limit(Phase::Body, raw.len());
    let config = engine.config;
    let work = move || scan_result(&program, config, scan);
    match engine.gate.run(&engine.share, memory, work).await {
        Ok(result) => json_response(StatusCode::OK, &result),
        Err(refused) => refused.response(),
    }
}

fn scan_result(program: &Program, mut config: EngineConfig, scan: ScanRequest) -> ScanResponse {
    let mut builder = RequestView::builder()
        .method(Bytes::from(scan.method.into_bytes()))
        .target(Bytes::from(scan.uri.into_bytes()))
        .host(Bytes::from(scan.host.into_bytes()))
        .scheme(Bytes::from_static(b"https"))
        .remote_addr(Bytes::from(scan.client.into_bytes()));
    for (name, value) in &scan.headers {
        builder = builder.header(
            Bytes::copy_from_slice(name.to_ascii_lowercase().as_bytes()),
            Bytes::copy_from_slice(value.as_bytes()),
        );
    }
    let view = builder.body(Bytes::from(scan.body.into_bytes())).build();
    config.mode = Mode::Monitor;
    let ctx = ExecutionContext::new(view, config);
    let verdict = program.evaluate(&ctx);
    let hits = verdict
        .hits
        .iter()
        .map(|h| {
            let meta = program.rules.iter().find(|r| r.id == h.rule_id);
            HitInfo {
                id: h.rule_id,
                name: meta.map(|m| m.name.clone()).unwrap_or_default(),
                action: format!("{:?}", h.action).to_ascii_lowercase(),
                severity: format!("{:?}", h.severity).to_ascii_lowercase(),
                score: h.score,
                msg: meta.map(|m| m.message.clone()).unwrap_or_default(),
            }
        })
        .collect();
    ScanResponse {
        decision: if would_block(&verdict) {
            "block"
        } else {
            "allow"
        },
        anomaly_score: verdict.anomaly_score,
        hits,
    }
}

async fn read_text(body: Incoming) -> Result<String, Box<Response<Full<Bytes>>>> {
    let bytes = buffer_strict(body, TOOL_BODY_LIMIT)
        .await
        .map_err(|err| match err {
            ProxyError::BodyTooLarge { limit } => Box::new(status_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!("{{\"error\":\"body exceeds {limit} bytes\"}}\n"),
            )),
            _ => Box::new(status_response(
                StatusCode::BAD_REQUEST,
                "{\"error\":\"body\"}\n",
            )),
        })?;
    String::from_utf8(bytes.to_vec()).map_err(|_| {
        Box::new(status_response(
            StatusCode::BAD_REQUEST,
            "{\"error\":\"body is not utf-8\"}\n",
        ))
    })
}

async fn buffer_strict(mut body: Incoming, limit: usize) -> Result<Bytes, ProxyError> {
    let mut buf = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| ProxyError::Body(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if buf.len() + data.len() > limit {
                return Err(ProxyError::BodyTooLarge { limit });
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf.freeze())
}

async fn buffer_prefix(
    mut body: Incoming,
    limit: usize,
    expected: usize,
) -> Result<Bytes, ProxyError> {
    let mut buf = BytesMut::with_capacity(expected);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| ProxyError::Body(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            let room = limit.saturating_sub(buf.len());
            if data.len() >= room {
                buf.extend_from_slice(&data[..room]);
                break;
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf.freeze())
}

pub(crate) async fn discard(mut body: Incoming, limit: usize) {
    let read = async {
        let mut seen = 0usize;
        while let Some(Ok(frame)) = body.frame().await {
            seen = seen.saturating_add(frame.data_ref().map_or(0, Bytes::len));
            if seen > limit {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(DRAIN, read).await;
}

fn rule_name(program: &Program, id: u32) -> &str {
    program
        .rules
        .iter()
        .find(|r| r.id == id)
        .map(|r| r.name.as_str())
        .unwrap_or("")
}

fn mode_label(mode: Mode) -> &'static str {
    match mode {
        Mode::Enforce => "enforce",
        Mode::Monitor => "monitor",
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

pub(crate) fn text_response(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("static text response")
}

fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("static json response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_core::Decision;

    const RULES: &str = r#"
        rule "sqli-query" {
            id 942100
            phase uri
            severity critical
            when sqli(param_values(query)) { block score 10 }
        }
        rule "sqli-body" {
            id 942101
            phase body
            severity critical
            when sqli(param_values(body)) { block score 10 }
        }
        rule "internal-only" {
            id 950101
            phase uri
            severity high
            when path startswith "/admin" and not remote_addr startswith "10." { block }
        }
    "#;

    fn parts(headers: &[(&str, &str)]) -> Parts {
        let mut b = Request::builder().method("POST").uri("/check");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap().into_parts().0
    }

    fn program() -> Program {
        waf_dsl::compile_str(RULES).unwrap()
    }

    #[test]
    fn rebuilds_request_from_forwarded_headers() {
        let p = parts(&[
            ("x-forwarded-method", "GET"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "app.example"),
            ("x-forwarded-uri", "/search?q=hello"),
            ("x-forwarded-for", "203.0.113.9, 10.0.0.1"),
            ("user-agent", "curl/8"),
        ]);
        let fwd = Forwarded::from_parts(&p);
        let view = forwarded_view(&p, &fwd, Bytes::new());
        assert_eq!(view.method(), b"GET");
        assert_eq!(view.path(), b"/search");
        assert_eq!(view.query(), b"q=hello");
        assert_eq!(view.host(), b"app.example");
        assert_eq!(view.scheme(), b"https");
        assert_eq!(view.remote_addr(), b"203.0.113.9");
        assert_eq!(view.user_agent(), Some(&b"curl/8"[..]));
    }

    #[test]
    fn live_connections_are_recognised() {
        let live = |headers: &[(&str, &str)]| Live::of(&parts(headers));
        let socket = live(&[
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("x-forwarded-server", "proxy-1"),
        ]);
        assert_eq!(
            socket,
            Some(Live {
                kind: "websocket",
                id: "dGhlIHNhbXBsZSBub25jZQ==".to_owned(),
                server: "proxy-1".to_owned(),
            })
        );
        let events = live(&[("accept", "application/json, Text/Event-Stream;q=0.9")]);
        assert_eq!(events.map(|l| l.kind), Some("events"));
        let long = live(&[("sec-websocket-key", &"a".repeat(5000))]).unwrap();
        assert!(long.id.len() < 200);
        assert_eq!(live(&[("accept", "text/html,*/*;q=0.8")]), None);
        assert_eq!(live(&[]), None);
    }

    #[test]
    fn query_after_a_raw_hash_is_inspected() {
        let p = parts(&[
            ("x-forwarded-method", "GET"),
            (
                "x-forwarded-uri",
                "/search?x=1#&q=1'+UNION+SELECT+password+FROM+users--",
            ),
        ]);
        let fwd = Forwarded::from_parts(&p);
        let verdict = evaluate_head(&program(), EngineConfig::default(), &p, &fwd);
        assert_eq!(verdict.decision, Decision::Block);
        assert_eq!(verdict.hits[0].rule_id, 942100);

        let benign = parts(&[
            ("x-forwarded-method", "GET"),
            ("x-forwarded-uri", "/docs/guide?page=2&lang=fr#section-3"),
        ]);
        let fwd = Forwarded::from_parts(&benign);
        let verdict = evaluate_head(&program(), EngineConfig::default(), &benign, &fwd);
        assert_eq!(verdict.decision, Decision::Allow);
        assert!(verdict.hits.is_empty());
    }

    #[test]
    fn tool_endpoints_refuse_oversized_pattern_sets() {
        let engine = AuthzEngine::new(
            program(),
            RULES.to_owned(),
            EngineConfig::default(),
            Vec::new(),
            None,
        );
        let patterns = (0..100)
            .map(|i| format!("\"{i:03}{}\"", "a".repeat(10_000)))
            .collect::<Vec<_>>()
            .join(", ");
        let hostile = format!(
            "rule \"big\" {{ id 990001 phase body when any_of(body, [{patterns}]) {{ block }} }}"
        );
        assert!(hostile.len() <= TOOL_BODY_LIMIT);
        match engine.compile_combined(&hostile) {
            Err(DslError::Compile { message, .. }) => {
                assert!(message.contains("any_of patterns exceed"), "{message}")
            }
            other => panic!("expected a compile error, got {:?}", other.map(|_| ())),
        }
        let ordinary = "rule \"agents\" { id 990002 phase headers when any_of(lower(user_agent), [\"sqlmap\", \"nikto\"]) { block } }";
        assert!(engine.compile_combined(ordinary).is_ok());
    }

    #[test]
    fn forwarded_host_variants_do_not_grow_the_metrics() {
        let engine = AuthzEngine::new(
            program(),
            RULES.to_owned(),
            EngineConfig::default(),
            Vec::new(),
            None,
        );
        for i in 0..2_000 {
            let host = format!("app.example:{i}{}", "7".repeat(2_000));
            engine.metrics().record_request(&host, "enforce", "allow");
            engine
                .metrics()
                .record_request("App.Example:443", "enforce", "allow");
        }
        let text = engine.metrics().render();
        assert!(text.contains("host=\"app.example\",mode=\"enforce\",decision=\"allow\"} 2000"));
        assert!(text.contains("host=\"other\",mode=\"enforce\",decision=\"allow\"} 2000"));
        assert!(text.len() < 1024);
    }

    #[test]
    fn blocks_in_uri_phase_without_body() {
        let p = parts(&[
            ("x-forwarded-method", "GET"),
            ("x-forwarded-uri", "/p?id=1%27%20OR%201%3D1"),
        ]);
        let fwd = Forwarded::from_parts(&p);
        let verdict = evaluate_head(&program(), EngineConfig::default(), &p, &fwd);
        assert_eq!(verdict.decision, Decision::Block);
        assert_eq!(verdict.hits[0].rule_id, 942100);
    }

    #[test]
    fn blocks_in_body_phase() {
        let p = parts(&[
            ("x-forwarded-method", "POST"),
            ("x-forwarded-uri", "/login"),
            ("content-type", "application/x-www-form-urlencoded"),
        ]);
        let fwd = Forwarded::from_parts(&p);
        let prog = program();
        let cfg = EngineConfig::default();
        let mut verdict = evaluate_head(&prog, cfg, &p, &fwd);
        assert_eq!(verdict.decision, Decision::Allow);
        let body = Bytes::from_static(b"user=admin%27+OR+1%3D1--&pass=x");
        evaluate_body(&prog, cfg, &p, &fwd, body, &mut verdict);
        assert_eq!(verdict.decision, Decision::Block);
        assert_eq!(verdict.hits[0].rule_id, 942101);
    }

    #[test]
    fn monitor_mode_reports_but_does_not_block() {
        let p = parts(&[
            ("x-forwarded-method", "GET"),
            ("x-forwarded-uri", "/p?id=1%27%20OR%201%3D1"),
        ]);
        let fwd = Forwarded::from_parts(&p);
        let cfg = EngineConfig {
            mode: Mode::Monitor,
            ..EngineConfig::default()
        };
        let prog = program();
        let mut verdict = evaluate_head(&prog, cfg, &p, &fwd);
        evaluate_body(&prog, cfg, &p, &fwd, Bytes::new(), &mut verdict);
        assert_eq!(verdict.decision, Decision::Allow);
        assert!(would_block(&verdict));
    }

    #[test]
    fn pass_response_always_carries_the_verdict_headers() {
        let cfg = EngineConfig {
            mode: Mode::Monitor,
            ..EngineConfig::default()
        };
        let prog = program();
        let attack = parts(&[
            ("x-forwarded-method", "GET"),
            ("x-forwarded-uri", "/p?id=1%27%20OR%201%3D1"),
        ]);
        let fwd = Forwarded::from_parts(&attack);
        let verdict = evaluate_head(&prog, cfg, &attack, &fwd);
        let r = pass_response(&verdict, "ABC-123", would_block(&verdict));
        assert_eq!(r.headers().get("x-waf-status").unwrap(), "pass");
        assert_eq!(r.headers().get("x-waf-flagged").unwrap(), "true");
        assert_eq!(r.headers().get("x-waf-rules").unwrap(), "942100");
        assert_eq!(r.headers().get("x-waf-request-id").unwrap(), "ABC-123");
        assert_eq!(r.headers().get("x-waf-score").unwrap(), "10");

        let benign = parts(&[("x-forwarded-method", "GET"), ("x-forwarded-uri", "/home")]);
        let fwd = Forwarded::from_parts(&benign);
        let verdict = evaluate_head(&prog, cfg, &benign, &fwd);
        let r = pass_response(&verdict, "", would_block(&verdict));
        assert_eq!(r.headers().get("x-waf-flagged").unwrap(), "false");
        assert_eq!(r.headers().get("x-waf-rules").unwrap(), "none");
        assert_eq!(r.headers().get("x-waf-request-id").unwrap(), "none");
        assert_eq!(r.headers().get("x-waf-score").unwrap(), "0");
    }

    #[test]
    fn client_ip_rules_see_forwarded_for() {
        let prog = program();
        let cfg = EngineConfig::default();
        let internal = parts(&[
            ("x-forwarded-uri", "/admin"),
            ("x-forwarded-for", "10.42.0.5"),
        ]);
        let fwd = Forwarded::from_parts(&internal);
        assert_eq!(
            evaluate_head(&prog, cfg, &internal, &fwd).decision,
            Decision::Allow
        );
        let external = parts(&[
            ("x-forwarded-uri", "/admin"),
            ("x-forwarded-for", "203.0.113.9"),
        ]);
        let fwd = Forwarded::from_parts(&external);
        assert_eq!(
            evaluate_head(&prog, cfg, &external, &fwd).decision,
            Decision::Block
        );
    }

    #[test]
    fn combined_compile_rejects_duplicate_ids() {
        let engine = AuthzEngine::new(
            program(),
            RULES.to_owned(),
            EngineConfig::default(),
            Vec::new(),
            None,
        );
        let dup = r#"rule "mine" { id 942100 when path == "/x" { block } }"#;
        assert!(engine.compile_combined(dup).is_err());
        let ok = r#"rule "mine" { id 1000001 when path == "/x" { block } }"#;
        assert!(engine.compile_combined(ok).is_ok());
    }

    #[test]
    fn disabled_rules_are_dropped() {
        let prog = waf_dsl::compile_str_filtered(RULES, 50, &[942100]).unwrap();
        assert!(prog.rules.iter().all(|r| r.id != 942100));
        assert_eq!(prog.rules.len(), 2);
    }

    #[tokio::test]
    async fn blocked_request_is_answered_after_its_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let engine = AuthzEngine::new(
            program(),
            RULES.to_owned(),
            EngineConfig::default(),
            Vec::new(),
            None,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_until(
            listener,
            move |req| handle(engine.clone(), req),
            std::future::pending(),
            DRAIN,
        ));
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let half = vec![b'a'; 100_000];
        let head = format!(
            "POST /check/enforce HTTP/1.1\r\nhost: waf\r\nx-forwarded-uri: /admin\r\nx-forwarded-for: 203.0.113.9\r\ncontent-length: {}\r\n\r\n",
            half.len() * 2
        );
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(&half).await.unwrap();
        let mut answer = [0u8; 12];
        let early = tokio::time::timeout(Duration::from_millis(300), client.read(&mut answer));
        assert!(early.await.is_err());
        client.write_all(&half).await.unwrap();
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"HTTP/1.1 403");
    }

    const MARKER: &str = r#"
        rule "marker" { id 1 phase uri when query contains "marker" { block } }
        rule "body-marker" { id 2 phase body when param_values(body) contains "marker" { block } }
        rule "words" { id 3 phase body when sqli(param_values(body)) { log } }
    "#;

    fn marker_engine(limits: Limits) -> AuthzEngine {
        AuthzEngine::new(
            waf_dsl::compile_str(MARKER).unwrap(),
            MARKER.to_owned(),
            EngineConfig {
                max_body_inspect: 4 * 1024 * 1024,
                ..EngineConfig::default()
            },
            Vec::new(),
            None,
        )
        .with_limits(limits)
    }

    async fn listen(engine: AuthzEngine) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_until(
            listener,
            move |req| handle(engine.clone(), req),
            std::future::pending(),
            DRAIN,
        ));
        addr
    }

    async fn status(addr: SocketAddr, method: &str, path: &str, body: &[u8]) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nhost: waf\r\ncontent-length: {}\r\n\r\n",
            body.len()
        );
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        let mut answer = [0u8; 12];
        client.read_exact(&mut answer).await.unwrap();
        std::str::from_utf8(&answer[9..]).unwrap().parse().unwrap()
    }

    #[tokio::test]
    async fn health_is_answered_while_a_large_body_is_inspected() {
        let rules = waf_rules::source() + MARKER;
        let config = EngineConfig {
            max_body_inspect: 4 * 1024 * 1024,
            ..EngineConfig::default()
        };
        let program = waf_dsl::compile_str(&rules).unwrap();
        let engine = AuthzEngine::new(program, rules, config, Vec::new(), None);
        let addr = listen(engine).await;
        let body = format!("q={}marker", "a,1 ".repeat(1_000_000));
        let begin = std::time::Instant::now();
        let check = tokio::spawn(async move {
            let answer = status(addr, "POST", "/check", body.as_bytes()).await;
            (answer, begin.elapsed())
        });
        let mut slowest = Duration::ZERO;
        while !check.is_finished() {
            let asked = std::time::Instant::now();
            assert_eq!(status(addr, "GET", "/healthz", b"").await, 200);
            slowest = slowest.max(asked.elapsed());
        }
        let (answer, whole) = check.await.unwrap();
        assert_eq!(answer, 403);
        assert!(slowest * 3 < whole, "{slowest:?} of {whole:?}");
    }

    #[tokio::test]
    async fn bodies_wait_for_memory_and_all_are_inspected() {
        let engine = marker_engine(Limits {
            body_budget: 1024 * 1024,
            decode_budget: 4 * 1024 * 1024,
            parallel: 2,
            shared: false,
        });
        let addr = listen(engine).await;
        let mut checks = Vec::new();
        for i in 0..12 {
            let end = if i % 2 == 0 { "marker" } else { "nothing" };
            let body = format!("q={}{end}", "word ".repeat(100_000));
            checks.push(tokio::spawn(async move {
                status(addr, "POST", "/check", body.as_bytes()).await
            }));
        }
        for (i, check) in checks.into_iter().enumerate() {
            assert_eq!(check.await.unwrap(), if i % 2 == 0 { 403 } else { 200 });
        }
    }

    #[tokio::test]
    async fn a_body_that_needs_more_memory_than_allowed_is_refused() {
        let engine = marker_engine(Limits {
            decode_budget: 1024 * 1024,
            ..Limits::one_application()
        });
        let largest = engine.gate.largest_body(&engine.program);
        let addr = listen(engine).await;
        let body = vec![b'a'; largest + 1];
        assert_eq!(status(addr, "POST", "/check", &body).await, 413);
        assert_eq!(status(addr, "POST", "/check", &body[1..]).await, 200);
    }

    #[test]
    fn the_default_limits_fit_the_largest_bodies() {
        let program = waf_dsl::compile_str(&waf_rules::source()).unwrap();
        for limits in [Limits::one_application(), Limits::several_projects()] {
            assert!(Gate::new(limits).largest_body(&program) >= 9_999_999);
        }
    }

    #[test]
    fn lists_of_the_service_and_of_the_project_are_merged() {
        let base = [waf_dsl::PathException::new(1, "/base").unwrap()];
        let engine = AuthzEngine::new(
            waf_dsl::compile_str_with_exceptions(MARKER, 50, &[2], &base).unwrap(),
            MARKER.to_owned(),
            EngineConfig::default(),
            vec![2],
            None,
        )
        .with_exceptions(base.to_vec());
        let own = [waf_dsl::PathException::new(1, "/own").unwrap()];
        let program = engine.compile_for("", &[3], &own).unwrap();
        assert_eq!(program.rules.iter().map(|r| r.id).collect::<Vec<_>>(), [1]);
        for (path, decision) in [
            ("/base", Decision::Allow),
            ("/own", Decision::Allow),
            ("/other", Decision::Block),
        ] {
            let view = RequestView::builder()
                .target(Bytes::from(format!("{path}?marker")))
                .build();
            let ctx = ExecutionContext::new(view, EngineConfig::default());
            assert_eq!(program.evaluate(&ctx).decision, decision, "{path}");
        }
        let checked = engine.compile_combined("").unwrap();
        assert_eq!(
            checked.rules.iter().map(|r| r.id).collect::<Vec<_>>(),
            [1, 3]
        );
    }
}
