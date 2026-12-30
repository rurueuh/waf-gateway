use crate::block;
use crate::error::ProxyError;
use crate::gate::{Gate, Limits, Share};
use crate::pipeline::{self, Inspected, Outcome};
use bytes::Bytes;
use http::{HeaderMap, StatusCode, Uri};
use http_body_util::{Either, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::{Instant, Sleep};
use waf_core::{EngineConfig, Mode, Program};

pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);

type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub type ProxyBody = Either<Full<Bytes>, UpstreamBody>;

pub struct UpstreamBody {
    inner: Incoming,
    idle: Duration,
    deadline: Pin<Box<Sleep>>,
}

impl UpstreamBody {
    fn new(inner: Incoming, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            deadline: Box::pin(tokio::time::sleep(idle)),
        }
    }
}

impl Body for UpstreamBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.deadline.as_mut().reset(Instant::now() + this.idle);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err.into()))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => match this.deadline.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    tracing::warn!(idle = ?this.idle, "upstream body timed out");
                    Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream body timed out",
                    )
                    .into())))
                }
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Clone)]
pub struct WafEngine {
    program: Arc<Program>,
    config: EngineConfig,
    upstream_base: Arc<str>,
    upstream_timeout: Duration,
    client: Client<HttpConnector, Full<Bytes>>,
    block_page: Arc<str>,
    gate: Arc<Gate>,
    share: Arc<Share>,
}

impl WafEngine {
    pub fn new(
        program: Program,
        config: EngineConfig,
        upstream_base: impl Into<String>,
        block_page: Option<String>,
    ) -> Self {
        let base = upstream_base.into().trim_end_matches('/').to_string();
        let client = Client::builder(TokioExecutor::new()).build_http();
        let gate = Gate::new(Limits::one_application());
        Self {
            share: Arc::new(gate.share()),
            gate: Arc::new(gate),
            program: Arc::new(program),
            config,
            upstream_base: Arc::from(base),
            upstream_timeout: DEFAULT_UPSTREAM_TIMEOUT,
            client,
            block_page: Arc::from(block_page.unwrap_or_else(|| block::DEFAULT_PAGE.to_owned())),
        }
    }

    pub fn with_upstream_timeout(mut self, timeout: Duration) -> Self {
        self.upstream_timeout = timeout;
        self
    }

    pub fn program(&self) -> &Program {
        &self.program
    }

    pub fn config(&self) -> EngineConfig {
        self.config
    }

    pub fn upstream_timeout(&self) -> Duration {
        self.upstream_timeout
    }
}

pub async fn serve(addr: SocketAddr, engine: WafEngine) -> Result<(), ProxyError> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(listen = %addr, upstream = %engine.upstream_base, "waf-gateway proxy listening");
    serve_listener(listener, engine).await
}

pub async fn serve_listener(listener: TcpListener, engine: WafEngine) -> Result<(), ProxyError> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let engine = engine.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| handle(engine.clone(), peer, req));
            if let Err(err) = auto::Builder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                tracing::debug!(error = %err, "connection terminated");
            }
        });
    }
}

fn buffered(response: Response<Full<Bytes>>) -> Response<ProxyBody> {
    response.map(Either::Left)
}

async fn handle(
    engine: WafEngine,
    peer: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<ProxyBody>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let json = block::wants_json(req.headers());

    let limits = (engine.gate.as_ref(), engine.share.as_ref());
    match pipeline::inspect(&engine.program, engine.config, peer, limits, req).await {
        Ok(Outcome::Allow(inspected)) => {
            if engine.config.mode == Mode::Monitor && pipeline::would_block(&inspected.verdict) {
                tracing::info!(
                    %peer,
                    %method,
                    %path,
                    rule = inspected.verdict.hits.first().map(|h| h.rule_id).unwrap_or(0),
                    score = inspected.verdict.anomaly_score,
                    "request would be blocked (monitor mode)"
                );
            }
            Ok(forward(&engine, *inspected).await)
        }
        Ok(Outcome::Block(verdict)) => {
            let request_id = block::request_id();
            tracing::info!(
                request_id = %request_id,
                %peer,
                %method,
                %path,
                rule = verdict.hits.first().map(|h| h.rule_id).unwrap_or(0),
                rules = %verdict.hits.iter().map(|h| h.rule_id.to_string()).collect::<Vec<_>>().join(","),
                score = verdict.anomaly_score,
                "request blocked"
            );
            Ok(buffered(block::block_response(
                &request_id,
                &host,
                json,
                &engine.block_page,
            )))
        }
        Err(ProxyError::BodyTooLarge { limit }) => Ok(buffered(status_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!("{{\"error\":\"body exceeds {limit} bytes\"}}\n"),
        ))),
        Err(ProxyError::Refused(refused)) => {
            tracing::warn!(%peer, %path, reason = %refused, "request not inspected");
            Ok(buffered(refused.response()))
        }
        Err(err) => {
            tracing::warn!(error = %err, "inspection failure");
            Ok(buffered(status_response(
                StatusCode::BAD_GATEWAY,
                "{\"error\":\"bad gateway\"}\n",
            )))
        }
    }
}

async fn forward(engine: &WafEngine, inspected: Inspected) -> Response<ProxyBody> {
    let Inspected { parts, body, .. } = inspected;
    let pq = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let uri_str = format!("{}{}", engine.upstream_base, pq);
    let uri = match uri_str.parse::<Uri>() {
        Ok(u) => u,
        Err(err) => {
            tracing::warn!(error = %err, uri = %uri_str, "invalid upstream uri");
            return buffered(status_response(
                StatusCode::BAD_GATEWAY,
                "{\"error\":\"bad upstream\"}\n",
            ));
        }
    };

    let mut outbound = Request::from_parts(parts, Full::new(body));
    *outbound.uri_mut() = uri.clone();
    if let Some(authority) = uri.authority() {
        if let Ok(value) = http::HeaderValue::from_str(authority.as_str()) {
            outbound.headers_mut().insert(http::header::HOST, value);
        }
    }
    strip_hop_by_hop(outbound.headers_mut());

    let timeout = engine.upstream_timeout;
    match tokio::time::timeout(timeout, engine.client.request(outbound)).await {
        Ok(Ok(response)) => {
            let (mut parts, incoming) = response.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            parts.headers.insert(
                http::HeaderName::from_static("x-waf-status"),
                http::HeaderValue::from_static("pass"),
            );
            Response::from_parts(parts, Either::Right(UpstreamBody::new(incoming, timeout)))
        }
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "upstream request failed");
            buffered(status_response(
                StatusCode::BAD_GATEWAY,
                "{\"error\":\"upstream\"}\n",
            ))
        }
        Err(_) => {
            tracing::warn!(timeout = ?timeout, uri = %uri, "upstream response timed out");
            buffered(status_response(
                StatusCode::GATEWAY_TIMEOUT,
                "{\"error\":\"upstream timeout\"}\n",
            ))
        }
    }
}

pub(crate) fn status_response(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("x-waf-status", "reject")
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("static status response")
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    const HOP: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    for name in HOP {
        headers.remove(*name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    const RULES: &str = r#"
        rule "sqli-query" {
            id 942100
            phase uri
            severity critical
            when sqli(param_values(query)) { block score 10 }
        }
    "#;

    const BIG_BODY_BYTES: usize = 8 * 1024 * 1024;
    const CHUNK: usize = 64 * 1024;
    const SHORT: Duration = Duration::from_millis(300);
    const PATIENCE: Duration = Duration::from_secs(10);

    struct Stalling {
        sent: bool,
    }

    impl Body for Stalling {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            let this = self.get_mut();
            if this.sent {
                return Poll::Pending;
            }
            this.sent = true;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"first-chunk")))))
        }
    }

    struct Big {
        remaining: usize,
    }

    impl Body for Big {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            let this = self.get_mut();
            if this.remaining == 0 {
                return Poll::Ready(None);
            }
            let n = this.remaining.min(CHUNK);
            this.remaining -= n;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'x'; n])))))
        }
    }

    type TestBody = Either<Full<Bytes>, Either<Stalling, Big>>;

    async fn upstream(req: Request<Incoming>) -> Result<Response<TestBody>, Infallible> {
        let body = match req.uri().path() {
            "/stall" => Either::Right(Either::Left(Stalling { sent: false })),
            "/big" => Either::Right(Either::Right(Big {
                remaining: BIG_BODY_BYTES,
            })),
            "/slow-head" => {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Either::Left(Full::new(Bytes::from_static(b"late")))
            }
            _ => {
                let echoed = format!("hello {}", req.uri());
                return Ok(Response::builder()
                    .header("content-type", "text/plain")
                    .header("content-length", echoed.len())
                    .header("x-upstream", "yes")
                    .header("connection", "keep-alive")
                    .body(Either::Left(Full::new(Bytes::from(echoed))))
                    .unwrap());
            }
        };
        Ok(Response::new(body))
    }

    async fn start(timeout: Duration) -> SocketAddr {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = backend.accept().await.unwrap();
                tokio::spawn(async move {
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service_fn(upstream))
                        .await;
                });
            }
        });
        let engine = WafEngine::new(
            waf_dsl::compile_str(RULES).unwrap(),
            EngineConfig::default(),
            format!("http://{backend_addr}/"),
            None,
        )
        .with_upstream_timeout(timeout);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_listener(listener, engine));
        addr
    }

    async fn get(addr: SocketAddr, target: &str) -> Response<Incoming> {
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let uri: Uri = format!("http://{addr}{target}").parse().unwrap();
        tokio::time::timeout(PATIENCE, client.get(uri))
            .await
            .expect("proxy answered in time")
            .expect("proxy response")
    }

    #[tokio::test]
    async fn ordinary_response_is_passed_through() {
        let addr = start(DEFAULT_UPSTREAM_TIMEOUT).await;
        let response = get(addr, "/page?b=c").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-waf-status"], "pass");
        assert_eq!(response.headers()["x-upstream"], "yes");
        assert_eq!(response.headers()["content-type"], "text/plain");
        assert_eq!(response.headers()["content-length"], "15");
        assert!(response.headers().get("connection").is_none());
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"hello /page?b=c");
    }

    #[tokio::test]
    async fn blocked_request_never_reaches_the_upstream() {
        let addr = start(DEFAULT_UPSTREAM_TIMEOUT).await;
        let response = get(addr, "/stall?id=1%27%20OR%201%3D1").await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(!body.is_empty());
    }

    #[tokio::test]
    async fn response_head_and_first_chunk_arrive_before_the_upstream_finishes() {
        let addr = start(DEFAULT_UPSTREAM_TIMEOUT).await;
        let response = get(addr, "/stall").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-waf-status"], "pass");
        let mut body = response.into_body();
        let frame = tokio::time::timeout(PATIENCE, body.frame())
            .await
            .expect("first chunk is streamed while the upstream body is still open")
            .expect("a frame")
            .expect("frame ok");
        assert_eq!(frame.into_data().unwrap(), "first-chunk");
    }

    #[tokio::test]
    async fn large_response_is_relayed_intact() {
        let addr = start(DEFAULT_UPSTREAM_TIMEOUT).await;
        let response = get(addr, "/big").await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut total = 0;
        while let Some(frame) = body.frame().await {
            let data = frame.expect("frame ok").into_data().unwrap();
            assert!(data.iter().all(|&b| b == b'x'));
            total += data.len();
        }
        assert_eq!(total, BIG_BODY_BYTES);
    }

    #[tokio::test]
    async fn stalled_upstream_body_is_cut_after_the_timeout() {
        let addr = start(SHORT).await;
        let response = get(addr, "/stall").await;
        let mut body = response.into_body();
        let outcome = tokio::time::timeout(PATIENCE, async {
            let mut received = Vec::new();
            loop {
                match body.frame().await {
                    Some(Ok(frame)) => received.extend_from_slice(&frame.into_data().unwrap()),
                    Some(Err(_)) => return (received, true),
                    None => return (received, false),
                }
            }
        })
        .await
        .expect("the proxy gives up on a stalled upstream");
        assert_eq!(outcome.0, b"first-chunk");
        assert!(outcome.1, "the truncated body is reported as an error");
    }

    #[tokio::test]
    async fn silent_upstream_yields_gateway_timeout() {
        let addr = start(SHORT).await;
        let response = get(addr, "/slow-head").await;
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(response.headers()["x-waf-status"], "reject");
    }
}
