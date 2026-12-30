use crate::error::ProxyError;
use crate::gate::{Gate, Share};
use bytes::{Bytes, BytesMut};
use http::request::Parts;
use http::Version;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use std::net::SocketAddr;
use std::sync::Arc;
use waf_core::{
    Action, EngineConfig, ExecutionContext, HttpVersion, Mode, Phase, Program, RequestView, Verdict,
};

pub(crate) struct Inspected {
    pub parts: Parts,
    pub body: Bytes,
    pub verdict: Verdict,
}

pub(crate) enum Outcome {
    Allow(Box<Inspected>),
    Block(Verdict),
}

pub(crate) async fn inspect(
    program: &Arc<Program>,
    config: EngineConfig,
    peer: SocketAddr,
    (gate, share): (&Gate, &Share),
    req: hyper::Request<Incoming>,
) -> Result<Outcome, ProxyError> {
    let (parts, incoming) = req.into_parts();
    let enforce = config.mode == Mode::Enforce;

    let view = build_view(&parts, Bytes::new(), peer);
    let head_size = view.head_size();
    let head_program = program.clone();
    let work = move || {
        let ctx = ExecutionContext::new(view, config);
        let mut verdict = Verdict::default();
        head_program.execute_into(Phase::Uri, &ctx, &mut verdict);
        if !(enforce && verdict.is_blocking()) {
            head_program.execute_into(Phase::Headers, &ctx, &mut verdict);
        }
        verdict
    };
    let mut verdict = gate
        .inspect(share, (program, Phase::Headers), head_size, 0, work)
        .await?;
    if enforce && verdict.is_blocking() {
        return Ok(Outcome::Block(verdict));
    }

    let limit = config.max_body_inspect.min(gate.largest_body(program));
    let body = buffer_body(incoming, limit).await?;

    let view = build_view(&parts, body.clone(), peer);
    let body_program = program.clone();
    let work = move || {
        let ctx = ExecutionContext::new(view, config);
        body_program.execute_into(Phase::Body, &ctx, &mut verdict);
        verdict.apply_anomaly_threshold(config.anomaly_block_threshold);
        verdict
    };
    let size = head_size + body.len();
    let verdict = gate
        .inspect(share, (program, Phase::Body), size, 0, work)
        .await?;

    if enforce && verdict.is_blocking() {
        return Ok(Outcome::Block(verdict));
    }

    Ok(Outcome::Allow(Box::new(Inspected {
        parts,
        body,
        verdict,
    })))
}

pub fn would_block(verdict: &Verdict) -> bool {
    verdict.is_blocking()
        || verdict
            .hits
            .iter()
            .any(|h| matches!(h.action, Action::Block | Action::Drop))
}

pub(crate) fn http_version(version: Version) -> HttpVersion {
    match version {
        Version::HTTP_10 => HttpVersion::Http10,
        Version::HTTP_2 => HttpVersion::Http2,
        Version::HTTP_3 => HttpVersion::Http3,
        _ => HttpVersion::Http11,
    }
}

fn build_view(parts: &Parts, body: Bytes, peer: SocketAddr) -> RequestView {
    let method = Bytes::copy_from_slice(parts.method.as_str().as_bytes());
    let target = parts
        .uri
        .path_and_query()
        .map(|pq| Bytes::copy_from_slice(pq.as_str().as_bytes()))
        .unwrap_or_else(|| Bytes::from_static(b"/"));
    let host = parts
        .headers
        .get(http::header::HOST)
        .map(|v| Bytes::copy_from_slice(v.as_bytes()))
        .or_else(|| {
            parts
                .uri
                .host()
                .map(|h| Bytes::copy_from_slice(h.as_bytes()))
        })
        .unwrap_or_default();
    let scheme = parts
        .uri
        .scheme_str()
        .map(|s| Bytes::copy_from_slice(s.as_bytes()))
        .unwrap_or_else(|| Bytes::from_static(b"http"));

    let mut builder = RequestView::builder()
        .method(method)
        .target(target)
        .version(http_version(parts.version))
        .host(host)
        .scheme(scheme)
        .remote_addr(Bytes::from(peer.ip().to_string()));

    for (name, value) in parts.headers.iter() {
        builder = builder.header(
            Bytes::copy_from_slice(name.as_str().as_bytes()),
            Bytes::copy_from_slice(value.as_bytes()),
        );
    }

    builder.body(body).build()
}

async fn buffer_body(mut body: Incoming, limit: usize) -> Result<Bytes, ProxyError> {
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
