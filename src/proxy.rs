//! The request path: authenticate the gateway key, pick the upstream, swap
//! the Authorization header and stream bytes through in both directions.

use crate::state::{Shared, Upstream, hash_key};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{
        HeaderMap, HeaderName, Method, StatusCode,
        header::{self, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING},
    },
    response::Response,
    routing::get,
};
use std::{sync::Arc, time::Duration};

#[derive(Clone)]
pub struct AppState {
    pub snap: Shared,
    pub client: reqwest::Client,
}

pub fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(256)
        .tcp_nodelay(true)
        .tcp_keepalive(Duration::from_secs(60))
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Duration::from_secs(30))
        .http2_keep_alive_while_idle(true)
        // Responses can stream for minutes; only bound the gaps between chunks.
        .read_timeout(Duration::from_secs(300))
        .build()
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .fallback(proxy)
        .with_state(state)
}

const HOP_BY_HOP: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for name in &HOP_BY_HOP {
        headers.remove(name);
    }
}

/// OpenAI-style error body, so clients surface the message properly.
fn error(status: StatusCode, kind: &str, message: &str) -> Response {
    let body = format!(
        r#"{{"error":{{"message":"{message}","type":"{kind}","code":{}}}}}"#,
        status.as_u16()
    );
    let mut res = Response::new(Body::from(body));
    *res.status_mut() = status;
    res.headers_mut().insert(
        CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    res
}

/// `/v1/<rest>` goes to the default upstream, `/u/<name>/v1/<rest>` to a named one.
fn route<'a>(
    snap: &crate::state::Snapshot,
    path: &'a str,
) -> Result<(Arc<Upstream>, &'a str), Response> {
    let not_found = || error(StatusCode::NOT_FOUND, "not_found", "unknown path");
    if let Some(rest) = path.strip_prefix("/v1/") {
        let up = snap.default.clone().ok_or_else(|| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "no_upstream",
                "no default upstream is configured",
            )
        })?;
        return Ok((up, rest));
    }
    let (name, tail) = path
        .strip_prefix("/u/")
        .and_then(|p| p.split_once('/'))
        .ok_or_else(not_found)?;
    let rest = tail.strip_prefix("v1/").ok_or_else(not_found)?;
    let up = snap
        .upstreams
        .get(name)
        .cloned()
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "not_found", "unknown upstream"))?;
    Ok((up, rest))
}

async fn proxy(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();

    // Scope the snapshot guard so it is released before any await.
    let (upstream, url) = {
        let snap = st.snap.load();

        let token = parts
            .headers
            .get(AUTHORIZATION)
            .map(|v| v.as_bytes())
            .and_then(|v| {
                v.strip_prefix(b"Bearer ")
                    .or_else(|| v.strip_prefix(b"bearer "))
            });
        let authorized = token.is_some_and(|t| snap.keys.contains_key(&hash_key(t)));
        if !authorized {
            return error(
                StatusCode::UNAUTHORIZED,
                "invalid_api_key",
                "missing or invalid gateway API key",
            );
        }

        let (upstream, rest) = match route(&snap, parts.uri.path()) {
            Ok(r) => r,
            Err(res) => return res,
        };
        let query = parts.uri.query();
        let mut url = String::with_capacity(
            upstream.base_url.len() + 1 + rest.len() + query.map_or(0, |q| q.len() + 1),
        );
        url.push_str(&upstream.base_url);
        url.push('/');
        url.push_str(rest);
        if let Some(q) = query {
            url.push('?');
            url.push_str(q);
        }
        (upstream, url)
    };

    let has_body =
        parts.headers.contains_key(CONTENT_LENGTH) || parts.headers.contains_key(TRANSFER_ENCODING);
    strip_hop_by_hop(&mut parts.headers);
    parts.headers.remove(HOST);
    parts.headers.insert(AUTHORIZATION, upstream.auth.clone());

    let mut out = st
        .client
        .request(parts.method.clone(), url)
        .headers(parts.headers);
    if has_body && parts.method != Method::GET && parts.method != Method::HEAD {
        out = out.body(reqwest::Body::wrap_stream(body.into_data_stream()));
    }

    let upstream_res = match out.send().await {
        Ok(r) => r,
        Err(e) => {
            let (status, msg) = if e.is_timeout() {
                (StatusCode::GATEWAY_TIMEOUT, "upstream timed out")
            } else {
                (StatusCode::BAD_GATEWAY, "could not reach upstream")
            };
            return error(status, "upstream_error", msg);
        }
    };

    let status = upstream_res.status();
    let mut headers = upstream_res.headers().clone();
    strip_hop_by_hop(&mut headers);

    // Dropping this body (client went away) drops the upstream response,
    // which cancels the upstream request.
    let mut res = Response::new(Body::from_stream(upstream_res.bytes_stream()));
    *res.status_mut() = status;
    *res.headers_mut() = headers;
    res
}
