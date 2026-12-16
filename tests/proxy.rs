//! End-to-end tests against a mock upstream on a local port.

use arc_swap::ArcSwap;
use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use funnel::{
    proxy::{self, AppState},
    state::{KeyInfo, Snapshot, Upstream, hash_key},
};
use std::{convert::Infallible, sync::Arc, time::Duration};

const UPSTREAM_SECRET: &str = "sk-upstream-secret";
const GATEWAY_KEY: &str = "fnl_testkey";

async fn spawn(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn mock_upstream() -> Router {
    Router::new()
        // Echoes what the upstream saw, so tests can check the key swap.
        .route(
            "/api/v1/chat/completions",
            post(|headers: HeaderMap, req: Request| async move {
                let auth = headers["authorization"].to_str().unwrap().to_string();
                let query = req.uri().query().unwrap_or("").to_string();
                let body = axum::body::to_bytes(req.into_body(), usize::MAX)
                    .await
                    .unwrap();
                format!("{auth}|{query}|{}", String::from_utf8_lossy(&body))
            }),
        )
        .route("/api/v1/models", get(|| async { "models" }))
        .route(
            "/api/v1/stream",
            post(|| async {
                // Two SSE events 300 ms apart.
                let s = futures_util::stream::unfold(0u8, |i| async move {
                    match i {
                        0 => Some((Ok::<_, Infallible>("data: one\n\n"), 1)),
                        1 => {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            Some((Ok("data: two\n\n"), 2))
                        }
                        _ => None,
                    }
                });
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(Body::from_stream(s))
                    .unwrap()
            }),
        )
        .route(
            "/api/v1/fail",
            get(|| async { (StatusCode::TOO_MANY_REQUESTS, "slow down").into_response() }),
        )
}

async fn gateway() -> String {
    let upstream_url = spawn(mock_upstream()).await;
    let up = Arc::new(Upstream::new(&format!("{upstream_url}/api/v1/"), UPSTREAM_SECRET).unwrap());
    let mut snap = Snapshot::default();
    snap.keys
        .insert(hash_key(GATEWAY_KEY.as_bytes()), KeyInfo { id: 1 });
    snap.upstreams.insert("mock".into(), up.clone());
    snap.default = Some(up);
    spawn(proxy::router(AppState {
        snap: Arc::new(ArcSwap::from_pointee(snap)),
        client: proxy::http_client().unwrap(),
    }))
    .await
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

#[tokio::test]
async fn swaps_key_and_forwards_body_and_query() {
    let gw = gateway().await;
    for path in ["/v1/chat/completions", "/u/mock/v1/chat/completions"] {
        let res = client()
            .post(format!("{gw}{path}?a=1"))
            .bearer_auth(GATEWAY_KEY)
            .body(r#"{"model":"x"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(
            res.text().await.unwrap(),
            format!(r#"Bearer {UPSTREAM_SECRET}|a=1|{{"model":"x"}}"#)
        );
    }
}

#[tokio::test]
async fn rejects_missing_and_wrong_keys() {
    let gw = gateway().await;
    let res = client()
        .get(format!("{gw}/v1/models"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    let res = client()
        .get(format!("{gw}/v1/models"))
        .bearer_auth("fnl_wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    // The upstream's own key must not work as a gateway key.
    let res = client()
        .get(format!("{gw}/v1/models"))
        .bearer_auth(UPSTREAM_SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
}

#[tokio::test]
async fn get_without_body_and_unknown_routes() {
    let gw = gateway().await;
    let get = |path: &str| {
        client()
            .get(format!("{gw}{path}"))
            .bearer_auth(GATEWAY_KEY)
            .send()
    };
    let res = get("/v1/models").await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "models");
    assert_eq!(get("/u/nope/v1/models").await.unwrap().status(), 404);
    assert_eq!(get("/other").await.unwrap().status(), 404);
}

#[tokio::test]
async fn passes_upstream_errors_through() {
    let gw = gateway().await;
    let res = client()
        .get(format!("{gw}/v1/fail"))
        .bearer_auth(GATEWAY_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 429);
    assert_eq!(res.text().await.unwrap(), "slow down");
}

#[tokio::test]
async fn streams_without_buffering() {
    let gw = gateway().await;
    let mut res = client()
        .post(format!("{gw}/v1/stream"))
        .bearer_auth(GATEWAY_KEY)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-type"], "text/event-stream");
    let start = std::time::Instant::now();
    let first = res.chunk().await.unwrap().unwrap();
    assert_eq!(&first[..], b"data: one\n\n");
    // The first event must arrive well before the upstream sends the second.
    assert!(start.elapsed() < Duration::from_millis(200));
    let second = res.chunk().await.unwrap().unwrap();
    assert_eq!(&second[..], b"data: two\n\n");
    assert!(res.chunk().await.unwrap().is_none());
}

#[tokio::test]
async fn unreachable_upstream_is_502() {
    let up = Arc::new(Upstream::new("http://127.0.0.1:1/v1", "k").unwrap());
    let mut snap = Snapshot::default();
    snap.keys
        .insert(hash_key(GATEWAY_KEY.as_bytes()), KeyInfo { id: 1 });
    snap.default = Some(up);
    let gw = spawn(proxy::router(AppState {
        snap: Arc::new(ArcSwap::from_pointee(snap)),
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
    }))
    .await;
    let res = client()
        .get(format!("{gw}/v1/models"))
        .bearer_auth(GATEWAY_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 502);
}
