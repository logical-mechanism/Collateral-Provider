//! Answer 451 to the places this service isn't offered in (`crate::geo`).
//!
//! Sits inside the metrics layer and outside `body_limit` and the handlers,
//! so a refused request's body is never read, the throttle never counts it,
//! and the ban list never sees it. Every path is refused except `/healthz`,
//! `/livez` and `/metrics`: the platform's probes and the operator's scraper
//! must keep working. CORS is outermost, so a browser-based wallet can still
//! read why it was refused.
//!
//! Nothing about a refused request is logged: not its address, not its place.
//! Only the day's count per place is kept, and written as one line after the
//! day ends, outside any request's id.

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use regex::Regex;
use std::sync::OnceLock;
use time::OffsetDateTime;

use crate::error::detail_response;
use crate::geo::{self, REFUSAL_DETAIL, RETRY_AFTER_SECONDS};
use crate::logging::outside_request;
use crate::routes::client_ip_of;
use crate::state::AppState;

/// The paths answered wherever the caller is.
fn exempt_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^/(?:healthz|livez|metrics)/?$").expect("valid regex"))
}

pub async fn middleware(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let today = OffsetDateTime::now_utc().date();
    if let Some(line) = state.geo_refusals.roll(today) {
        log_day(&line);
    }
    if exempt_path_re().is_match(request.uri().path()) {
        return next.run(request).await;
    }

    // The same identity the throttle, bans and the /metrics allowlist use.
    let Some(place) = geo::place_of(client_ip_of(&request, &state).as_deref()) else {
        return next.run(request).await;
    };
    if let Some(line) = state.geo_refusals.record(place, today) {
        log_day(&line);
    }
    let mut response = detail_response(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, REFUSAL_DETAIL);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(RETRY_AFTER_SECONDS));
    response
}

fn log_day(line: &str) {
    outside_request(|| tracing::info!(target: "api", "{}", line));
}

#[cfg(test)]
mod tests {
    use crate::config::Config;
    use crate::geo::{Places, PLACES};
    use crate::routes::app;
    use crate::state::AppState;
    use axum::body::Body;
    use axum::extract::{ConnectInfo, Request};
    use axum::http::{header, StatusCode};
    use axum::response::Response;
    use axum::Router;
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::net::{IpAddr, SocketAddr};
    use tower::ServiceExt;

    fn config(extra: &[(&str, &str)]) -> Config {
        let mut env: HashMap<String, String> = [
            (
                "PKH",
                "6af53ff4f054348ad825c692dd9db8f1760a8e0eacf9af9f99306513",
            ),
            ("ENVIRONMENT", "development"),
            ("PREPROD_NETWORK", "--testnet-magic 1"),
            ("PREPROD_TXIDX", "0"),
            ("MAINNET_NETWORK", "--mainnet"),
            ("MAINNET_TXIDX", "1"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        env.insert("PREPROD_TXID".to_string(), "a1".repeat(32));
        env.insert("MAINNET_TXID".to_string(), "b2".repeat(32));
        for (key, value) in extra {
            env.insert((*key).to_string(), (*value).to_string());
        }
        Config::from_lookup(&|key| env.get(key).cloned()).expect("test config builds")
    }

    fn router(extra: &[(&str, &str)]) -> Router {
        app(AppState::new(config(extra)).expect("state builds"))
    }

    fn request(method: &str, uri: &str, peer: &str, headers: &[(&str, &str)]) -> Request {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "127.0.0.1")
            .header(header::CONTENT_TYPE, "application/json");
        let body = if method == "POST" {
            builder = builder.header(header::CONTENT_LENGTH, "10");
            Body::from(r#"{"tx":"0"}"#)
        } else {
            Body::empty()
        };
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let mut request = builder.body(body).expect("request builds");
        let peer: IpAddr = peer.parse().expect("valid peer");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer, 40_000)));
        request
    }

    async fn send(router: &Router, request: Request) -> Response {
        router
            .clone()
            .oneshot(request)
            .await
            .expect("router responds")
    }

    async fn body(response: Response) -> Value {
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        serde_json::from_slice(&bytes).expect("JSON body")
    }

    async fn assert_refused(response: Response) {
        assert_eq!(response.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "3600");
        assert_eq!(
            body(response).await,
            json!({ "detail": "not available in your region" })
        );
    }

    fn address(code: &str) -> String {
        Places::bundled()
            .first_of(code)
            .expect("a range per place")
            .to_string()
    }

    #[tokio::test]
    async fn each_place_is_refused_on_every_path_but_health_and_metrics() {
        let router = router(&[("METRICS_ENABLED", "true")]);
        for code in PLACES {
            let peer = address(code);
            for path in ["/preprod/collateral/", "/preprod/collateral"] {
                assert_refused(send(&router, request("POST", path, &peer, &[])).await).await;
            }
            for path in ["/known_hosts/", "/api/schema", "/no-such-path"] {
                assert_refused(send(&router, request("GET", path, &peer, &[])).await).await;
            }
            let response = send(&router, request("GET", "/livez", &peer, &[])).await;
            assert_eq!(response.status(), StatusCode::OK, "{code}");
            // No keys in the test config, so readiness says so; but it answers.
            let response = send(&router, request("GET", "/healthz/", &peer, &[])).await;
            assert_ne!(response.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
            assert!(body(response).await.get("status").is_some());
            // /metrics keeps its own allowlist: refused as a stranger, never as a place.
            let response = send(&router, request("GET", "/metrics", &peer, &[])).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{code}");
        }
    }

    #[tokio::test]
    async fn a_refusal_comes_before_the_body_limit_and_the_throttle() {
        let router = router(&[("COLLATERAL_THROTTLE_RATE", "1/min")]);
        let peer = address("CU");
        for _ in 0..3 {
            let mut no_length = request("POST", "/preprod/collateral/", &peer, &[]);
            no_length.headers_mut().remove(header::CONTENT_LENGTH);
            assert_refused(send(&router, no_length).await).await;
        }
        // An ordinary caller still has its own whole budget.
        let response = send(
            &router,
            request("POST", "/preprod/collateral/", "8.8.8.8", &[]),
        )
        .await;
        assert_ne!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn an_ordinary_address_is_unaffected() {
        let router = router(&[]);
        for peer in ["8.8.8.8", "198.51.100.42", "::1", "2606:4700:4700::1111"] {
            let response = send(&router, request("GET", "/known_hosts/", peer, &[])).await;
            assert_eq!(response.status(), StatusCode::OK, "{peer}");
            let response = send(&router, request("POST", "/preprod/collateral/", peer, &[])).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{peer}");
        }
    }

    #[tokio::test]
    async fn the_address_is_the_one_the_throttle_and_bans_use() {
        let iran = address("IR");
        let router = router(&[("TRUSTED_PROXY_IPS", "10.0.0.0/8")]);
        let forwarded = [("x-forwarded-for", iran.as_str())];
        assert_refused(
            send(
                &router,
                request("GET", "/known_hosts/", "10.1.2.3", &forwarded),
            )
            .await,
        )
        .await;
        // From an untrusted peer the header is the caller's own text.
        let response = send(
            &router,
            request("GET", "/known_hosts/", "8.8.8.8", &forwarded),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn the_client_ip_header_when_configured() {
        let sevastopol = address("UA-40");
        let router = router(&[
            ("TRUSTED_PROXY_IPS", "100.64.0.0/10"),
            ("CLIENT_IP_HEADER", "DO-Connecting-IP"),
        ]);
        let header = [("do-connecting-ip", sevastopol.as_str())];
        assert_refused(
            send(
                &router,
                request("GET", "/known_hosts/", "100.127.0.9", &header),
            )
            .await,
        )
        .await;
        // X-Forwarded-For is no longer read.
        let forwarded = [("x-forwarded-for", sevastopol.as_str())];
        let response = send(
            &router,
            request("GET", "/known_hosts/", "100.127.0.9", &forwarded),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        // Nor is the header from a peer that isn't the platform.
        let response = send(&router, request("GET", "/known_hosts/", "8.8.8.8", &header)).await;
        assert_eq!(response.status(), StatusCode::OK);
        // A repeated header never parses, so it falls back to the peer.
        let repeated = [
            ("do-connecting-ip", sevastopol.as_str()),
            ("do-connecting-ip", "8.8.8.8"),
        ];
        let response = send(
            &router,
            request("GET", "/known_hosts/", "100.127.0.9", &repeated),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_refusal_is_counted_for_the_day() {
        let state = AppState::new(config(&[])).expect("state builds");
        let router = app(state.clone());
        let peer = address("UA-14");
        assert_refused(send(&router, request("GET", "/", &peer, &[])).await).await;
        assert_refused(send(&router, request("GET", "/", &peer, &[])).await).await;
        let tomorrow = time::OffsetDateTime::now_utc()
            .date()
            .next_day()
            .expect("a tomorrow");
        let line = state.geo_refusals.roll(tomorrow).expect("a line for today");
        assert!(line.ends_with(": UA-14 2"), "{line}");
        assert!(!line.contains(&peer), "{line}");
    }
}
