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
//!
//! A request whose caller could not be identified gets a 503 instead, on the
//! same paths: with `CLIENT_IP_HEADER` set, letting it through would judge the
//! platform's router rather than the caller. Its log line names only which
//! check failed. Both refusals are `Cache-Control: no-store`.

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
use crate::routes::client_address_of;
use crate::state::AppState;

/// The 503 for a request whose caller could not be identified.
pub const CLIENT_ADDRESS_DETAIL: &str = "Client Address Unavailable";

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
    let client = match client_address_of(&request, &state) {
        Ok(client) => client,
        Err(problem) => {
            tracing::warn!(target: "api", "Client address unavailable: {}", problem.as_str());
            let mut response =
                detail_response(StatusCode::SERVICE_UNAVAILABLE, CLIENT_ADDRESS_DETAIL);
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return response;
        }
    };
    let Some(place) = geo::place_of(Some(client.as_str())) else {
        return next.run(request).await;
    };
    if let Some(line) = state.geo_refusals.record(place, today) {
        log_day(&line);
    }
    let mut response = detail_response(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, REFUSAL_DETAIL);
    let headers = response.headers_mut();
    headers.insert(header::RETRY_AFTER, HeaderValue::from(RETRY_AFTER_SECONDS));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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

    const ROUTER: &str = "100.127.0.9";
    const IRAN_V4: &str = "5.22.0.1";
    const IRAN_V6: &str = "2001:470:482d::1";

    fn header_mode(extra: &[(&str, &str)]) -> Router {
        let mut settings = vec![
            ("TRUSTED_PROXY_IPS", "100.64.0.0/10"),
            ("CLIENT_IP_HEADER", "DO-Connecting-IP"),
        ];
        settings.extend_from_slice(extra);
        router(&settings)
    }

    async fn assert_unavailable(response: Response) {
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            body(response).await,
            json!({ "detail": "Client Address Unavailable" })
        );
    }

    #[tokio::test]
    async fn the_client_ip_header_when_configured() {
        let sevastopol = address("UA-40");
        let router = header_mode(&[]);
        let header = [("do-connecting-ip", sevastopol.as_str())];
        let response = send(&router, request("GET", "/known_hosts/", ROUTER, &header)).await;
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_refused(response).await;
        // X-Forwarded-For is no longer read.
        let forwarded = [
            ("do-connecting-ip", "8.8.8.8"),
            ("x-forwarded-for", sevastopol.as_str()),
        ];
        let response = send(&router, request("GET", "/known_hosts/", ROUTER, &forwarded)).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_sanctioned_caller_is_refused_over_ipv4_and_ipv6() {
        let router = header_mode(&[]);
        for client in [IRAN_V4, IRAN_V6, "::ffff:5.22.0.1"] {
            let header = [("do-connecting-ip", client)];
            assert_refused(send(&router, request("GET", "/", ROUTER, &header)).await).await;
            assert_refused(
                send(
                    &router,
                    request("POST", "/preprod/collateral/", ROUTER, &header),
                )
                .await,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn a_permitted_caller_is_served_over_ipv4_and_ipv6() {
        let router = header_mode(&[]);
        for client in ["8.8.8.8", "2606:4700:4700::1111"] {
            let header = [("do-connecting-ip", client)];
            let response = send(&router, request("GET", "/known_hosts/", ROUTER, &header)).await;
            assert_eq!(response.status(), StatusCode::OK, "{client}");
            let response = send(
                &router,
                request("POST", "/preprod/collateral/", ROUTER, &header),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{client}");
        }
    }

    #[tokio::test]
    async fn forged_headers_carrying_either_kind_of_address_change_nothing() {
        let router = header_mode(&[]);
        let forged = [
            "x-forwarded-for",
            "x-real-ip",
            "cf-connecting-ip",
            "true-client-ip",
        ];
        let mut headers = vec![("do-connecting-ip", "8.8.8.8")];
        headers.extend(forged.iter().map(|name| (*name, IRAN_V4)));
        let response = send(&router, request("GET", "/known_hosts/", ROUTER, &headers)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut headers = vec![("do-connecting-ip", IRAN_V4)];
        headers.extend(forged.iter().map(|name| (*name, "8.8.8.8")));
        assert_refused(send(&router, request("GET", "/known_hosts/", ROUTER, &headers)).await)
            .await;
    }

    #[tokio::test]
    async fn an_unidentified_caller_is_refused_on_every_path() {
        let router = header_mode(&[]);
        let cases: [(&str, Vec<(&str, &str)>); 4] = [
            (ROUTER, vec![]),
            (ROUTER, vec![("do-connecting-ip", "not-an-ip")]),
            (
                ROUTER,
                vec![
                    ("do-connecting-ip", "8.8.8.8"),
                    ("do-connecting-ip", IRAN_V4),
                ],
            ),
            ("8.8.4.4", vec![("do-connecting-ip", "8.8.8.8")]),
        ];
        for (peer, headers) in cases {
            for path in ["/", "/known_hosts/", "/api/schema", "/no-such-path"] {
                assert_unavailable(send(&router, request("GET", path, peer, &headers)).await).await;
            }
            assert_unavailable(
                send(
                    &router,
                    request("POST", "/preprod/collateral/", peer, &headers),
                )
                .await,
            )
            .await;
            // Readable by a browser-based wallet.
            let mut with_origin = headers.clone();
            with_origin.push(("origin", "chrome-extension://abc"));
            let response = send(&router, request("GET", "/", peer, &with_origin)).await;
            assert_eq!(response.headers()["access-control-allow-origin"], "*");
        }
    }

    #[tokio::test]
    async fn health_still_answers_without_the_header() {
        let router = header_mode(&[("METRICS_ENABLED", "true")]);
        let response = send(&router, request("GET", "/livez", ROUTER, &[])).await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = send(&router, request("GET", "/healthz", ROUTER, &[])).await;
        assert!(body(response).await.get("status").is_some());
        let response = send(&router, request("GET", "/metrics", ROUTER, &[])).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_throttle_counts_each_client_not_the_platform() {
        let router = header_mode(&[("COLLATERAL_THROTTLE_RATE", "1/min")]);
        let post = |client: &'static str| {
            request(
                "POST",
                "/preprod/collateral/",
                ROUTER,
                &[("do-connecting-ip", client)],
            )
        };
        // Unidentified requests spend nothing.
        for _ in 0..3 {
            assert_unavailable(
                send(
                    &router,
                    request("POST", "/preprod/collateral/", ROUTER, &[]),
                )
                .await,
            )
            .await;
        }
        for client in ["203.0.113.7", "198.51.100.42"] {
            assert_eq!(
                send(&router, post(client)).await.status(),
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                send(&router, post(client)).await.status(),
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        // An IPv6 caller cannot mint budget inside its /64.
        assert_eq!(
            send(&router, post("2001:db8:1:2::1")).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(&router, post("2001:db8:1:2::ffff")).await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            send(&router, post("2001:db8:1:3::1")).await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn no_response_is_cacheable_by_the_cdn() {
        let router = header_mode(&[]);
        let permitted = [("do-connecting-ip", "8.8.8.8")];
        let iran = [("do-connecting-ip", IRAN_V4)];
        let responses = [
            send(&router, request("GET", "/known_hosts/", ROUTER, &permitted)).await,
            send(&router, request("GET", "/api/schema", ROUTER, &permitted)).await,
            send(&router, request("GET", "/no-such-path", ROUTER, &permitted)).await,
            send(
                &router,
                request("POST", "/preprod/collateral/", ROUTER, &permitted),
            )
            .await,
            send(&router, request("GET", "/", ROUTER, &iran)).await,
            send(&router, request("GET", "/", ROUTER, &[])).await,
            send(&router, request("GET", "/healthz", ROUTER, &[])).await,
        ];
        for response in responses {
            let value = response.headers()[header::CACHE_CONTROL]
                .to_str()
                .expect("ascii")
                .to_string();
            let directives: Vec<&str> = value.split(',').map(str::trim).collect();
            assert!(
                directives.contains(&"private") || directives.contains(&"no-store"),
                "{value}"
            );
            assert!(!directives.contains(&"public"), "{value}");
        }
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
