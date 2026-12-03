//! Атаки извне на ядро: каждый тест — запрос, который должен быть отклонён.
//! Ключ Ed25519 детерминированный и существует только в тестах.

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use mcp_core::{CoreConfig, CoreState, RateLimiter, Verifier, router};
use rmcp::{
    ServerHandler,
    model::{ServerCapabilities, ServerConfig},
};
use serde_json::{Value, json};
use tower::ServiceExt;

const URL: &str = "https://mcp.test.example/mcp";
const ISS: &str = "https://auth.test.example/auth/v1";
const ME: &str = "user-me";

#[derive(Clone)]
struct Empty;
impl ServerHandler for Empty {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn jwks() -> jsonwebtoken::jwk::JwkSet {
    let x = B64.encode(key().verifying_key().to_bytes());
    serde_json::from_value(
        json!({"keys":[{"kty":"OKP","crv":"Ed25519","x":x,"kid":"k1","alg":"EdDSA","use":"sig"}]}),
    )
    .unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claims(sub: &str, aud: &str, exp: u64) -> Value {
    json!({"iss": ISS, "aud": aud, "sub": sub, "exp": exp, "iat": now()})
}

fn sign(header: Value, claims: Value) -> String {
    let signing = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    let sig = key().sign(signing.as_bytes());
    format!("{signing}.{}", B64.encode(sig.to_bytes()))
}

fn good() -> String {
    sign(
        json!({"alg":"EdDSA","typ":"JWT","kid":"k1"}),
        claims(ME, URL, now() + 600),
    )
}

fn cfg() -> CoreConfig {
    CoreConfig {
        public_url: URL.parse().unwrap(),
        issuer: ISS.into(),
        jwks_url: None,
        accepted_audiences: vec![URL.into()],
        allowed_subs: vec![ME.into()],
        allowed_algs: vec![jsonwebtoken::Algorithm::EdDSA],
        allowed_origins: vec![],
        scopes_supported: vec![],
        bind: "127.0.0.1:0".parse().unwrap(),
        rate_per_minute: 10_000,
        trust_forwarded_for: false,
        max_body_bytes: 64 * 1024,
        leeway: std::time::Duration::from_secs(0),
    }
}

async fn app_with(cfg: CoreConfig) -> axum::Router {
    let cfg = Arc::new(cfg);
    let verifier = Verifier::new(cfg.clone())
        .unwrap()
        .with_static_jwks(jwks())
        .await;
    router(
        CoreState {
            cfg,
            verifier,
            limiter: RateLimiter::default(),
        },
        || Ok(Empty),
    )
}

async fn app() -> axum::Router {
    app_with(cfg()).await
}

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;

fn post(token: Option<&str>) -> axum::http::request::Builder {
    let mut b = Request::post("/mcp")
        .header(header::HOST, "mcp.test.example")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b
}

async fn status(app: axum::Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap) {
    let r = app.oneshot(req).await.unwrap();
    (r.status(), r.headers().clone())
}

#[tokio::test]
async fn b07_valid_token_passes() {
    let (s, _) = status(
        app().await,
        post(Some(&good())).body(Body::from(INIT)).unwrap(),
    )
    .await;
    assert!(
        s.is_success(),
        "настоящий токен должен проходить, получили {s}"
    );
}

#[tokio::test]
async fn b01_no_token_401_with_resource_metadata() {
    let (s, h) = status(app().await, post(None).body(Body::from(INIT)).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let www = h.get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap();
    assert_eq!(
        www,
        "Bearer resource_metadata=\"https://mcp.test.example/.well-known/oauth-protected-resource/mcp\""
    );
}

#[tokio::test]
async fn d02_prm_resource_matches_url() {
    let r = app()
        .await
        .oneshot(
            Request::get("/.well-known/oauth-protected-resource/mcp")
                .header(header::HOST, "mcp.test.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let v: Value =
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(v["resource"], URL);
    assert_eq!(v["authorization_servers"][0], ISS);
}

#[tokio::test]
async fn b06_forged_tokens_rejected() {
    let c = claims(ME, URL, now() + 600);
    let h = |alg: &str| B64.encode(json!({"alg": alg, "typ": "JWT", "kid": "k1"}).to_string());
    let p = B64.encode(c.to_string());
    let hs_key = {
        use hmac::{Hmac, Mac};
        // путаница алгоритмов: HS256, ключ — публичный ключ из JWKS
        let mut m =
            Hmac::<sha2::Sha256>::new_from_slice(&key().verifying_key().to_bytes()).unwrap();
        let s = format!("{}.{p}", h("HS256"));
        m.update(s.as_bytes());
        format!("{s}.{}", B64.encode(m.finalize().into_bytes()))
    };
    let cases = vec![
        ("alg none", format!("{}.{p}.", h("none"))),
        ("alg None", format!("{}.{p}.", h("None"))),
        ("HS256 на публичном ключе", hs_key),
        ("подпись удалена", {
            let t = good();
            let mut s: Vec<_> = t.split('.').map(String::from).collect();
            s[2].clear();
            s.join(".")
        }),
        ("подменён sub", {
            let t = good();
            let s: Vec<_> = t.split('.').collect();
            format!(
                "{}.{}.{}",
                s[0],
                B64.encode(claims("attacker", URL, now() + 600).to_string()),
                s[2]
            )
        }),
        (
            "неизвестный kid",
            sign(json!({"alg":"EdDSA","typ":"JWT","kid":"evil"}), c.clone()),
        ),
        (
            "без kid",
            sign(json!({"alg":"EdDSA","typ":"JWT"}), c.clone()),
        ),
        (
            "jku на чужой JWKS",
            sign(
                json!({"alg":"EdDSA","typ":"JWT","kid":"evil","jku":"https://evil.example/jwks"}),
                c.clone(),
            ),
        ),
        ("мусор", "a.b.c".into()),
    ];
    for (name, t) in cases {
        let (s, _) = status(app().await, post(Some(&t)).body(Body::from(INIT)).unwrap()).await;
        assert_eq!(
            s,
            StatusCode::UNAUTHORIZED,
            "{name}: ожидали 401, получили {s}"
        );
    }
}

#[tokio::test]
async fn b14_b15_expired_and_wrong_audience_rejected() {
    let hdr = json!({"alg":"EdDSA","typ":"JWT","kid":"k1"});
    for (name, t) in [
        ("просрочен", sign(hdr.clone(), claims(ME, URL, now() - 120))),
        (
            "чужой aud",
            sign(
                hdr.clone(),
                claims(ME, "https://other.example/mcp", now() + 600),
            ),
        ),
        (
            "чужой iss",
            sign(
                hdr.clone(),
                json!({"iss":"https://evil.example","aud":URL,"sub":ME,"exp":now()+600}),
            ),
        ),
    ] {
        let (s, _) = status(app().await, post(Some(&t)).body(Body::from(INIT)).unwrap()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{name}");
    }
}

#[tokio::test]
async fn b16_other_user_forbidden() {
    let t = sign(
        json!({"alg":"EdDSA","typ":"JWT","kid":"k1"}),
        claims("someone-else", URL, now() + 600),
    );
    let (s, _) = status(app().await, post(Some(&t)).body(Body::from(INIT)).unwrap()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn b10_token_in_query_rejected() {
    let req = Request::post(format!("/mcp?access_token={}", good()))
        .header(header::HOST, "mcp.test.example")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(Body::from(INIT))
        .unwrap();
    let (s, _) = status(app().await, req).await;
    assert!(
        !s.is_success(),
        "токен в query не должен работать, получили {s}"
    );
}

fn post_with_host(host: &str, token: &str) -> axum::http::request::Builder {
    Request::post("/mcp")
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
}

#[tokio::test]
async fn b11_dns_rebinding_foreign_host_rejected() {
    for host in [
        "evil.example",
        "localhost",
        "127.0.0.1",
        "mcp.test.example.evil.example",
    ] {
        let (s, _) = status(
            app().await,
            post_with_host(host, &good())
                .body(Body::from(INIT))
                .unwrap(),
        )
        .await;
        assert!(!s.is_success(), "чужой Host {host}: {s}");
    }
}

#[tokio::test]
async fn b11_duplicate_host_rejected() {
    // Первый Host правильный, второй подделан: rmcp смотрит только первый — ядро обязано отклонить.
    let (s, _) = status(
        app().await,
        post(Some(&good()))
            .header(header::HOST, "evil.example")
            .body(Body::from(INIT))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn b12_foreign_origin_rejected() {
    let (s, _) = status(
        app().await,
        post(Some(&good()))
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::from(INIT))
            .unwrap(),
    )
    .await;
    assert!(!s.is_success(), "чужой Origin: {s}");
}

#[tokio::test]
async fn duplicate_authorization_rejected() {
    let (s, _) = status(
        app().await,
        post(Some(&good()))
            .header(header::AUTHORIZATION, "Bearer x.y.z")
            .body(Body::from(INIT))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn c00_oversized_body_rejected_without_crash() {
    let big = format!("{{\"x\":\"{}\"}}", "A".repeat(200_000));
    let (s, _) = status(
        app().await,
        post(Some(&good())).body(Body::from(big)).unwrap(),
    )
    .await;
    assert!(s.is_client_error(), "тело больше лимита: {s}");
}

#[tokio::test]
async fn c04_rate_limit() {
    let mut c = cfg();
    c.rate_per_minute = 5;
    let app = app_with(c).await;
    let mut got_429 = false;
    for _ in 0..10 {
        let (s, _) = status(app.clone(), post(None).body(Body::from(INIT)).unwrap()).await;
        got_429 |= s == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(got_429);
}

#[tokio::test]
async fn config_fail_closed() {
    let mut c = cfg();
    c.allowed_subs.clear();
    assert!(
        c.validate().is_err(),
        "пустой allowlist должен запрещать старт"
    );
    let mut c = cfg();
    c.allowed_algs.push(jsonwebtoken::Algorithm::HS256);
    assert!(c.validate().is_err(), "HS256 должен быть запрещён");
}

/// CVE-2026-25537 (jsonwebtoken < 10.3): нестроковые/кривые типы в exp/nbf/aud обходили проверку времени.
#[tokio::test]
async fn jwt_claim_type_confusion_rejected() {
    let hdr = json!({"alg":"EdDSA","typ":"JWT","kid":"k1"});
    let far = (now() + 600).to_string();
    let cases = [
        (
            "exp строкой",
            json!({"iss":ISS,"aud":URL,"sub":ME,"exp":far}),
        ),
        (
            "exp дробью из прошлого",
            json!({"iss":ISS,"aud":URL,"sub":ME,"exp": 1.5}),
        ),
        (
            "exp = null",
            json!({"iss":ISS,"aud":URL,"sub":ME,"exp":null}),
        ),
        ("без exp", json!({"iss":ISS,"aud":URL,"sub":ME})),
        (
            "nbf строкой в будущем",
            json!({"iss":ISS,"aud":URL,"sub":ME,"exp":now()+600,"nbf":"9999999999"}),
        ),
        (
            "nbf в будущем",
            json!({"iss":ISS,"aud":URL,"sub":ME,"exp":now()+600,"nbf":now()+3600}),
        ),
        (
            "aud числом",
            json!({"iss":ISS,"aud":123,"sub":ME,"exp":now()+600}),
        ),
        (
            "aud пустым массивом",
            json!({"iss":ISS,"aud":[],"sub":ME,"exp":now()+600}),
        ),
        (
            "sub числом",
            json!({"iss":ISS,"aud":URL,"sub":1,"exp":now()+600}),
        ),
        ("без aud", json!({"iss":ISS,"sub":ME,"exp":now()+600})),
    ];
    for (name, c) in cases {
        let t = sign(hdr.clone(), c);
        let (s, _) = status(app().await, post(Some(&t)).body(Body::from(INIT)).unwrap()).await;
        assert!(!s.is_success(), "{name}: ожидали отказ, получили {s}");
    }
}

/// DoS через гигантский токен (класс authlib GHSA-pq5p-34cr-23v9): режем до разбора.
#[tokio::test]
async fn huge_token_rejected_fast() {
    let big = format!(
        "{}.{}.{}",
        "A".repeat(400_000),
        "B".repeat(400_000),
        "C".repeat(10)
    );
    let t0 = std::time::Instant::now();
    let (s, _) = status(
        app().await,
        post(Some(&big)).body(Body::from(INIT)).unwrap(),
    )
    .await;
    assert!(!s.is_success(), "{s}");
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(1),
        "разбор гигантского токена слишком долгий"
    );
}

/// Класс CVE-2026-111770 (TS SDK): ответы не должны перепутываться между параллельными запросами.
#[tokio::test]
async fn concurrent_requests_get_their_own_responses() {
    let app = app().await;
    let mut handles = vec![];
    for i in 0..50u32 {
        let app = app.clone();
        handles.push(tokio::spawn(async move {
            let body = format!(r#"{{"jsonrpc":"2.0","id":{},"method":"initialize","params":{{"protocolVersion":"2025-11-25","capabilities":{{}},"clientInfo":{{"name":"c{i}","version":"1"}}}}}}"#, 1000 + i);
            let r = app.oneshot(post(Some(&good())).body(Body::from(body)).unwrap()).await.unwrap();
            let bytes = r.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&bytes).to_string();
            (i, text)
        }));
    }
    for h in handles {
        let (i, text) = h.await.unwrap();
        assert!(
            text.contains(&format!("\"id\":{}", 1000 + i)),
            "запрос {i} получил чужой ответ: {text}"
        );
    }
}

/// Класс CVE-2026-63128 (rmcp < 2.0): поток initialize не должен копить сессии и ронять сервер.
#[tokio::test]
async fn initialize_flood_does_not_break_server() {
    let app = app().await;
    for _ in 0..500 {
        let _ = app
            .clone()
            .oneshot(post(Some(&good())).body(Body::from(INIT)).unwrap())
            .await
            .unwrap();
    }
    let (s, _) = status(app, post(Some(&good())).body(Body::from(INIT)).unwrap()).await;
    assert!(
        s.is_success(),
        "после 500 initialize сервер должен отвечать: {s}"
    );
}

/// Если Rauthy кладёт в aud client_id: разрешён только явно указанный client_id, чужой — нет.
#[tokio::test]
async fn client_id_audience_only_when_configured() {
    let hdr = json!({"alg":"EdDSA","typ":"JWT","kid":"k1"});
    let t = sign(hdr.clone(), claims(ME, "taskdeck-claude", now() + 600));
    let (s, _) = status(app().await, post(Some(&t)).body(Body::from(INIT)).unwrap()).await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "без настройки aud=client_id не принимается"
    );
    let mut c = cfg();
    c.accepted_audiences = vec![URL.into(), "taskdeck-claude".into()];
    let (s, _) = status(
        app_with(c.clone()).await,
        post(Some(&t)).body(Body::from(INIT)).unwrap(),
    )
    .await;
    assert!(s.is_success(), "с настройкой — принимается: {s}");
    let other = sign(hdr, claims(ME, "some-other-client", now() + 600));
    let (s, _) = status(
        app_with(c).await,
        post(Some(&other)).body(Body::from(INIT)).unwrap(),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "токен другого клиента Rauthy не принимается"
    );
}
