//! # mcp-core
//!
//! Переиспользуемое безопасное ядро удалённого MCP-сервера на Rust.
//! Ты пишешь только `ServerHandler` с инструментами (rmcp `#[tool_router]`),
//! а ядро даёт всё, что нужно, чтобы этот сервер можно было выставить в интернет:
//!
//! - Protected Resource Metadata (RFC 9728) и 401 с `WWW-Authenticate: Bearer resource_metadata=…`;
//! - проверку JWT по JWKS issuer (Rauthy): `alg` из белого списка, `iss`, `aud` = URL ресурса, `exp`;
//! - allowlist пользователей по `sub` (fail-closed: пустой список — сервер не стартует);
//! - запрет токена в query, лимит частоты на IP, лимит тела, проверку Host и Origin (rmcp ≥ 1.4);
//! - аудит каждого запроса в лог (кто, метод, результат), без токенов.
//!
//! ```ignore
//! let cfg = mcp_core::CoreConfig::from_env()?;
//! mcp_core::serve(cfg, || Ok(MyServer::new())).await?;
//! ```

pub mod auth;
pub mod config;

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::{
    ServerHandler,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde_json::json;
use tokio_util::sync::CancellationToken;

pub use auth::{AuthError, Claims, RateLimiter, Verifier};
pub use config::CoreConfig;

/// Общее состояние middleware.
#[derive(Clone)]
pub struct CoreState {
    pub cfg: Arc<CoreConfig>,
    pub verifier: Verifier,
    pub limiter: RateLimiter,
}

/// Собирает axum-router: PRM + защищённый MCP-эндпоинт.
pub fn router<S, F>(state: CoreState, factory: F) -> Router
where
    S: ServerHandler + Send + 'static,
    F: Fn() -> Result<S, std::io::Error> + Send + Sync + 'static,
{
    let cfg = state.cfg.clone();
    let mut http_cfg = StreamableHttpServerConfig::default()
        .with_allowed_hosts([cfg.public_authority()])
        .with_max_request_body_bytes(cfg.max_body_bytes)
        .with_json_response(true)
        .with_legacy_session_mode(false);
    http_cfg = if cfg.allowed_origins.is_empty() {
        // Claude ходит к MCP с бэкенда без Origin. Любой присланный Origin = браузер = отказ.
        http_cfg.enforce_origin_validation()
    } else {
        http_cfg.with_allowed_origins(cfg.allowed_origins.clone())
    };
    let mcp: StreamableHttpService<S, LocalSessionManager> =
        StreamableHttpService::new(factory, Default::default(), http_cfg);

    let mcp_path = {
        let p = cfg.public_url.path().trim_end_matches('/');
        if p.is_empty() {
            "/".to_string()
        } else {
            p.to_string()
        }
    };
    let prm_path = format!(
        "/.well-known/oauth-protected-resource{}",
        if mcp_path == "/" { "" } else { &mcp_path }
    );

    // Порядок: сначала auth (внешний слой), и только потом читаем тело — чужие тела не читаем вовсе.
    let protected = Router::new()
        .route_service(&mcp_path, mcp)
        .layer(middleware::from_fn_with_state(state.clone(), buffer_body))
        .layer(middleware::from_fn_with_state(state.clone(), auth_layer));

    Router::new()
        .route(&prm_path, get(prm))
        .route("/.well-known/oauth-protected-resource", get(prm))
        .route("/healthz", get(|| async { "ok" }))
        .merge(protected)
        .layer(middleware::from_fn_with_state(state.clone(), rate_layer))
        .layer(middleware::from_fn(strict_headers))
        // Медленное тело (slow-body / slowloris): не держим соединение дольше 10 с на чтение тела,
        // и весь запрос — не дольше 60 с.
        .layer(tower_http::timeout::RequestBodyTimeoutLayer::new(
            std::time::Duration::from_secs(10),
        ))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(60),
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Запускает сервер и ждёт Ctrl+C / SIGTERM.
pub async fn serve<S, F>(cfg: CoreConfig, factory: F) -> anyhow::Result<()>
where
    S: ServerHandler + Send + 'static,
    F: Fn() -> Result<S, std::io::Error> + Send + Sync + 'static,
{
    let cfg = Arc::new(cfg);
    let state = CoreState {
        verifier: Verifier::new(cfg.clone())?,
        cfg: cfg.clone(),
        limiter: RateLimiter::default(),
    };
    let app = router(state, factory);
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    tracing::info!(bind = %cfg.bind, resource = %cfg.public_url, "mcp-core слушает");
    let ct = CancellationToken::new();
    let stop = ct.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop.cancel();
    });
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move { ct.cancelled_owned().await })
    .await?;
    Ok(())
}

async fn prm(State(st): State<CoreState>) -> impl IntoResponse {
    let mut body = json!({
        "resource": st.cfg.public_url.as_str(),
        "authorization_servers": [st.cfg.issuer],
        "bearer_methods_supported": ["header"],
    });
    if !st.cfg.scopes_supported.is_empty() {
        body["scopes_supported"] = json!(st.cfg.scopes_supported);
    }
    Json(body)
}

fn client_ip(st: &CoreState, headers: &HeaderMap, req: &Request) -> std::net::IpAddr {
    if st.cfg.trust_forwarded_for {
        // Берём ПОСЛЕДНИЙ адрес: его дописал наш reverse proxy, первые клиент может подделать.
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok())
        {
            return ip;
        }
    }
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]))
}

async fn rate_layer(State(st): State<CoreState>, req: Request, next: Next) -> Response {
    let ip = client_ip(&st, req.headers(), &req);
    if !st.limiter.allow(ip, st.cfg.rate_per_minute).await {
        tracing::warn!(%ip, path = %req.uri().path(), "rate limit");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            "",
        )
            .into_response();
    }
    next.run(req).await
}

fn unauthorized(st: &CoreState, invalid: bool) -> Response {
    let mut v = format!(
        "Bearer resource_metadata=\"{}\"",
        st.cfg.resource_metadata_url()
    );
    if invalid {
        v.push_str(", error=\"invalid_token\"");
    }
    let mut r = (StatusCode::UNAUTHORIZED, "").into_response();
    if let Ok(h) = HeaderValue::from_str(&v) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, h);
    }
    r
}

async fn auth_layer(State(st): State<CoreState>, mut req: Request, next: Next) -> Response {
    let ip = client_ip(&st, req.headers(), &req);
    let method = req.method().clone();
    if req
        .uri()
        .query()
        .is_some_and(|q| q.contains("access_token"))
    {
        tracing::warn!(%ip, "токен в query отклонён");
        return (StatusCode::BAD_REQUEST, "").into_response();
    }
    let authz = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    match st.verifier.verify_header(authz.as_deref()).await {
        Ok(claims) => {
            tracing::info!(target: "audit", %ip, %method, sub = %claims.sub, "доступ разрешён");
            req.extensions_mut().insert(claims);
            next.run(req).await
        }
        Err(e) if e.is_forbidden() => {
            tracing::warn!(target: "audit", %ip, %method, reason = %e, "403");
            (StatusCode::FORBIDDEN, "").into_response()
        }
        Err(AuthError::Missing) => {
            tracing::info!(target: "audit", %ip, %method, "401 без токена");
            unauthorized(&st, false)
        }
        Err(e) => {
            tracing::warn!(target: "audit", %ip, %method, reason = %e, "401");
            unauthorized(&st, true)
        }
    }
}

/// Ровно один Host, не больше одного Origin и Authorization (RFC 9112 §3.2: несколько Host → 400).
/// rmcp проверяет только первое значение Host, второе подделанное прошло бы мимо проверки DNS rebinding.
async fn strict_headers(req: Request, next: Next) -> Response {
    let h = req.headers();
    let host_ok = h.get_all(header::HOST).iter().count() == 1;
    let single = |name| h.get_all(name).iter().count() <= 1;
    if !host_ok || !single(header::ORIGIN) || !single(header::AUTHORIZATION) {
        tracing::warn!(target: "audit", path = %req.uri().path(), "отклонены дублирующиеся заголовки Host/Origin/Authorization");
        return (StatusCode::BAD_REQUEST, "").into_response();
    }
    next.run(req).await
}

/// Жёсткий дедлайн на всё тело (а не на паузу между байтами): защита от slow-body/slowloris.
/// Заодно лимит размера до того, как тело попадёт в rmcp.
const BODY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

async fn buffer_body(State(st): State<CoreState>, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    match tokio::time::timeout(
        BODY_DEADLINE,
        axum::body::to_bytes(body, st.cfg.max_body_bytes),
    )
    .await
    {
        Ok(Ok(bytes)) => {
            next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
                .await
        }
        Ok(Err(_)) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            [(header::CONNECTION, "close")],
            "",
        )
            .into_response(),
        Err(_) => {
            tracing::warn!(target: "audit", "тело не пришло за {BODY_DEADLINE:?} — соединение закрыто");
            (
                StatusCode::REQUEST_TIMEOUT,
                [(header::CONNECTION, "close")],
                "",
            )
                .into_response()
        }
    }
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.remove(header::SERVER);
    r
}
