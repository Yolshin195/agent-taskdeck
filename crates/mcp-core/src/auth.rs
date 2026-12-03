//! Проверка bearer-токенов: MCP-сервер — только OAuth 2.1 resource server.
//!
//! Что проверяется (и почему):
//! - схема `Bearer` и только заголовок — токен в query отклоняется (MCP spec запрещает);
//! - `alg` из белого списка и совпадает с типом ключа из JWKS — защита от `alg=none` и путаницы алгоритмов;
//! - ключ берётся только по `kid` из JWKS issuer; `jku`/`x5u`/`jwk` из заголовка игнорируются;
//! - `iss`, `aud` (= публичный URL MCP, RFC 8707), `exp`, `nbf`;
//! - `sub` из allowlist — даже валидный токен чужого пользователя issuer получает 403.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::config::CoreConfig;

/// Утверждения из проверенного токена. Кладутся в extensions запроса.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    pub exp: u64,
}

/// Почему токен отклонён. Наружу уходит только код, детали — в лог.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("нет токена")]
    Missing,
    #[error("токен в query-строке запрещён")]
    TokenInQuery,
    #[error("неверный формат токена")]
    Malformed,
    #[error("алгоритм {0:?} не разрешён")]
    AlgNotAllowed(Algorithm),
    #[error("неизвестный kid")]
    UnknownKid,
    #[error("тип ключа не совпадает с alg")]
    KeyAlgMismatch,
    #[error("подпись или утверждения не прошли проверку: {0}")]
    Invalid(String),
    #[error("пользователь {0} не в allowlist")]
    Forbidden(String),
    #[error("JWKS недоступен: {0}")]
    Jwks(String),
}

impl AuthError {
    /// 403 только для «токен валиден, но пользователь чужой». Всё остальное — 401.
    pub fn is_forbidden(&self) -> bool {
        matches!(self, AuthError::Forbidden(_))
    }
}

struct Cache {
    set: JwkSet,
    fetched: Instant,
}

/// Проверяльщик токенов с кешем JWKS.
#[derive(Clone)]
pub struct Verifier {
    cfg: Arc<CoreConfig>,
    http: reqwest::Client,
    cache: Arc<RwLock<Option<Cache>>>,
}

const JWKS_TTL: Duration = Duration::from_secs(600);
/// Не чаще раза в минуту перезапрашиваем JWKS из-за неизвестного kid — иначе бот с мусорными kid
/// превращает нас в генератор нагрузки на Rauthy.
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(60);

impl Verifier {
    pub fn new(cfg: Arc<CoreConfig>) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            cfg,
            http,
            cache: Arc::new(RwLock::new(None)),
        })
    }

    /// Для тестов и статической конфигурации: заранее положить JWKS.
    pub async fn with_static_jwks(self, set: JwkSet) -> Self {
        *self.cache.write().await = Some(Cache {
            set,
            fetched: Instant::now(),
        });
        self
    }

    async fn jwks_url(&self) -> Result<String, AuthError> {
        if let Some(u) = &self.cfg.jwks_url {
            return Ok(u.to_string());
        }
        let meta_url = format!(
            "{}/.well-known/openid-configuration",
            self.cfg.issuer.trim_end_matches('/')
        );
        #[derive(Deserialize)]
        struct Meta {
            issuer: String,
            jwks_uri: String,
        }
        let meta: Meta = self
            .http
            .get(&meta_url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| AuthError::Jwks(e.to_string()))?
            .json()
            .await
            .map_err(|e| AuthError::Jwks(e.to_string()))?;
        if meta.issuer.trim_end_matches('/') != self.cfg.issuer.trim_end_matches('/') {
            return Err(AuthError::Jwks(
                "issuer в метаданных не совпадает с MCP_ISSUER".into(),
            ));
        }
        if !meta.jwks_uri.starts_with("https://") && !meta.jwks_uri.starts_with("http://127.0.0.1")
        {
            return Err(AuthError::Jwks("jwks_uri не https".into()));
        }
        Ok(meta.jwks_uri)
    }

    async fn refresh(&self, force: bool) -> Result<(), AuthError> {
        {
            let c = self.cache.read().await;
            if let Some(c) = c.as_ref() {
                let age = c.fetched.elapsed();
                if (!force && age < JWKS_TTL) || (force && age < JWKS_MIN_REFRESH) {
                    return Ok(());
                }
            }
        }
        let url = self.jwks_url().await?;
        let set: JwkSet = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| AuthError::Jwks(e.to_string()))?
            .json()
            .await
            .map_err(|e| AuthError::Jwks(e.to_string()))?;
        *self.cache.write().await = Some(Cache {
            set,
            fetched: Instant::now(),
        });
        Ok(())
    }

    async fn key_for(&self, kid: &str) -> Result<jsonwebtoken::jwk::Jwk, AuthError> {
        self.refresh(false).await?;
        if let Some(k) = self
            .cache
            .read()
            .await
            .as_ref()
            .and_then(|c| c.set.find(kid).cloned())
        {
            return Ok(k);
        }
        self.refresh(true).await?;
        self.cache
            .read()
            .await
            .as_ref()
            .and_then(|c| c.set.find(kid).cloned())
            .ok_or(AuthError::UnknownKid)
    }

    /// Полная проверка значения заголовка Authorization.
    pub async fn verify_header(&self, authorization: Option<&str>) -> Result<Claims, AuthError> {
        let raw = authorization.ok_or(AuthError::Missing)?;
        let (scheme, token) = raw.split_once(' ').ok_or(AuthError::Malformed)?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(AuthError::Malformed);
        }
        let token = token.trim();
        if token.is_empty() || token.len() > 8192 || token.split('.').count() != 3 {
            return Err(AuthError::Malformed);
        }
        self.verify_token(token).await
    }

    pub async fn verify_token(&self, token: &str) -> Result<Claims, AuthError> {
        let header = decode_header(token).map_err(|_| AuthError::Malformed)?;
        if !self.cfg.allowed_algs.contains(&header.alg) {
            return Err(AuthError::AlgNotAllowed(header.alg));
        }
        let kid = header.kid.as_deref().ok_or(AuthError::UnknownKid)?;
        let jwk = self.key_for(kid).await?;
        if let Some(key_alg) = jwk.common.key_algorithm
            && format!("{key_alg:?}") != format!("{:?}", header.alg)
        {
            return Err(AuthError::KeyAlgMismatch);
        }
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| AuthError::KeyAlgMismatch)?;

        let mut v = Validation::new(header.alg);
        v.algorithms = vec![header.alg];
        v.set_issuer(&[self.cfg.issuer.as_str()]);
        v.set_audience(&self.cfg.accepted_audiences);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        v.leeway = self.cfg.leeway.as_secs();
        v.validate_nbf = true;

        let data =
            decode::<Claims>(token, &key, &v).map_err(|e| AuthError::Invalid(e.to_string()))?;
        let claims = data.claims;
        if !self.cfg.allowed_subs.iter().any(|s| s == &claims.sub) {
            return Err(AuthError::Forbidden(claims.sub));
        }
        Ok(claims)
    }
}

/// Простейший лимит частоты на IP: окно в минуту. Хватает против ботов; при росте заменить на governor.
#[derive(Clone, Default)]
pub struct RateLimiter {
    inner: Arc<tokio::sync::Mutex<HashMap<std::net::IpAddr, (Instant, u32)>>>,
}

impl RateLimiter {
    pub async fn allow(&self, ip: std::net::IpAddr, per_minute: u32) -> bool {
        let mut m = self.inner.lock().await;
        if m.len() > 50_000 {
            m.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(60));
        }
        let e = m.entry(ip).or_insert((Instant::now(), 0));
        if e.0.elapsed() >= Duration::from_secs(60) {
            *e = (Instant::now(), 0);
        }
        e.1 += 1;
        e.1 <= per_minute
    }
}
