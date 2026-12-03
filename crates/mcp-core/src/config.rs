//! Настройки ядра. Всё читается из переменных окружения, без значений «по умолчанию открыто».

use std::{net::SocketAddr, time::Duration};

use anyhow::{Context, bail};
use jsonwebtoken::Algorithm;
use url::Url;

/// Конфигурация безопасного MCP-сервера.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// Публичный URL MCP-эндпоинта ровно в том виде, в каком его вводят в Claude, например `https://mcp.example.com/mcp`.
    /// Это же значение — `resource` в Protected Resource Metadata и ожидаемый `aud` токена.
    pub public_url: Url,
    /// Issuer сервера авторизации (Rauthy), например `https://auth.example.com/auth/v1`.
    pub issuer: String,
    /// Явный адрес JWKS. Если не задан — берётся `jwks_uri` из метаданных issuer.
    pub jwks_url: Option<Url>,
    /// Допустимые значения `aud`. По умолчанию — только `public_url` (RFC 8707).
    /// Если Rauthy кладёт в `aud` client_id, добавь сюда client_id **отдельного** клиента, созданного только для этого MCP.
    pub accepted_audiences: Vec<String>,
    /// Разрешённые `sub`. Пустой список запрещён: сервер не стартует.
    pub allowed_subs: Vec<String>,
    /// Разрешённые алгоритмы подписи токенов.
    pub allowed_algs: Vec<Algorithm>,
    /// Разрешённые значения заголовка Origin. Пусто — любой присланный Origin отклоняется.
    pub allowed_origins: Vec<String>,
    /// Scopes, которые объявляются в PRM.
    pub scopes_supported: Vec<String>,
    /// Адрес, на котором слушать (за reverse proxy — 127.0.0.1).
    pub bind: SocketAddr,
    /// Запросов в минуту с одного IP.
    pub rate_per_minute: u32,
    /// Брать IP клиента из X-Forwarded-For (только если перед сервером твой reverse proxy).
    pub trust_forwarded_for: bool,
    /// Максимальный размер тела запроса.
    pub max_body_bytes: usize,
    /// Допуск по часам при проверке exp/nbf.
    pub leeway: Duration,
}

impl CoreConfig {
    /// Читает конфигурацию из окружения (`MCP_*`).
    pub fn from_env() -> anyhow::Result<Self> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let list = |k: &str| -> Vec<String> {
            get(k)
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };

        let public_url: Url = get("MCP_PUBLIC_URL")
            .context("MCP_PUBLIC_URL обязателен")?
            .parse()?;
        let issuer = get("MCP_ISSUER").context("MCP_ISSUER обязателен")?;
        let jwks_url = get("MCP_JWKS_URL").map(|v| v.parse()).transpose()?;
        let allowed_subs = list("MCP_ALLOWED_SUBS");
        let allowed_algs = {
            let raw = list("MCP_ALLOWED_ALGS");
            let raw = if raw.is_empty() {
                vec!["EdDSA".into(), "RS256".into(), "ES256".into()]
            } else {
                raw
            };
            raw.iter()
                .map(|a| {
                    a.parse::<Algorithm>()
                        .with_context(|| format!("алгоритм {a}"))
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let accepted_audiences = {
            let a = list("MCP_ACCEPTED_AUDIENCES");
            if a.is_empty() {
                vec![public_url.to_string()]
            } else {
                a
            }
        };
        let cfg = Self {
            accepted_audiences,
            public_url,
            issuer,
            jwks_url,
            allowed_subs,
            allowed_algs,
            allowed_origins: list("MCP_ALLOWED_ORIGINS"),
            scopes_supported: list("MCP_SCOPES"),
            bind: get("MCP_BIND")
                .unwrap_or_else(|| "127.0.0.1:8080".into())
                .parse()?,
            rate_per_minute: get("MCP_RATE_PER_MINUTE")
                .map(|v| v.parse())
                .transpose()?
                .unwrap_or(60),
            trust_forwarded_for: get("MCP_TRUST_FORWARDED_FOR")
                .is_some_and(|v| v == "true" || v == "1"),
            max_body_bytes: get("MCP_MAX_BODY_BYTES")
                .map(|v| v.parse())
                .transpose()?
                .unwrap_or(1024 * 1024),
            leeway: Duration::from_secs(30),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Fail-closed: отказываемся стартовать с небезопасной конфигурацией.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.allowed_subs.is_empty() {
            bail!("MCP_ALLOWED_SUBS пуст: сервер пустил бы любого пользователя issuer — отказ");
        }
        let local = matches!(self.public_url.host_str(), Some("localhost" | "127.0.0.1"));
        if self.public_url.scheme() != "https" && !local {
            bail!("MCP_PUBLIC_URL должен быть https (кроме localhost для разработки)");
        }
        if self
            .allowed_algs
            .iter()
            .any(|a| matches!(a, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512))
        {
            bail!("HS* алгоритмы запрещены: сервер проверяет только асимметричные подписи из JWKS");
        }
        Ok(())
    }

    /// Хост (и порт, если нестандартный) публичного URL — для проверки заголовка Host.
    pub fn public_authority(&self) -> String {
        let host = self.public_url.host_str().unwrap_or_default();
        match self.public_url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        }
    }

    /// URL документа Protected Resource Metadata (RFC 9728) для этого ресурса.
    pub fn resource_metadata_url(&self) -> String {
        let mut u = self.public_url.clone();
        let path = u.path().trim_end_matches('/').to_string();
        u.set_path(&format!("/.well-known/oauth-protected-resource{path}"));
        u.set_query(None);
        u.to_string()
    }
}
