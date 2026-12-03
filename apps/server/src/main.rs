//! MCP-сервер agent-taskdeck. Этап 0: один инструмент `ping` за авторизацией Rauthy.

use taskdeck_server::Taskdeck;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cfg = mcp_core::CoreConfig::from_env()?;
    mcp_core::serve(cfg, || Ok(Taskdeck::new())).await
}
