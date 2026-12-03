//! Инструменты agent-taskdeck.

use rmcp::{
    ServerHandler,
    handler::server::router::tool::ToolRouter,
    model::{ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};

#[derive(Clone)]
pub struct Taskdeck {
    tool_router: ToolRouter<Self>,
}

#[tool_router(router = tool_router)]
impl Taskdeck {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    /// Проверка связи: отвечает "pong" и время сервера.
    #[tool(
        description = "Проверка связи с сервером agent-taskdeck. Возвращает pong и время сервера (UTC, секунды Unix)."
    )]
    async fn ping(&self) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        format!("pong, server_time={now}")
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Taskdeck {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

impl Default for Taskdeck {
    fn default() -> Self {
        Self::new()
    }
}

/// Все инструменты сервера — для снапшот-теста (защита от незаметно добавленных/изменённых инструментов).
pub fn tool_list() -> Vec<rmcp::model::Tool> {
    Taskdeck::new().tool_router.list_all()
}
