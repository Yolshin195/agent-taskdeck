//! Доменная модель журнала задач. Хранилище (sqlx + SQLite) — этап 1 плана.

use serde::{Deserialize, Serialize};

/// Задача (обычно из Jira).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: i64,
    pub jira_key: Option<String>,
    pub title: String,
    pub status: TaskStatus,
    pub next_step: Option<String>,
    pub preferred_machine: Machine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Todo,
    InProgress,
    Blocked,
    Review,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Machine {
    Any,
    Vds,
    Laptop,
}

/// Один запуск Claude Code по задаче. `claude_session_id` связывает задачу с чатами.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Run {
    pub id: i64,
    pub task_id: i64,
    /// Цель запуска одной фразой — формулируется до старта.
    pub goal: String,
    pub machine: Machine,
    pub claude_session_id: Option<String>,
    pub status: RunStatus,
    /// Что получилось относительно цели — пишет агент в конце.
    pub result_vs_goal: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Queued,
    Running,
    WaitingAnswer,
    Finished,
    Failed,
    Stopped,
}

/// Решение, принятое в разговоре.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub id: i64,
    pub task_id: i64,
    pub text: String,
}

/// «Грабли»: отдельная запись, только добавляется (подход ACE — без переписывания целиком).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lesson {
    pub id: i64,
    pub scope: String,
    pub text: String,
    pub evidence_run_id: Option<i64>,
    pub helpful: u32,
    pub harmful: u32,
}
