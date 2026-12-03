# agent-taskdeck

Безопасный удалённый MCP-сервер на Rust, через который Claude (в том числе в голосовом режиме) запускает Claude Code на сервере или ноутбуке и ведёт журнал задач: что запускали, с какой целью, чем закончилось, какие решения приняли и на какие грабли наступили.

> Статус: **этап 0** — ядро безопасности и инструмент `ping`. Журнал задач и раннер — следующие этапы.

## Как это устроено

```
Claude (голос / чат)  ──custom connector, OAuth──►  https://mcp.<домен>/mcp
                                                     taskdeck-server (axum + rmcp)
                                                       ├─ mcp-core: PRM, JWT/JWKS, allowlist sub, Host/Origin, лимиты, аудит
                                                       ├─ tasks:    задачи, запуски, решения, вопросы, грабли (SQLite)
                                                       └─ runner:   claude -p … stream-json, session_id, --resume
Rauthy (issuer) ◄── вход по passkey                  runner на ноутбуке подключается к серверу сам (исходящее соединение)
```

| Крейт | Назначение |
|---|---|
| `crates/mcp-core` | Переиспользуемое безопасное ядро удалённого MCP-сервера. Подключаешь свой `ServerHandler` — получаешь сервер, который можно выставлять в интернет. |
| `crates/tasks` | Доменная модель журнала задач. |
| `crates/runner` | Запуск и сопровождение сессий Claude Code. |
| `apps/server` | Бинарник `taskdeck-server`. |
| `security/` | Скрипт атак, e2e, контейнер-атакующий, модель угроз. |

## Что гарантирует mcp-core

- MCP-сервер — только **resource server** OAuth 2.1: токены выдаёт Rauthy, ядро их проверяет.
- `401` с `WWW-Authenticate: Bearer resource_metadata="…"` и Protected Resource Metadata (RFC 9728), `resource` = публичный URL.
- JWT: алгоритм из белого списка (HS* запрещены), ключ только по `kid` из JWKS issuer, проверка `iss`, `aud` (= URL MCP), `exp`, `nbf`.
- **Allowlist по `sub`**, fail-closed: пустой список — сервер не стартует. Чужой пользователь Rauthy получает 403.
- Токен в query — 400. Дубли `Host`/`Origin`/`Authorization` — 400.
- Проверка `Host` и `Origin` (защита от DNS rebinding), лимит тела, лимит частоты на IP, заголовки безопасности.
- Аудит каждого запроса в лог (`target: audit`), без токенов.

## Деплой

Пошагово: [deploy/DEPLOY.md](deploy/DEPLOY.md) (Docker, Caddy с IP-фильтром, Rauthy, проверки).

## Быстрый старт

```bash
cp .env.example .env    # заполни MCP_PUBLIC_URL, MCP_ISSUER, MCP_ALLOWED_SUBS
set -a; . ./.env; set +a
cargo run -p taskdeck-server
```

Сервер слушает `127.0.0.1:8080`. Наружу — через reverse proxy с TLS. В проде на `/mcp` пускать только исходящие IP Anthropic: `160.79.104.0/21` и `153.61.208.0/20` (см. `deploy/`); страница входа Rauthy должна быть доступна с твоего телефона.

В Rauthy: клиент для Claude с redirect `https://claude.ai/api/mcp/auth_callback` (и loopback `http://127.0.0.1/callback` для Claude Code), только PKCE S256, вход по passkey, регистрация пользователей выключена. Затем в Claude: **Customize → Connectors → Add custom connector** → `https://mcp.<домен>/mcp`.

## Проверка защиты

```bash
cargo test --workspace     # 18 тестов атак на ядро + снапшот инструментов
./security/e2e.sh          # скрипт атак против собранного сервера
```

Подробности — [security/README.md](security/README.md).

## План

| # | Этап | Готово, когда |
|---|---|---|
| 0 | Ядро + `ping` за Rauthy | В голосе «пингани сервер» — ответ; атаки — 0 FAIL |
| 1 | Журнал: `list_tasks`, `get_task`, `record_decision` | Решение из вечернего разговора видно утром |
| 2 | `start_run` / `run_status` / `stop_run` на VDS | Запуск голосом, статус по цели |
| 3 | Вопросы агентов + `answer_question` + `--resume` | Агент спросил — ответил голосом — продолжил ту же сессию |
| 4 | Раннер на ноутбуке (исходящее соединение) | Задачи с меткой `laptop` уходят на ноутбук |
| 5 | Загрузка задач из Jira | Задачи появляются без ручного ввода |
| 6 | Грабли: запись и курирование | Следующий запуск получает релевантные грабли |

## Лицензия

MIT
