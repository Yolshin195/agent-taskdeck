# Проверка защиты

| Что | Как запустить |
|---|---|
| Юнит/интеграционные атаки на ядро (подделка JWT, чужой `aud`/`iss`/`sub`, просрочка, Host/Origin, дубли заголовков, токен в query, лимиты) | `cargo test -p mcp-core` |
| Сквозная проверка собранного сервера скриптом атак (без Rauthy, тестовый JWKS) | `./security/e2e.sh` |
| Полная проверка стенда с Rauthy (TLS, порты, метаданные, authorize, token, DCR, боты-сканеры) | `python3 -I security/mcp_attack_check.py --config config.json [--interactive]` |
| То же из контейнера-атакующего | `docker compose -f security/docker-compose.attack.yml run --rm attacker` |
| Прод снаружи: `/mcp` открыт только IP Anthropic | конфиг с `"profile": "external", "expect_ip_allowlist": true`, запуск с чужого IP |

Токены передаются только через переменные окружения (`MCP_VALID_TOKEN`, `MCP_OTHER_USER_TOKEN`, `MCP_OTHER_AUD_TOKEN`, `MCP_EXPIRED_TOKEN`) и на диск не пишутся.
Скрипт запускай только против своих серверов. Коды выхода: 0 — нет FAIL, 1 — есть FAIL.

## Модель угроз (кратко)

- **Боты-сканеры:** порты, `/.env`, `/.git`, админки, мусор на `/mcp` → закрытые порты, IP-allowlist, 401, rate limit.
- **Атаки на OAuth:** чужой redirect_uri, неизвестный client_id, понижение PKCE, повтор кода, открытая DCR → строгий Rauthy + allowlist `sub` в ядре.
- **Подделка токенов:** `alg=none`, HS256 на публичном ключе, `kid`/`jku`, правка payload → только асимметричные алгоритмы, ключ только по `kid` из JWKS issuer.
- **Браузер:** DNS rebinding, чужой Origin, дубли Host → проверка Host/Origin rmcp + строгая проверка заголовков в ядре.
- **DoS:** большие тела, глубокая вложенность, батчи, флуд → лимиты тела и частоты.

Основано на: arXiv 2605.22333 (таксономия F1–F9 дыр OAuth в MCP), arXiv 2608.00150, CVE-2026-42559 (rmcp DNS rebinding), MCP Security Best Practices 2026-07-28, требования Claude к коннекторам.

## Найдено при разработке

- rmcp 3.12 проверяет только **первый** заголовок `Host`. Запрос с двумя `Host` (правильный + поддельный) проходил его проверку. Ядро теперь отклоняет дубли `Host`/`Origin`/`Authorization` с 400 (RFC 9112 §3.2). Тест: `b11_duplicate_host_rejected`.
- tower-http `RequestBodyTimeout` сбрасывается на каждом новом фрейме: тело, которое «капает» по байту, держало соединение 40+ с. Ядро теперь даёт телу жёсткий дедлайн 10 с (`buffer_body`), тело читается только после проверки токена. Проверка: `C05` в скрипте.

## Покрытые свежие уязвимости (обзор на 03.12.2026)

| Уязвимость | Где | Наша проверка |
|---|---|---|
| CVE-2026-25537 — путаница типов в `exp`/`nbf` | jsonwebtoken < 10.3 | `jwt_claim_type_confusion_rejected` |
| CVE-2026-111771, CVE-2026-115413 — не проверялся `aud` | TS SDK, AWS API MCP | `b14_b15_…`, B15 в скрипте |
| CVE-2026-111770 — ответы уходили другому клиенту | TS SDK | `concurrent_requests_get_their_own_responses` |
| CVE-2026-63128 — утечка таблицы сессий, DoS | rmcp < 2.0 | `initialize_flood_does_not_break_server` |
| CVE-2026-138026, CVE-2026-123811 — инструменты без авторизации | разные MCP | B01–B04, C05 |
| CVE-2026-54140 — отравление описаний инструментов | OpenHuman | снапшот `tools.snapshot.json` |
| Класс CVE-2026-32011 — slow-body DoS до авторизации | OpenClaw | C05 |
| Гигантский JWT (класс GHSA-pq5p-34cr-23v9) | authlib | `huge_token_rejected_fast` |
