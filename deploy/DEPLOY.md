# Деплой на VDS (этап 0: ping за Rauthy)

Цель: в голосовом режиме сказать «пингани сервер» и услышать pong. Скрипт атак снаружи — 0 FAIL.

## 1. Rauthy (обнови до ≥ 0.37.2 — в ней закрыт DoS без авторизации)

1. Создай клиента для Claude:
   - redirect URI: `https://claude.ai/api/mcp/auth_callback` (и `http://127.0.0.1/callback` — для Claude Code);
   - публичный клиент (без секрета), только `authorization_code` + `refresh_token`, PKCE только `S256`;
   - access token в формате JWT, `aud` = `https://mcp.<домен>/mcp` если Rauthy кладёт в `aud` client_id, добавь его в `MCP_ACCEPTED_AUDIENCES` — клиент должен быть отдельным, только для этого MCP.
2. Вход только по passkey; самостоятельная регистрация пользователей выключена.
3. Узнай свой `sub`: войди и посмотри id пользователя в админке Rauthy.

## 2. DNS и TLS

`mcp.<домен>` → IP VDS. Caddy сам получит сертификат.

## 3. Сервер

```bash
git clone https://github.com/Yolshin195/agent-taskdeck && cd agent-taskdeck/deploy
cp ../.env.example .env
# MCP_PUBLIC_URL=https://mcp.<домен>/mcp
# MCP_ISSUER=https://<rauthy>/auth/v1
# MCP_ALLOWED_SUBS=<твой sub>
# MCP_TRUST_FORWARDED_FOR=true   (Caddy стоит перед сервером)
docker compose up -d --build
docker compose logs -f taskdeck      # «mcp-core слушает»
```

## 4. Reverse proxy

Возьми `deploy/Caddyfile` (или повтори правило в своём прокси): `/mcp` только для `160.79.104.0/21` и `153.61.208.0/20`, всё остальное 404. Порты 8080, БД, Orca, админка Rauthy — только `127.0.0.1` или WireGuard.

## 5. Проверки до подключения Claude

```bash
# с сервера: без токена → 401 и resource_metadata
curl -si -X POST http://127.0.0.1:8080/mcp -H 'Host: mcp.<домен>' -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -d '{}' | head -5
# снаружи (с телефона-хотспота / другого VPS): /mcp закрыт, метаданные открыты
curl -si https://mcp.<домен>/mcp | head -1                                      # 404
curl -s  https://mcp.<домен>/.well-known/oauth-protected-resource/mcp           # resource = твой URL
```

Скрипт атак снаружи — `security/config.example.json` → `config.json` с `"profile": "external", "expect_ip_allowlist": true`:

```bash
python3 -I security/mcp_attack_check.py --config config.json --only A,X,D,E,F,G,H
```

Группы B/C (с токеном) — на тестовом стенде без IP-фильтра или через временное правило для своего IP.

## 6. Подключение в Claude

Customize → Connectors → Add custom connector → `https://mcp.<домен>/mcp` → вход в Rauthy по passkey.
Для `ping` поставь «Always allow». Затем голосовой режим: «пингани сервер».

## Если не подключается

| Симптом | Где смотреть |
|---|---|
| Claude не видит сервер вообще | Caddy пускает оба диапазона Anthropic? `docker compose logs taskdeck` — есть ли запросы |
| Вход прошёл, но 401 (`aud`) | расшифруй токен (jwt.io не используй — `cut -d. -f2 \| base64 -d`), добавь его `aud` в `MCP_ACCEPTED_AUDIENCES`, если это client_id клиента для MCP |
| Вход прошёл, но 401 | `target: audit` в логах: причина — `aud`, `iss` или `alg` |
| 403 | твой `sub` не совпадает с `MCP_ALLOWED_SUBS` |
| Ошибка Host | `MCP_PUBLIC_URL` должен совпадать с доменом, который пробрасывает прокси |
