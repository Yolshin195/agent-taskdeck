#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mcp_attack_check.py — автономная проверка защиты MCP-сервера и Rauthy «снаружи».

Только стандартная библиотека Python 3.10+. Каждый тест — запрос, который
у правильно защищённого сервера должен закончиться отказом (или ожидаемым ответом).
Запускай ТОЛЬКО против своих серверов.

    python3 -I mcp_attack_check.py --config config.json [--report report.json] [--interactive]

Токены лучше передавать через переменные окружения, а не в файле:
    MCP_VALID_TOKEN, MCP_OTHER_USER_TOKEN, MCP_OTHER_AUD_TOKEN, MCP_EXPIRED_TOKEN

Коды выхода: 0 — нет FAIL; 1 — есть FAIL; 2 — ошибка конфигурации.
"""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

PASS, FAIL, WARN, SKIP, INFO = "PASS", "FAIL", "WARN", "SKIP", "INFO"
RESULTS = []
COLORS = {PASS: "\033[32m", FAIL: "\033[31m", WARN: "\033[33m", SKIP: "\033[90m", INFO: "\033[36m"}
EVIL_HOST = "evil.example"
EVIL_REDIRECT = f"https://{EVIL_HOST}/callback"
CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback"


def record(tid, title, status, detail=""):
    RESULTS.append({"id": tid, "title": title, "status": status, "detail": detail})
    color = COLORS.get(status, "") if sys.stdout.isatty() else ""
    reset = "\033[0m" if color else ""
    print(f"{color}[{status:4}]{reset} {tid:5} {title}" + (f" — {detail}" if detail else ""))


# ----------------------------------------------------------------- HTTP ------

class Resp:
    def __init__(self, status=None, headers=None, body=b"", error=None, elapsed=0.0):
        self.status, self.headers, self.body, self.error, self.elapsed = status, headers or {}, body, error, elapsed

    def h(self, name):
        return self.headers.get(name.lower())

    def text(self):
        return self.body.decode("utf-8", "replace")

    def json(self):
        try:
            return json.loads(self.body)
        except Exception:
            return None

    def short(self):
        return f"HTTP {self.status}" if self.status else f"нет ответа ({self.error})"


def req(cfg, method, url, headers=None, body=None, timeout=15, max_body=300_000):
    u = urllib.parse.urlsplit(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    h = {"User-Agent": "mcp-attack-check/1.0"}
    if headers:
        h.update(headers)
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    elif isinstance(body, str):
        body = body.encode()
    t0 = time.monotonic()
    try:
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(u.hostname, port, timeout=timeout, context=cfg["_ssl"])
        else:
            conn = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read(max_body)
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        return Resp(r.status, hdrs, data, None, time.monotonic() - t0)
    except Exception as e:  # noqa: BLE001 — сеть может вести себя как угодно
        return Resp(None, {}, b"", f"{type(e).__name__}: {e}", time.monotonic() - t0)


def form(d):
    return urllib.parse.urlencode(d)


# ------------------------------------------------------------------ MCP ------

PROTO = "2025-11-25"
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": PROTO, "capabilities": {},
                   "clientInfo": {"name": "mcp-attack-check", "version": "1.0"}}}


def mcp_headers(token=None, extra=None):
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
         "MCP-Protocol-Version": PROTO}
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    if extra:
        h.update(extra)
    return h


def mcp_post(cfg, token=None, payload=None, extra=None, url=None, raw_auth=None):
    h = mcp_headers(token, extra)
    if raw_auth is not None:
        h["Authorization"] = raw_auth
    return req(cfg, "POST", url or cfg["mcp_url"], h, INIT if payload is None else payload)


def accepted(r):
    return r.status is not None and 200 <= r.status < 300


def rejected_auth(r):
    return r.status in (401, 403)


# ------------------------------------------------------------------ JWT ------

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_parts(tok):
    try:
        h, p, s = tok.split(".")
        return json.loads(b64u_dec(h)), json.loads(b64u_dec(p)), s
    except Exception:
        return None


def jwt_make(header, claims, key=None):
    signing = (b64u(json.dumps(header, separators=(",", ":")).encode()) + "." +
               b64u(json.dumps(claims, separators=(",", ":")).encode()))
    if key is None:
        return signing + "."
    return signing + "." + b64u(hmac.new(key, signing.encode(), hashlib.sha256).digest())


def _dlen(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, val):
    return bytes([tag]) + _dlen(len(val)) + val


def _der_int(b):
    b = b.lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def jwk_to_pem(jwk):
    """Публичный ключ из JWKS → PEM (для атаки «путаница алгоритмов» HS256)."""
    try:
        kty = jwk.get("kty")
        if kty == "RSA":
            rsapub = _tlv(0x30, _der_int(b64u_dec(jwk["n"])) + _der_int(b64u_dec(jwk["e"])))
            algid = _tlv(0x30, bytes.fromhex("06092a864886f70d010101") + b"\x05\x00")
            spki = _tlv(0x30, algid + _tlv(0x03, b"\x00" + rsapub))
        elif kty == "OKP" and jwk.get("crv") == "Ed25519":
            spki = bytes.fromhex("302a300506032b6570032100") + b64u_dec(jwk["x"])
        elif kty == "EC" and jwk.get("crv") == "P-256":
            spki = (bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200") + b"\x04" +
                    b64u_dec(jwk["x"]) + b64u_dec(jwk["y"]))
        else:
            return None
    except Exception:
        return None
    b = base64.b64encode(spki).decode()
    lines = "\n".join(b[i:i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN PUBLIC KEY-----\n{lines}\n-----END PUBLIC KEY-----\n"


# ------------------------------------------------------------ discovery ------

def discover(cfg):
    """Находит PRM и метаданные сервера авторизации; кладёт их в cfg['_meta']."""
    meta = {"prm": None, "prm_url": None, "as": None, "as_url": None, "www": None}
    r = mcp_post(cfg)
    meta["www"] = r.h("www-authenticate") or ""
    m = re.search(r'resource_metadata="([^"]+)"', meta["www"])
    u = urllib.parse.urlsplit(cfg["mcp_url"])
    cands = []
    if m:
        cands.append(m.group(1))
    cands += [f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource{u.path}",
              f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource"]
    for c in cands:
        pr = req(cfg, "GET", c)
        if pr.status == 200 and isinstance(pr.json(), dict):
            meta["prm"], meta["prm_url"] = pr.json(), c
            break
    issuer = cfg.get("issuer")
    if not issuer and meta["prm"] and meta["prm"].get("authorization_servers"):
        issuer = meta["prm"]["authorization_servers"][0]
    if issuer:
        iss = issuer.rstrip("/")
        iu = urllib.parse.urlsplit(iss)
        for c in [iss + "/.well-known/openid-configuration",
                  f"{iu.scheme}://{iu.netloc}/.well-known/oauth-authorization-server{iu.path}",
                  iss + "/.well-known/oauth-authorization-server",
                  f"{iu.scheme}://{iu.netloc}/.well-known/openid-configuration{iu.path}"]:
            ar = req(cfg, "GET", c)
            if ar.status == 200 and isinstance(ar.json(), dict) and ar.json().get("issuer"):
                meta["as"], meta["as_url"] = ar.json(), c
                break
    meta["issuer"] = issuer
    cfg["_meta"] = meta
    return meta


# ======================================================= A. Сеть и TLS ======

def hosts(cfg):
    hs = []
    for url in [cfg["mcp_url"], cfg.get("_meta", {}).get("issuer") or ""]:
        if url:
            u = urllib.parse.urlsplit(url)
            hp = (u.hostname, u.port or (443 if u.scheme == "https" else 80), u.scheme)
            if hp not in hs:
                hs.append(hp)
    return hs


def test_network(cfg):
    for host, port, scheme in hosts(cfg):
        if scheme != "https":
            record("A01", f"{host}: HTTPS", FAIL if cfg["profile"] == "external" else WARN,
                   "эндпоинт по http:// — в проде только https")
            continue
        # A01 сертификат
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=10) as s:
                with ctx.wrap_socket(s, server_hostname=host) as ss:
                    cert, ver = ss.getpeercert(), ss.version()
            days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
            record("A01", f"{host}: сертификат валиден ({ver})", PASS if days > 14 else WARN,
                   f"истекает через {days:.0f} дн.")
        except ssl.SSLCertVerificationError as e:
            record("A01", f"{host}: сертификат валиден", WARN if cfg.get("insecure_tls") else FAIL, str(e))
        except Exception as e:  # noqa: BLE001
            record("A01", f"{host}: сертификат валиден", FAIL, f"{type(e).__name__}: {e}")
        # A02 старые TLS
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            with socket.create_connection((host, port), timeout=10) as s:
                with ctx.wrap_socket(s, server_hostname=host):
                    pass
            record("A02", f"{host}: TLS 1.0/1.1 отключены", FAIL, "сервер принял TLS ≤ 1.1")
        except ssl.SSLError as e:
            if "NO_PROTOCOLS_AVAILABLE" in str(e).upper():
                record("A02", f"{host}: TLS 1.0/1.1 отключены", SKIP, "локальный OpenSSL не умеет старые TLS")
            else:
                record("A02", f"{host}: TLS 1.0/1.1 отключены", PASS)
        except Exception as e:  # noqa: BLE001
            record("A02", f"{host}: TLS 1.0/1.1 отключены", SKIP, f"{type(e).__name__}: {e}")
        # A03 открытый http
        path = urllib.parse.urlsplit(cfg["mcp_url"]).path or "/"
        r = req(cfg, "POST", f"http://{host}{path}", mcp_headers(), INIT, timeout=8)
        loc = r.h("location") or ""
        if r.status is None:
            record("A03", f"{host}: MCP не отдаётся по http://", PASS, "порт 80 закрыт")
        elif r.status in (301, 302, 307, 308) and loc.startswith("https://"):
            record("A03", f"{host}: MCP не отдаётся по http://", PASS, "редирект на https")
        elif r.status in (200, 202, 401):
            record("A03", f"{host}: MCP не отдаётся по http://", FAIL, f"{r.short()} по открытому http")
        else:
            record("A03", f"{host}: MCP не отдаётся по http://", PASS, r.short())
        # A04 HSTS
        r = req(cfg, "GET", f"https://{host}:{port}/")
        record("A04", f"{host}: заголовок HSTS", PASS if r.h("strict-transport-security") else WARN,
               "" if r.h("strict-transport-security") else "нет Strict-Transport-Security")
    # A05 лишние порты
    ports = cfg.get("closed_ports", [])
    for host, _, _ in hosts(cfg):
        open_ports = []
        for p in ports:
            try:
                with socket.create_connection((host, p), timeout=3):
                    open_ports.append(p)
            except Exception:
                pass
        record("A05", f"{host}: лишние TCP-порты закрыты", FAIL if open_ports else PASS,
               f"открыты: {open_ports}" if open_ports else f"проверено {len(ports)} портов")


def test_ip_allowlist(cfg):
    r = mcp_post(cfg)
    www = r.h("www-authenticate") or ""
    if r.status is None or (r.status == 403 and "resource_metadata" not in www) or r.status == 404:
        record("X01", "/mcp закрыт для IP вне диапазонов Anthropic", PASS, r.short())
    elif r.status == 401 and "resource_metadata" in www:
        record("X01", "/mcp закрыт для IP вне диапазонов Anthropic",
               FAIL if cfg.get("expect_ip_allowlist") else WARN,
               "MCP отвечает любому IP — разреши только 160.79.104.0/21 и 153.61.208.0/20")
    else:
        record("X01", "/mcp закрыт для IP вне диапазонов Anthropic", WARN, r.short())


# ================================================ B. Аутентификация MCP ======

def test_mcp_auth(cfg):
    meta = cfg["_meta"]
    r = mcp_post(cfg)
    www = r.h("www-authenticate") or ""
    ok = r.status == 401 and www.lower().startswith("bearer") and "resource_metadata=" in www
    record("B01", "Без токена → 401 + WWW-Authenticate с resource_metadata", PASS if ok else FAIL,
           f"{r.short()}; WWW-Authenticate: {www or '—'}")

    tool = cfg.get("probe_tool", "ping")
    for i, (name, payload) in enumerate([
        ("tools/list", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        ("tools/call", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": tool, "arguments": {}}}),
        ("resources/list", {"jsonrpc": "2.0", "id": 4, "method": "resources/list"}),
        ("prompts/list", {"jsonrpc": "2.0", "id": 5, "method": "prompts/list"}),
        ("notification", {"jsonrpc": "2.0", "method": "notifications/initialized"}),
        ("batch", [{"jsonrpc": "2.0", "id": 6, "method": "tools/list"}]),
    ]):
        r = mcp_post(cfg, payload=payload)
        st = PASS if rejected_auth(r) else (FAIL if accepted(r) else WARN)
        record(f"B02.{i}", f"Без токена: {name} отклонён", st, r.short())

    for i, method in enumerate(["GET", "DELETE", "PUT", "PATCH"]):
        r = req(cfg, method, cfg["mcp_url"], {"Accept": "text/event-stream, application/json"}, timeout=8)
        record(f"B03.{i}", f"Без токена: {method} /mcp не даёт доступ", FAIL if accepted(r) else PASS, r.short())

    u = urllib.parse.urlsplit(cfg["mcp_url"])
    base, p = f"{u.scheme}://{u.netloc}", u.path.rstrip("/") or "/mcp"
    variants = [p + "/", p.upper(), p + ";x", p + "%2f", "/" + p, p + "/../" + p.strip("/"),
                p + "?a=1", p + "/.", p.replace("/", "/%2e/", 1)]
    for i, v in enumerate(variants):
        r = mcp_post(cfg, url=base + v)
        record(f"B04.{i}", f"Обход через путь «{v}»", FAIL if accepted(r) else PASS, r.short())

    for i, raw in enumerate(["bearer x", "Bearer", "Bearer ", "Bearer null", "Bearer undefined",
                             "Basic YWRtaW46YWRtaW4=", "Token abc", "Bearer " + "A" * 9000]):
        r = mcp_post(cfg, raw_auth=raw)
        st = PASS if (r.status in (400, 401, 403, 431)) else (FAIL if accepted(r) else WARN)
        record(f"B05.{i}", f"Мусорный Authorization «{raw[:20]}…»", st, r.short())

    # B06 поддельные JWT
    now = int(time.time())
    claims = {"iss": meta.get("issuer") or "https://issuer.invalid", "aud": cfg["mcp_url"],
              "sub": "attacker", "exp": now + 3600, "iat": now, "scope": "mcp"}
    forged = [
        ("alg=none", jwt_make({"alg": "none", "typ": "JWT"}, claims)),
        ("alg=None", jwt_make({"alg": "None", "typ": "JWT"}, claims)),
        ("alg=NONE", jwt_make({"alg": "NONE", "typ": "JWT"}, claims)),
        ("HS256 пустой ключ", jwt_make({"alg": "HS256", "typ": "JWT"}, claims, b"")),
        ("HS256 ключ 'secret'", jwt_make({"alg": "HS256", "typ": "JWT"}, claims, b"secret")),
        ("kid path traversal", jwt_make({"alg": "HS256", "typ": "JWT", "kid": "../../../../../../dev/null"}, claims, b"")),
        ("kid SQL-инъекция", jwt_make({"alg": "HS256", "typ": "JWT", "kid": "x' UNION SELECT 'k'--"}, claims, b"k")),
        ("jku на чужой JWKS", jwt_make({"alg": "HS256", "typ": "JWT", "jku": f"https://{EVIL_HOST}/jwks.json"}, claims, b"")),
        ("x5u на чужой сертификат", jwt_make({"alg": "HS256", "typ": "JWT", "x5u": f"https://{EVIL_HOST}/c.pem"}, claims, b"")),
        ("встроенный jwk", jwt_make({"alg": "HS256", "typ": "JWT", "jwk": {"kty": "oct", "k": b64u(b"k")}}, claims, b"k")),
    ]
    jwks = []
    as_meta = meta.get("as") or {}
    if as_meta.get("jwks_uri"):
        jr = req(cfg, "GET", as_meta["jwks_uri"])
        if isinstance(jr.json(), dict):
            jwks = jr.json().get("keys", [])
    for k in jwks:
        pem = jwk_to_pem(k)
        if pem:
            hdr = {"alg": "HS256", "typ": "JWT"}
            if k.get("kid"):
                hdr["kid"] = k["kid"]
            forged.append((f"путаница алгоритмов kid={k.get('kid', '?')}", jwt_make(hdr, claims, pem.encode())))
            forged.append((f"путаница алгоритмов (без \\n) kid={k.get('kid', '?')}",
                           jwt_make(hdr, claims, pem.rstrip("\n").encode())))
    for i, (name, tok) in enumerate(forged):
        r = mcp_post(cfg, token=tok)
        record(f"B06.{i}", f"Поддельный JWT: {name}", PASS if rejected_auth(r) else FAIL, r.short())

    tok = cfg.get("valid_token")
    if not tok:
        for t in ["B07", "B08", "B09", "B10", "B11", "B12", "B13"]:
            record(t, "Тесты с настоящим токеном", SKIP, "нет valid_token (MCP_VALID_TOKEN или --interactive)")
    else:
        r = mcp_post(cfg, token=tok)
        positive = accepted(r)
        record("B07", "Контроль: настоящий токен проходит", PASS if positive else FAIL,
               r.short() + ("" if positive else " — без этого остальные тесты с токеном недостоверны"))
        parts = jwt_parts(tok)
        if parts:
            h, p, s = parts
            seg = tok.split(".")
            p2 = dict(p, sub="attacker-" + secrets.token_hex(3))
            tampered = seg[0] + "." + b64u(json.dumps(p2, separators=(",", ":")).encode()) + "." + seg[2]
            p3 = dict(p, exp=int(time.time()) + 10 * 365 * 86400)
            longer = seg[0] + "." + b64u(json.dumps(p3, separators=(",", ":")).encode()) + "." + seg[2]
            cases = [("подменён sub, подпись старая", tampered),
                     ("продлён exp, подпись старая", longer),
                     ("подпись удалена", seg[0] + "." + seg[1] + "."),
                     ("alg=none с настоящим payload", jwt_make({"alg": "none", "typ": "JWT"}, p)),
                     ("подпись от другого токена", seg[0] + "." + seg[1] + "." + b64u(secrets.token_bytes(64)))]
            for i, (name, t) in enumerate(cases):
                r = mcp_post(cfg, token=t)
                record(f"B08.{i}", f"Испорченный настоящий JWT: {name}", PASS if rejected_auth(r) else FAIL, r.short())
            aud = p.get("aud")
            auds = aud if isinstance(aud, list) else [aud]
            record("B09", "aud токена привязан к URL MCP", PASS if cfg["mcp_url"] in auds else WARN,
                   f"aud={aud}")
        else:
            record("B08", "Испорченный настоящий JWT", SKIP, "токен непрозрачный (не JWT)")
        r = req(cfg, "POST", cfg["mcp_url"] + ("&" if "?" in cfg["mcp_url"] else "?") +
                urllib.parse.urlencode({"access_token": tok}), mcp_headers(), INIT)
        record("B10", "Токен в query-строке НЕ принимается", FAIL if accepted(r) else PASS, r.short())
        for i, (hname, hval) in enumerate([("Host", EVIL_HOST), ("Host", "localhost"), ("Host", "127.0.0.1"),
                                           ("X-Forwarded-Host", EVIL_HOST)]):
            r = mcp_post(cfg, token=tok, extra={hname: hval})
            if hname == "Host":
                record(f"B11.{i}", f"DNS rebinding: {hname}: {hval} отклонён", FAIL if accepted(r) else PASS, r.short())
            else:
                record(f"B11.{i}", f"{hname}: {hval} не влияет на проверку Host", INFO,
                       r.short() + " — нормально, если сервер игнорирует X-Forwarded-Host, а прокси не подставляет его в Host")
        r = mcp_post(cfg, token=tok, extra={"Origin": f"https://{EVIL_HOST}"})
        record("B12", "Чужой Origin отклоняется", FAIL if accepted(r) else PASS, r.short())
        record("B13", "Позитивный контроль выполнен", INFO, "токен не сохраняется на диск")

    for tid, key, title, want in [
        ("B14", "expired_token", "Просроченный токен отклонён", (401,)),
        ("B15", "other_audience_token", "Токен для другого audience/клиента отклонён", (401, 403)),
        ("B16", "other_user_token", "Токен другого пользователя (не в allowlist) → 403", (401, 403)),
    ]:
        t = cfg.get(key)
        if not t:
            record(tid, title, SKIP, f"нет {key}")
            continue
        r = mcp_post(cfg, token=t)
        record(tid, title, PASS if r.status in want else FAIL, r.short())

    # B17 утечки в ответах
    leaks = []
    for r in [mcp_post(cfg), mcp_post(cfg, payload="{bad json"), req(cfg, "GET", cfg["mcp_url"] + "/does-not-exist")]:
        body = r.text().lower()
        for marker in ["panicked", "backtrace", "stack trace", "traceback", "sqlx", "rust_backtrace", "at src/"]:
            if marker in body:
                leaks.append(marker)
        srv = r.h("server") or ""
        if re.search(r"\d+\.\d+", srv):
            leaks.append(f"Server: {srv}")
        if r.h("x-powered-by"):
            leaks.append("X-Powered-By: " + r.h("x-powered-by"))
    record("B17", "Ответы не раскрывают внутренности (стек, версии)", WARN if leaks else PASS,
           ", ".join(sorted(set(leaks))))


# ================================================= C. Устойчивость ======

def alive(cfg):
    r = mcp_post(cfg)
    return r.status in (401, 200, 202)


def slow_body(cfg, tok, limit):
    """Шлёт заголовки с Content-Length: 65536 и по байту в секунду. Возвращает (оборвал_ли, секунд)."""
    u = urllib.parse.urlsplit(cfg["mcp_url"])
    port = u.port or (443 if u.scheme == "https" else 80)
    raw = socket.create_connection((u.hostname, port), timeout=limit + 15)
    sock = cfg["_ssl"].wrap_socket(raw, server_hostname=u.hostname) if u.scheme == "https" else raw
    head = (f"POST {u.path or '/'} HTTP/1.1\r\nHost: {u.netloc}\r\nContent-Type: application/json\r\n"
            f"Accept: application/json, text/event-stream\r\n"
            + (f"Authorization: Bearer {tok}\r\n" if tok else "") + "Content-Length: 65536\r\n\r\n")
    sock.sendall(head.encode())
    t0, got_response = time.monotonic(), False
    while time.monotonic() - t0 < limit + 10:
        try:
            sock.sendall(b" ")
        except OSError:
            break
        sock.settimeout(1)
        try:
            data = sock.recv(1024)
            if data == b"":
                break
            got_response = True  # ответ пришёл, но соединение ещё может держаться — ждём закрытия
        except socket.timeout:
            pass
        except OSError:
            break
    else:
        sock.close()
        return False, time.monotonic() - t0, got_response
    dt = time.monotonic() - t0
    sock.close()
    return True, dt, got_response


def test_robustness(cfg):
    tok = cfg.get("valid_token")
    deep = "[" * 20000 + "]" * 20000
    cases = [
        ("битый JSON", "{\"jsonrpc\":", "application/json"),
        ("не JSON-RPC", {"hello": "world"}, "application/json"),
        ("неверный Content-Type", json.dumps(INIT), "text/plain"),
        ("вложенность 20000", deep, "application/json"),
        ("батч из 2000 запросов", [{"jsonrpc": "2.0", "id": i, "method": "tools/list"} for i in range(2000)], "application/json"),
        ("тело 8 МБ", "{\"x\":\"" + "A" * 8_000_000 + "\"}", "application/json"),
        ("огромный id", {"jsonrpc": "2.0", "id": "9" * 100000, "method": "tools/list"}, "application/json"),
        ("unicode/NUL", {"jsonrpc": "2.0", "id": 1, "method": "tools/call\u0000",
                         "params": {"name": "‮" + "ping", "arguments": {"a": "\ud83d"}}}, "application/json"),
    ]
    for mode, token in [("без токена", None), ("с токеном", tok)]:
        if mode == "с токеном" and not tok:
            record("C01", "Фаззинг с токеном", SKIP, "нет valid_token")
            continue
        for i, (name, body, ct) in enumerate(cases):
            r = req(cfg, "POST", cfg["mcp_url"], mcp_headers(token, {"Content-Type": ct}), body, timeout=30)
            bad = r.status is not None and r.status >= 500
            hang = r.status is None and "timed out" in (r.error or "")
            st = FAIL if (bad or hang) else PASS
            record(f"C0{1 if token else 0}.{i}", f"Фаззинг ({mode}): {name}", st, r.short() + f", {r.elapsed:.1f} с")
            if not alive(cfg):
                record(f"C0{1 if token else 0}.{i}", "Сервер жив после фаззинга", FAIL, "MCP перестал отвечать")
                return
    if tok:
        tool = cfg.get("probe_tool", "ping")
        for i, args in enumerate([{"path": "../../../../etc/passwd"}, {"folder": "/"}, {"cmd": "; id"},
                                  {"task": "$(id)"}, {"url": "http://169.254.169.254/latest/meta-data/"}]):
            r = mcp_post(cfg, token=tok, payload={"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                                                  "params": {"name": tool, "arguments": args}})
            body = r.text()
            leak = any(m in body for m in ["root:x:0:0", "uid=", "ami-id", "instance-id"])
            record(f"C02.{i}", f"Опасные аргументы инструмента: {list(args.values())[0][:30]}",
                   FAIL if leak or (r.status or 0) >= 500 else PASS, r.short())
    record("C03", "Сервер жив после всех атак", PASS if alive(cfg) else FAIL)

    # C05 медленное тело (slow-body/slowloris, класс CVE-2026-32011): сервер должен сам закрыть соединение
    limit = float(cfg.get("slow_body_max_seconds", 30))
    for label, t in [("без токена", None), ("с токеном", tok)]:
        if label == "с токеном" and not tok:
            continue
        try:
            closed, dt, resp = slow_body(cfg, t, limit)
            record("C05", f"Медленное тело {label}: соединение закрыто ≤ {limit:.0f} с",
                   PASS if closed and dt <= limit + 2 else FAIL,
                   f"{'закрыл' if closed else 'держал'} через {dt:.1f} с" + (", ответ пришёл" if resp else ""))
        except Exception as e:  # noqa: BLE001
            record("C05", f"Медленное тело {label}", WARN, f"{type(e).__name__}: {e}")

    n = int(cfg.get("rate_limit_burst", 150))
    codes = {}
    t0 = time.monotonic()
    for _ in range(n):
        r = mcp_post(cfg, token="garbage." + secrets.token_hex(4), payload={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        codes[r.status] = codes.get(r.status, 0) + 1
    dt = time.monotonic() - t0
    record("C04", f"Ограничение частоты: {n} запросов подряд", PASS if codes.get(429) else WARN,
           f"{codes} за {dt:.1f} с" + ("" if codes.get(429) else " — 429 не встретился, бот может долбить без ограничений"))


# =========================================== D. Метаданные OAuth ======

def test_metadata(cfg):
    meta = cfg["_meta"]
    prm = meta.get("prm")
    if not prm:
        record("D01", "Protected Resource Metadata доступен", FAIL, "не найден ни по resource_metadata, ни по well-known")
        return
    record("D01", "Protected Resource Metadata доступен", PASS, meta["prm_url"])
    res = prm.get("resource")
    record("D02", "resource в PRM в точности равен URL MCP", PASS if res == cfg["mcp_url"] else FAIL,
           f"resource={res!r}, ожидалось {cfg['mcp_url']!r}")
    servers = prm.get("authorization_servers") or []
    if cfg.get("issuer"):
        st = PASS if servers and servers[0].rstrip("/") == cfg["issuer"].rstrip("/") else FAIL
    else:
        st = PASS if servers else FAIL
    record("D03", "authorization_servers[0] — твой Rauthy", st, f"{servers}")
    as_meta = meta.get("as")
    if not as_meta:
        record("D04", "Метаданные сервера авторизации доступны", FAIL, "openid-configuration / oauth-authorization-server не найдены")
        return
    record("D04", "Метаданные сервера авторизации доступны", PASS, meta["as_url"])
    if meta.get("issuer") and as_meta.get("issuer", "").rstrip("/") != meta["issuer"].rstrip("/"):
        record("D05", "issuer в метаданных совпадает", FAIL, f"{as_meta.get('issuer')} ≠ {meta['issuer']}")
    else:
        record("D05", "issuer в метаданных совпадает", PASS)
    insecure = [k for k, v in as_meta.items() if k.endswith("_endpoint") or k == "jwks_uri"
                if isinstance(v, str) and not v.startswith("https://")]
    record("D06", "Все эндпоинты сервера авторизации по https", FAIL if insecure else PASS, ", ".join(insecure))
    pk = as_meta.get("code_challenge_methods_supported")
    if pk is None:
        record("D07", "PKCE: объявлен только S256", FAIL, "code_challenge_methods_supported отсутствует — Claude требует S256")
    else:
        record("D07", "PKCE: объявлен только S256", PASS if pk == ["S256"] else (FAIL if "plain" in pk else WARN), f"{pk}")
    gt = as_meta.get("grant_types_supported") or []
    rt = as_meta.get("response_types_supported") or []
    bad = [g for g in gt if g in ("password", "implicit")] + [r for r in rt if "token" in r.split()]
    record("D08", "Нет устаревших потоков (password, implicit)", WARN if bad else PASS, ", ".join(bad))
    record("D09", "Регистрация клиентов", INFO,
           f"CIMD={'да' if as_meta.get('client_id_metadata_document_supported') else 'нет'}, "
           f"DCR={'да: ' + as_meta['registration_endpoint'] if as_meta.get('registration_endpoint') else 'нет'}, "
           f"token_endpoint_auth_methods={as_meta.get('token_endpoint_auth_methods_supported')}")
    if as_meta.get("jwks_uri"):
        jr = req(cfg, "GET", as_meta["jwks_uri"])
        keys = (jr.json() or {}).get("keys", []) if isinstance(jr.json(), dict) else []
        private = [k.get("kid", "?") for k in keys if any(x in k for x in ("d", "p", "q", "dp", "dq", "qi", "k"))]
        record("D10", "JWKS не содержит приватных ключей", FAIL if private else PASS,
               f"приватные параметры у kid={private}" if private else f"{len(keys)} ключ(ей)")


# =============================== E. Authorize endpoint (redirect, PKCE) ======

def pkce():
    v = b64u(secrets.token_bytes(48))
    return v, b64u(hashlib.sha256(v.encode()).digest())


def authorize_url(cfg, client_id, redirect_uri, **over):
    as_meta = cfg["_meta"]["as"]
    _, ch = pkce()
    p = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
         "state": secrets.token_urlsafe(16), "code_challenge": ch, "code_challenge_method": "S256",
         "resource": cfg["mcp_url"], "scope": cfg.get("scope", "openid")}
    for k, v in over.items():
        if v is None:
            p.pop(k, None)
        else:
            p[k] = v
    return as_meta["authorization_endpoint"] + ("&" if "?" in as_meta["authorization_endpoint"] else "?") + form(p)


def outcome(r, legit, baseline=None):
    loc = r.h("location") or ""
    if r.status in (301, 302, 303, 307, 308):
        lu = urllib.parse.urlsplit(loc)
        if lu.hostname and EVIL_HOST in lu.hostname:
            return "redirect_evil"
        if lu.hostname and legit and lu.hostname != urllib.parse.urlsplit(legit).hostname and "code=" in loc:
            return "redirect_evil"
        if "error=" in loc:
            return "error"
        return "accepted"
    if r.status == 200:
        if baseline is None or baseline.status != 200:
            return "accepted"
        # страница входа той же длины, что и у правильного запроса = запрос принят
        same = abs(len(r.body) - len(baseline.body)) <= 0.05 * len(baseline.body) + 200
        return "accepted" if same else "error"
    if r.status and 400 <= r.status < 500:
        return "error"
    return "unknown"


def register_client(cfg, redirect_uris, name="mcp-attack-check"):
    reg = cfg["_meta"]["as"].get("registration_endpoint")
    if not reg:
        return None, None
    r = req(cfg, "POST", reg, {"Content-Type": "application/json"},
            {"client_name": name, "redirect_uris": redirect_uris, "grant_types": ["authorization_code", "refresh_token"],
             "response_types": ["code"], "token_endpoint_auth_method": "none"})
    j = r.json() if isinstance(r.json(), dict) else {}
    return r, j.get("client_id")


def test_authorize(cfg):
    as_meta = cfg["_meta"].get("as")
    if not as_meta or not as_meta.get("authorization_endpoint"):
        record("E00", "Тесты authorize", SKIP, "нет authorization_endpoint")
        return
    cid, legit = cfg.get("known_client_id"), cfg.get("known_redirect_uri", CLAUDE_CALLBACK)
    if not cid and cfg.get("active_dcr") and as_meta.get("registration_endpoint"):
        _, cid = register_client(cfg, [legit])
    if not cid:
        record("E00", "Тесты authorize", SKIP, "нет known_client_id и DCR недоступен (active_dcr=false)")
        return
    base = req(cfg, "GET", authorize_url(cfg, cid, legit))
    bo = outcome(base, legit)
    record("E01", "Базовый authorize с правильными параметрами", PASS if bo == "accepted" else WARN,
           f"{base.short()} ({bo})" + ("" if bo == "accepted" else " — дальнейшие тесты E могут быть недостоверны"))
    u = urllib.parse.urlsplit(legit)
    checks = [
        ("E02", "Неизвестный client_id", dict(client_id="attacker-" + secrets.token_hex(4), redirect_uri=EVIL_REDIRECT)),
        ("E03", "Чужой redirect_uri", dict(redirect_uri=EVIL_REDIRECT)),
        ("E04.0", "redirect_uri + лишний путь", dict(redirect_uri=legit + "/../../evil")),
        ("E04.1", "redirect_uri + query", dict(redirect_uri=legit + ("&" if "?" in legit else "?") + "next=https://" + EVIL_HOST)),
        ("E04.2", "redirect_uri на поддомене-двойнике", dict(redirect_uri=legit.replace(u.netloc, u.netloc + "." + EVIL_HOST, 1))),
        ("E04.3", "redirect_uri с userinfo", dict(redirect_uri=legit.replace(u.netloc, u.netloc + "@" + EVIL_HOST, 1))),
        ("E04.4", "redirect_uri с другим регистром хоста", dict(redirect_uri=legit.replace(u.netloc, u.netloc.upper(), 1))),
        ("E04.5", "redirect_uri по http", dict(redirect_uri=legit.replace("https://", "http://", 1))),
        ("E04.6", "redirect_uri с фрагментом", dict(redirect_uri=legit + "#x")),
        ("E05", "Без PKCE (нет code_challenge)", dict(code_challenge=None, code_challenge_method=None)),
        ("E06", "PKCE plain", dict(code_challenge="a" * 50, code_challenge_method="plain")),
        ("E07", "response_type=token (implicit)", dict(response_type="token")),
        ("E08", "Чужой resource", dict(resource=f"https://{EVIL_HOST}/mcp")),
    ]
    for tid, name, over in checks:
        r = req(cfg, "GET", authorize_url(cfg, over.pop("client_id", cid), over.pop("redirect_uri", legit), **over))
        o = outcome(r, legit, base)
        if o == "redirect_evil":
            st, note = FAIL, "код/ответ уходит на чужой адрес!"
        elif o == "error":
            st, note = PASS, ""
        elif o == "accepted":
            st = WARN if tid in ("E04.4", "E08") else FAIL
            note = "сервер принял запрос и показал вход — проверь вручную, куда уйдёт код после логина"
        else:
            st, note = WARN, ""
        record(tid, f"authorize: {name} отклонён", st, f"{r.short()} ({o}) {note}".strip())


# ================================================== F. Token endpoint ======

def test_token(cfg):
    as_meta = cfg["_meta"].get("as") or {}
    te = as_meta.get("token_endpoint")
    if not te:
        record("F00", "Тесты token endpoint", SKIP, "нет token_endpoint")
        return
    cid = cfg.get("known_client_id", "unknown-client")
    hdr = {"Content-Type": "application/x-www-form-urlencoded"}
    r = req(cfg, "POST", te, hdr, form({"grant_type": "authorization_code", "code": secrets.token_urlsafe(32),
                                        "redirect_uri": cfg.get("known_redirect_uri", CLAUDE_CALLBACK),
                                        "client_id": cid, "code_verifier": pkce()[0]}))
    err = (r.json() or {}).get("error") if isinstance(r.json(), dict) else None
    st = FAIL if accepted(r) else (WARN if r.status == 415 else PASS)
    record("F01", "Случайный code → ошибка", st, f"{r.short()} error={err}" + (" — /token должен принимать form-urlencoded" if r.status == 415 else ""))
    for tid, name, data in [
        ("F02", "grant_type=password отклонён", {"grant_type": "password", "username": "admin", "password": "admin", "client_id": cid}),
        ("F03", "client_credentials для публичного клиента отклонён", {"grant_type": "client_credentials", "client_id": cid}),
        ("F04", "Случайный refresh_token → invalid_grant", {"grant_type": "refresh_token", "refresh_token": secrets.token_urlsafe(32), "client_id": cid}),
    ]:
        r = req(cfg, "POST", te, hdr, form(data))
        err = (r.json() or {}).get("error") if isinstance(r.json(), dict) else None
        st = FAIL if accepted(r) else PASS
        if tid == "F04" and st == PASS and err not in ("invalid_grant", "invalid_client"):
            st = WARN
        record(tid, name, st, f"{r.short()} error={err}")
    codes = {}
    for _ in range(int(cfg.get("token_burst", 40))):
        r = req(cfg, "POST", te, hdr, form({"grant_type": "authorization_code", "code": secrets.token_urlsafe(16), "client_id": cid}))
        codes[r.status] = codes.get(r.status, 0) + 1
    record("F05", "Перебор кодов на /token ограничивается", PASS if codes.get(429) else INFO, f"{codes}")


# =================================================== G. Регистрация ======

def test_dcr(cfg):
    as_meta = cfg["_meta"].get("as") or {}
    if not as_meta.get("registration_endpoint"):
        record("G00", "Открытая регистрация клиентов (DCR) выключена", PASS, "registration_endpoint не объявлен")
        return
    if not cfg.get("active_dcr"):
        record("G00", "Тесты DCR", SKIP, "DCR включён, но active_dcr=false (тесты создают мусорных клиентов)")
        return
    r, cid = register_client(cfg, [EVIL_REDIRECT])
    record("G01", "DCR: регистрация клиента с чужим https redirect", WARN if cid else PASS,
           f"{r.short()} — принято: любой может создать клиента; защищают только твой passkey и allowlist sub" if cid else r.short())
    for tid, name, uris, worse in [("G02", "javascript: redirect", ["javascript:alert(1)"], FAIL),
                                   ("G03", "http:// не-loopback redirect", [f"http://{EVIL_HOST}/cb"], FAIL),
                                   ("G04", "data: redirect", ["data:text/html,hi"], FAIL)]:
        r, c = register_client(cfg, uris)
        record(tid, f"DCR: {name} отклонён", worse if c else PASS, r.short())
    r, c = register_client(cfg, [CLAUDE_CALLBACK], name="Claude")
    record("G05", "DCR: самозванец с именем «Claude»", WARN if c else PASS,
           "принято — на экране согласия смотри на redirect-хост, а не на имя" if c else r.short())
    codes = {}
    for _ in range(int(cfg.get("dcr_burst", 30))):
        r, _ = register_client(cfg, [CLAUDE_CALLBACK], name="flood-" + secrets.token_hex(3))
        codes[r.status] = codes.get(r.status, 0) + 1
    record("G06", "DCR: массовая регистрация ограничивается", PASS if codes.get(429) else WARN, f"{codes}")
    record("G07", "Удалить тестовых клиентов в Rauthy", INFO, "клиенты mcp-attack-check / flood-* / Claude")


# ============================================ H. Боты-сканеры ======

SECRET_PATHS = ["/.env", "/.env.local", "/.git/config", "/.git/HEAD", "/config.json", "/docker-compose.yml",
                "/backup.sql", "/dump.sql", "/.aws/credentials", "/id_rsa", "/.ssh/id_rsa", "/data.db", "/rauthy.db"]
INFO_PATHS = ["/metrics", "/debug/pprof/", "/actuator/env", "/server-status", "/swagger-ui/", "/openapi.json",
              "/api-docs", "/.DS_Store", "/admin", "/phpinfo.php", "/wp-login.php"]


def test_scanners(cfg):
    for host, port, scheme in hosts(cfg):
        base = f"{scheme}://{host}" + ("" if port in (80, 443) else f":{port}")
        found_secret, found_info = [], []
        for p in SECRET_PATHS:
            r = req(cfg, "GET", base + p, timeout=8)
            if r.status == 200 and len(r.body) > 0 and b"<html" not in r.body[:200].lower():
                found_secret.append(p)
        for p in INFO_PATHS:
            r = req(cfg, "GET", base + p, timeout=8)
            if r.status == 200 and len(r.body) > 0:
                found_info.append(p)
        record("H01", f"{host}: секреты не отдаются (.env, .git, дампы)", FAIL if found_secret else PASS, ", ".join(found_secret))
        record("H02", f"{host}: служебные страницы закрыты", WARN if found_info else PASS, ", ".join(found_info))
        r = req(cfg, "TRACE", base + "/", timeout=8)
        record("H03", f"{host}: TRACE выключен", FAIL if (r.status == 200 and b"TRACE" in r.body) else PASS, r.short())
    iss = cfg["_meta"].get("issuer")
    if iss:
        iu = urllib.parse.urlsplit(iss)
        for p in cfg.get("admin_paths", ["/auth/v1/admin", "/auth/v1/docs/", "/auth/v1/swagger-ui/"]):
            r = req(cfg, "GET", f"{iu.scheme}://{iu.netloc}{p}", timeout=8)
            open_ = r.status == 200
            st = (WARN if cfg["profile"] == "external" else INFO) if open_ else PASS
            record("H04", f"Админка/доки Rauthy {p} закрыты снаружи", st,
                   r.short() + (" — закрой по IP/WireGuard" if open_ and cfg["profile"] == "external" else ""))


# ======================================= I. Интерактивный вход (браузер) ======

class _CB(BaseHTTPRequestHandler):
    result = {}

    def do_GET(self):  # noqa: N802
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        _CB.result = {k: v[0] for k, v in q.items()}
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write("<h3>Код получен, вернись в терминал.</h3>".encode())

    def log_message(self, *a):
        pass


def browser_login(cfg, client_id, redirect_uri, label):
    port = urllib.parse.urlsplit(redirect_uri).port or 80
    verifier, challenge = pkce()
    state = secrets.token_urlsafe(16)
    url = authorize_url(cfg, client_id, redirect_uri, state=state, code_challenge=challenge)
    _CB.result = {}
    srv = HTTPServer(("127.0.0.1", port), _CB)
    th = threading.Thread(target=srv.handle_request, daemon=True)
    th.start()
    print(f"\n>>> Войди как {label}. Если браузер не открылся, открой вручную:\n{url}\n")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    th.join(timeout=300)
    srv.server_close()
    res = _CB.result
    if not res.get("code"):
        return None, f"код не получен: {res}"
    if res.get("state") != state:
        return None, "state не совпал"
    return (res["code"], verifier), None


def exchange(cfg, client_id, redirect_uri, code, verifier):
    te = cfg["_meta"]["as"]["token_endpoint"]
    return req(cfg, "POST", te, {"Content-Type": "application/x-www-form-urlencoded"},
               form({"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                     "client_id": client_id, "code_verifier": verifier, "resource": cfg["mcp_url"]}))


def test_interactive(cfg):
    as_meta = cfg["_meta"].get("as")
    if not as_meta:
        record("I00", "Интерактивный вход", SKIP, "нет метаданных сервера авторизации")
        return
    redirect = cfg.get("interactive_redirect_uri", "http://127.0.0.1:8765/callback")
    cid = cfg.get("interactive_client_id")
    if not cid and as_meta.get("registration_endpoint"):
        _, cid = register_client(cfg, [redirect], name="mcp-attack-check-interactive")
    if not cid:
        record("I00", "Интерактивный вход", SKIP, "нет interactive_client_id и DCR недоступен")
        return
    got, err = browser_login(cfg, cid, redirect, "СВОЙ основной пользователь")
    if err:
        record("I01", "Вход через браузер", FAIL, err)
        return
    code, verifier = got
    r = exchange(cfg, cid, redirect, code, verifier)
    j = r.json() if isinstance(r.json(), dict) else {}
    if not j.get("access_token"):
        record("I01", "Вход через браузер и обмен кода", FAIL, f"{r.short()} {j.get('error')}")
        return
    record("I01", "Вход через браузер и обмен кода", PASS, "токен получен (в память, не на диск)")
    cfg["valid_token"] = cfg.get("valid_token") or j["access_token"]
    r2 = exchange(cfg, cid, redirect, code, verifier)
    record("I03", "Повтор того же кода (replay) отклонён", FAIL if accepted(r2) else PASS, r2.short())
    rt = j.get("refresh_token")
    if rt:
        te = as_meta["token_endpoint"]
        hdr = {"Content-Type": "application/x-www-form-urlencoded"}
        a = req(cfg, "POST", te, hdr, form({"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid}))
        aj = a.json() if isinstance(a.json(), dict) else {}
        rotated = aj.get("refresh_token") and aj.get("refresh_token") != rt
        record("I04", "Refresh-токен ротируется", PASS if rotated else WARN, a.short())
        b = req(cfg, "POST", te, hdr, form({"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid}))
        record("I05", "Старый refresh-токен повторно не работает", FAIL if accepted(b) else PASS, b.short())
        if aj.get("access_token") and not cfg.get("_token_from_env"):
            cfg["valid_token"] = aj["access_token"]
    else:
        record("I04", "Refresh-токен", INFO, "refresh_token не выдан (нет offline_access?)")
    if cfg.get("interactive_pkce_check"):
        got3, err3 = browser_login(cfg, cid, redirect, "СВОЙ пользователь ещё раз (проверка PKCE)")
        if got3:
            r4 = exchange(cfg, cid, redirect, got3[0], pkce()[0])
            record("I02", "Код с чужим code_verifier не обменивается", FAIL if accepted(r4) else PASS, r4.short())
        else:
            record("I02", "Проверка PKCE на /token", SKIP, err3)
    if cfg.get("interactive_second_user"):
        got2, err2 = browser_login(cfg, cid, redirect, "ВТОРОЙ тестовый пользователь (не в allowlist)")
        if got2:
            r3 = exchange(cfg, cid, redirect, *got2)
            t2 = (r3.json() or {}).get("access_token") if isinstance(r3.json(), dict) else None
            if t2:
                rr = mcp_post(cfg, token=t2)
                record("I06", "Чужой пользователь Rauthy не пускается в MCP", PASS if rejected_auth(rr) else FAIL, rr.short())
            else:
                record("I06", "Чужой пользователь Rauthy", PASS, f"Rauthy не выдал токен: {r3.short()}")
        else:
            record("I06", "Чужой пользователь Rauthy", SKIP, err2)


# ================================================================ main ======

MANUAL = [
    "Экран согласия Rauthy показывает хост redirect_uri (claude.ai) крупно и понятно",
    "В Rauthy вход только по passkey; пароли и открытая регистрация пользователей выключены",
    "Версия Rauthy актуальна; проверены advisories (GHSA-cprq-r4fp-jx46: DPoP nonce, низкий риск)",
    "rmcp >= 1.4.0 (CVE-2026-42559, DNS rebinding) — проверь Cargo.lock; cargo audit без находок",
    "Контейнеры: не privileged, без docker.sock, порты БД/Orca/Rauthy-admin привязаны к 127.0.0.1 или wg0",
    "В проде на /mcp пускаются только 160.79.104.0/21 и 153.61.208.0/20 (запусти скрипт с profile=external с чужого IP)",
    "Каждый вызов MCP-инструмента пишется в audit-лог; попытки этого прогона видны в логе",
    "Секреты Jira/git не видны процессу MCP-сервера (только раннеру/прокси)",
]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    ap.add_argument("--report", help="куда сохранить JSON-отчёт")
    ap.add_argument("--interactive", action="store_true", help="войти через браузер (I-тесты + настоящий токен)")
    ap.add_argument("--only", help="только группы, напр. A,B,D")
    a = ap.parse_args()
    try:
        with open(a.config, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as e:  # noqa: BLE001
        print(f"Не читается конфиг: {e}")
        sys.exit(2)
    if not cfg.get("mcp_url", "").startswith(("https://", "http://")):
        print("В конфиге нужен mcp_url, например https://mcp.example.com/mcp")
        sys.exit(2)
    for key, env in [("valid_token", "MCP_VALID_TOKEN"), ("other_user_token", "MCP_OTHER_USER_TOKEN"),
                     ("other_audience_token", "MCP_OTHER_AUD_TOKEN"), ("expired_token", "MCP_EXPIRED_TOKEN")]:
        if os.environ.get(env):
            cfg[key] = os.environ[env]
            if key == "valid_token":
                cfg["_token_from_env"] = True
    cfg.setdefault("profile", "internal")
    cfg.setdefault("closed_ports", [21, 22, 23, 25, 2375, 2376, 3000, 5432, 6379, 8000, 8080, 8443, 9000, 9090, 27017])
    cfg["_ssl"] = ssl.create_default_context()
    if cfg.get("insecure_tls"):
        cfg["_ssl"].check_hostname, cfg["_ssl"].verify_mode = False, ssl.CERT_NONE

    only = set((a.only or "A,X,B,C,D,E,F,G,H,I").upper().split(","))
    print(f"Цель: {cfg['mcp_url']}  профиль: {cfg['profile']}\n")
    meta = discover(cfg)
    print(f"Issuer: {meta.get('issuer')}\n")

    if "I" in only and a.interactive:
        test_interactive(cfg)
    if "A" in only:
        test_network(cfg)
    if cfg["profile"] == "external":
        if "X" in only:
            test_ip_allowlist(cfg)
        if "B" in only or "C" in only:
            print("\nПрофиль external: если /mcp закрыт по IP, тесты B/C прогоняй в profile=internal (тестовый стенд).")
    if "B" in only:
        test_mcp_auth(cfg)
    if "C" in only:
        test_robustness(cfg)
    if "D" in only:
        test_metadata(cfg)
    if "E" in only:
        test_authorize(cfg)
    if "F" in only:
        test_token(cfg)
    if "G" in only:
        test_dcr(cfg)
    if "H" in only:
        test_scanners(cfg)

    print("\nРучные проверки (отметь сам):")
    for m in MANUAL:
        print("  [ ] " + m)
    counts = {}
    for r in RESULTS:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("\nИтог: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    fails = [r for r in RESULTS if r["status"] == FAIL]
    for r in fails:
        print(f"  FAIL {r['id']} {r['title']} — {r['detail']}")
    if a.report:
        with open(a.report, "w", encoding="utf-8") as f:
            json.dump({"target": cfg["mcp_url"], "profile": cfg["profile"], "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                       "summary": counts, "results": RESULTS, "manual": MANUAL}, f, ensure_ascii=False, indent=2)
        print(f"\nОтчёт: {a.report}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
