#!/usr/bin/env bash
# Сквозная проверка: собирает сервер, поднимает тестовый JWKS, выпускает тестовые токены
# и прогоняет security/mcp_attack_check.py (группы B, C и PRM). Нужны: cargo, python3, openssl, curl.
# Ключ одноразовый, создаётся во временной папке и удаляется. Rauthy здесь не нужен.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
PORT=${PORT:-9200}; JPORT=${JPORT:-9201}
U="http://127.0.0.1:$PORT/mcp"; ISS="http://127.0.0.1:$JPORT/issuer"

openssl genpkey -algorithm ED25519 -out "$WORK/k.pem" 2>/dev/null
openssl pkey -in "$WORK/k.pem" -pubout -outform DER | tail -c 32 > "$WORK/pub.bin"
python3 -I - "$WORK" <<'PY'
import base64, json, sys
w = sys.argv[1]
x = base64.urlsafe_b64encode(open(f"{w}/pub.bin", "rb").read()).rstrip(b"=").decode()
json.dump({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "k1", "alg": "EdDSA", "use": "sig"}]}, open(f"{w}/jwks.json", "w"))
PY

mint() { # sub aud exp_offset
  python3 -I - "$ISS" "$@" > "$WORK/si.txt" <<'PY'
import base64, json, sys, time
e = lambda d: base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()
iss, sub, aud, off = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
now = int(time.time())
print(e({"alg": "EdDSA", "typ": "JWT", "kid": "k1"}) + "." + e({"iss": iss, "aud": aud, "sub": sub, "exp": now + off, "iat": now}), end="")
PY
  openssl pkeyutl -sign -inkey "$WORK/k.pem" -rawin -in "$WORK/si.txt" -out "$WORK/sig.bin"
  printf '%s.%s' "$(cat "$WORK/si.txt")" "$(base64 -w0 "$WORK/sig.bin" | tr '+/' '-_' | tr -d '=')"
}

(cd "$WORK" && python3 -I -m http.server "$JPORT" --bind 127.0.0.1 >/dev/null 2>&1) &
cargo build -q -p taskdeck-server --manifest-path "$ROOT/Cargo.toml"
MCP_PUBLIC_URL=$U MCP_ISSUER=$ISS MCP_JWKS_URL="http://127.0.0.1:$JPORT/jwks.json" MCP_ALLOWED_SUBS=me \
MCP_BIND="127.0.0.1:$PORT" MCP_RATE_PER_MINUTE=120 RUST_LOG=warn "$ROOT/target/debug/taskdeck-server" &
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$PORT/healthz" -H "Host: 127.0.0.1:$PORT" && break; sleep 0.2; done

cat > "$WORK/cfg.json" <<JSON
{"mcp_url":"$U","issuer":"$ISS","profile":"internal","closed_ports":[],"rate_limit_burst":150}
JSON
MCP_VALID_TOKEN=$(mint me "$U" 600) MCP_OTHER_USER_TOKEN=$(mint other "$U" 600) \
MCP_OTHER_AUD_TOKEN=$(mint me "https://other.example/mcp" 600) MCP_EXPIRED_TOKEN=$(mint me "$U" -300) \
python3 -I "$ROOT/security/mcp_attack_check.py" --config "$WORK/cfg.json" --only B,C --report "${REPORT:-$ROOT/security/e2e-report.json}"
