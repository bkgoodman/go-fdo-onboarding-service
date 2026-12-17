#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Dell Technologies
# SPDX-License-Identifier: Apache 2.0
#
# Integration test: voucher receiver (Voucher Transfer spec push) with
# trusted manufacturer keys, owner-key check and forwarding to an upstream
# voucher store (a mock of the orchestrator FDO owner: POST PEM text, Basic auth).
#
# Vouchers come from go-fdo-quick-di (QUICK_DI_DIR, default: sibling checkout).
# Run from the repository root:  sh tests/test_voucher_forward.sh

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
QUICK_DI_DIR="${QUICK_DI_DIR:-$ROOT/../go-fdo-quick-di}"
PORT="${PORT:-18471}"
MOCK_PORT="${MOCK_PORT:-18472}"
T="$(mktemp -d)"
TOKEN="forward-test-token"
FAILS=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }

cleanup() {
    [ -n "${SVC_PID:-}" ] && kill "$SVC_PID" 2>/dev/null || true
    [ -n "${MOCK_PID:-}" ] && kill "$MOCK_PID" 2>/dev/null || true
    rm -rf "$T"
}
trap cleanup EXIT

cd "$ROOT"
# shellcheck disable=SC2086 # GOBUILDFLAGS is a flag list (e.g. "-modfile /tmp/dev.mod")
go build ${GOBUILDFLAGS:-} -o "$T/onb" . || { echo "build failed"; exit 1; }
(cd "$QUICK_DI_DIR" && go build -o "$T/quick-di" .) || { echo "quick-di build failed (QUICK_DI_DIR=$QUICK_DI_DIR)"; exit 1; }

# Mock upstream store: Basic challenge, then records the body; answers the
# status in $T/mock_status (default 200).
cat > "$T/mock.py" <<'EOF'
import http.server, sys, os
d = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if not self.headers.get("Authorization", "").startswith("Basic "):
            self.send_response(401); self.send_header("WWW-Authenticate", 'Basic realm="owner"'); self.end_headers(); return
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        open(os.path.join(d, "mock_body"), "wb").write(body)
        open(os.path.join(d, "mock_user"), "w").write(self.headers.get("Uploading-User", ""))
        try: st = int(open(os.path.join(d, "mock_status")).read())
        except Exception: st = 200
        self.send_response(st); self.end_headers(); self.wfile.write(b"mock store")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
python3 "$T/mock.py" "$MOCK_PORT" "$T" &
MOCK_PID=$!

cat > "$T/config.yaml" <<EOF
server:
  addr: "127.0.0.1:$PORT"
  ext_addr: "127.0.0.1:$PORT"
database:
  path: "$T/fdo.db"
device_storage:
  voucher_dir: "$T/vouchers"
  config_dir: "$T/configs"
to0:
  bypass: true
did:
  base_url: "https://192.0.2.10"
voucher_receiver:
  enabled: true
  endpoint: "/api/v1/vouchers"
  auth_method: "both"
  global_token: "$TOKEN"
  require_auth: true
  validate_ownership: true
  require_trusted_manufacturer: true
  forward:
    url: "http://127.0.0.1:$MOCK_PORT/api/v1/owner/vouchers"
    username: "apiUser"
    password: "pw"
    fdo11_only: true
EOF

"$T/onb" -config "$T/config.yaml" -init-only >"$T/init.log" 2>&1
"$T/onb" -config "$T/config.yaml" -print-owner-key 2>/dev/null \
    | sed -n '/--- SECP384R1 ---/,$p' | sed -n '/-----BEGIN PUBLIC KEY-----/,/-----END PUBLIC KEY-----/p' >"$T/owner.pem"
[ -s "$T/owner.pem" ] || { echo "no owner key"; exit 1; }

# Two manufacturers; only "acme" is trusted.
for m in acme evil; do
    openssl ecparam -name secp384r1 -genkey -noout -out "$T/$m.key" 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in "$T/$m.key" -out "$T/$m.pem"
    openssl ec -in "$T/$m.key" -pubout -out "$T/$m.pub" 2>/dev/null
done
"$T/onb" -config "$T/config.yaml" -add-trusted-key "Acme=$T/acme.pub" | grep -q "Trusted key added" \
    && pass "add trusted key" || fail "add trusted key"
"$T/onb" -config "$T/config.yaml" -list-trusted-keys | grep -q "Acme" && pass "list trusted keys" || fail "list trusted keys"

# make_voucher <name> <mfg> <signover pub>
make_voucher() {
    cat > "$T/$1.yaml" <<EOF
manufacturer_key_file: "$T/$2.pem"
device:
  key_type: "ec384"
  credential_path: "$T/$1.cred"
  device_info: "forward-test-$1"
rendezvous:
  entries:
    - host: "127.0.0.1"
      port: $PORT
      scheme: "http"
owner_signover:
  enabled: true
  next_owner_public_key_file: "$3"
voucher_output:
  directory: "$T/out-$1"
EOF
    "$T/quick-di" -config "$T/$1.yaml" >"$T/$1.log" 2>&1 || { echo "quick-di failed:"; cat "$T/$1.log"; exit 1; }
    # Standard PEM label (quick-di may write "FDO OWNERSHIP VOUCHER")
    sed 's/FDO OWNERSHIP VOUCHER/OWNERSHIP VOUCHER/' "$T"/out-"$1"/*.fdoov >"$T/$1.fdoov"
}
make_voucher good acme "$T/owner.pem"
make_voucher untrusted evil "$T/owner.pem"
make_voucher notours acme "$T/evil.pub"

"$T/onb" -config "$T/config.yaml" >"$T/svc.log" 2>&1 &
SVC_PID=$!
sleep 2

push() { # push <file> -> HTTP status
    curl -s -o "$T/resp" -w "%{http_code}" -H "Authorization: Bearer $TOKEN" \
        -F "voucher=@$1;type=application/x-fdo-voucher" "http://127.0.0.1:$PORT/api/v1/vouchers"
}
expect() { # expect <status> <file> <label>
    got=$(push "$2")
    [ "$got" = "$1" ] && pass "$3 ($got)" || fail "$3: want $1, got $got: $(cat "$T/resp")"
}

# DID document
curl -s "http://127.0.0.1:$PORT/.well-known/did.json" >"$T/did.json"
grep -q '"did:web:192.0.2.10"' "$T/did.json" && grep -q 'https://192.0.2.10/api/v1/vouchers' "$T/did.json" \
    && pass "DID document (did:web + https push URL)" || fail "DID document: $(cat "$T/did.json")"

# Positive: trusted manufacturer, signed over to us -> forwarded as PEM
expect 200 "$T/good.fdoov" "trusted voucher accepted"
head -1 "$T/mock_body" 2>/dev/null | grep -q "BEGIN OWNERSHIP VOUCHER" && pass "forwarded as PEM" || fail "forwarded body not PEM"
[ "$(cat "$T/mock_user" 2>/dev/null)" = "voucher-receiver" ] && pass "Uploading-User header" || fail "Uploading-User header"
[ -z "$(ls "$T/vouchers" 2>/dev/null)" ] && pass "forwarded voucher not kept locally" || fail "voucher stored locally while forwarding"

# Raw CBOR is also accepted (mutual agreement)
sed '1d;$d' "$T/good.fdoov" | base64 -d >"$T/good.cbor"
expect 200 "$T/good.cbor" "raw CBOR voucher accepted"

# Negative tests
expect 403 "$T/untrusted.fdoov" "untrusted manufacturer rejected"
expect 403 "$T/notours.fdoov" "voucher for another owner rejected"
sed 's/OWNERSHIP VOUCHER/FDO OWNERSHIP VOUCHER/' "$T/good.fdoov" >"$T/badlabel.fdoov"
expect 400 "$T/badlabel.fdoov" "non-standard PEM label rejected"
echo 409 >"$T/mock_status"
expect 409 "$T/good.fdoov" "upstream duplicate passed through"
echo 500 >"$T/mock_status"
expect 503 "$T/good.fdoov" "upstream error -> 503"
code=$(curl -s -o /dev/null -w "%{http_code}" -F "voucher=@$T/good.fdoov" "http://127.0.0.1:$PORT/api/v1/vouchers")
[ "$code" = "401" ] && pass "no token rejected (401)" || fail "no token: got $code"

# Trust removal takes effect without restart
FP=$("$T/onb" -config "$T/config.yaml" -list-trusted-keys | awk '/Acme/ {print $1}')
"$T/onb" -config "$T/config.yaml" -delete-trusted-key "$FP" >/dev/null
echo 200 >"$T/mock_status"
expect 403 "$T/good.fdoov" "deleted trusted key no longer accepted"

if [ "$FAILS" -ne 0 ]; then
    echo "$FAILS failure(s); service log: $T/svc.log"
    tail -20 "$T/svc.log"
    exit 1
fi
echo "All voucher forward tests passed"
