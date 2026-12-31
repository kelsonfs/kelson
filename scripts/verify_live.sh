#!/usr/bin/env bash
set -euo pipefail

S3_CONTAINER="kelson-test-s3"
PG_CONTAINER="kelson-test-pg"
S3_VOLUME="kelson-rustfs-data"
BUCKET="kelson-dev"
S3_PORT="${KELSON_S3_PORT:-19000}"
PG_PORT="${KELSON_PG_PORT:-15432}"
KEEP_CONTAINERS="${KELSON_KEEP_CONTAINERS:-0}"

cleanup() {
  if [[ "$KEEP_CONTAINERS" != "1" ]]; then
    echo "Cleaning up test containers and volume..."
    docker rm -f "$S3_CONTAINER" "$PG_CONTAINER" >/dev/null 2>&1 || true
    docker volume rm -f "$S3_VOLUME" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "==> Ensuring Docker images..."
docker image inspect rustfs/rustfs:latest >/dev/null 2>&1 || docker pull rustfs/rustfs:latest
docker image inspect postgres:17-alpine >/dev/null 2>&1 || docker pull postgres:17-alpine
docker image inspect alpine:3.21 >/dev/null 2>&1 || docker pull alpine:3.21

if ! docker ps --format '{{.Names}}' | grep -qx "$S3_CONTAINER"; then
  docker rm -f "$S3_CONTAINER" >/dev/null 2>&1 || true
  docker volume create "$S3_VOLUME" >/dev/null
  docker run -d --name "$S3_CONTAINER" \
    -p "127.0.0.1:${S3_PORT}:9000" \
    -v "${S3_VOLUME}:/data" \
    -e RUSTFS_ACCESS_KEY=kelsonadmin \
    -e RUSTFS_SECRET_KEY=kelsonsecret123 \
    -e RUSTFS_ADDRESS=:9000 \
    -e RUSTFS_CONSOLE_ENABLE=false \
    rustfs/rustfs:latest /data >/dev/null
fi

if ! docker ps --format '{{.Names}}' | grep -qx "$PG_CONTAINER"; then
  docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$PG_CONTAINER" \
    -p "127.0.0.1:${PG_PORT}:5432" \
    -e POSTGRES_PASSWORD=kelsonpass \
    -e POSTGRES_DB=kelson_dev \
    postgres:17-alpine >/dev/null
fi

echo "==> Waiting for RustFS & PostgreSQL..."
S3_READY=0
for i in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${S3_PORT}/health" >/dev/null 2>&1 || curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${S3_PORT}/" | grep -qE '^(200|403|404)$'; then
    S3_READY=1
    break
  fi
  sleep 1
done
if [[ "$S3_READY" != "1" ]]; then
  echo "ERROR: RustFS S3 did not become ready on port ${S3_PORT}" >&2
  exit 1
fi

PG_READY=0
for i in $(seq 1 30); do
  if docker exec "$PG_CONTAINER" pg_isready -U postgres -d kelson_dev >/dev/null 2>&1; then
    PG_READY=1
    break
  fi
  sleep 1
done
if [[ "$PG_READY" != "1" ]]; then
  echo "ERROR: PostgreSQL did not become ready on port ${PG_PORT}" >&2
  exit 1
fi

echo "==> Ensuring S3 bucket '${BUCKET}' exists..."
python3 - <<PYEOF
import datetime, hashlib, hmac, urllib.request, urllib.error

def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

now = datetime.datetime.now(datetime.timezone.utc)
amz_date = now.strftime("%Y%m%dT%H%M%SZ")
date_stamp = now.strftime("%Y%m%d")
payload_hash = hashlib.sha256(b"").hexdigest()
host = "127.0.0.1:${S3_PORT}"
path = "/${BUCKET}"
headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
canon_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
signed_headers = ";".join(sorted(headers))
canon_req = f"PUT\n{path}\n\n{canon_headers}\n{signed_headers}\n{payload_hash}"
scope = f"{date_stamp}/us-east-1/s3/aws4_request"
sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canon_req.encode()).hexdigest()}"
k = sign(sign(sign(sign(b"AWS4kelsonsecret123", date_stamp), "us-east-1"), "s3"), "aws4_request")
sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
auth = f"AWS4-HMAC-SHA256 Credential=kelsonadmin/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
req = urllib.request.Request(f"http://{host}{path}", method="PUT")
for hk, hv in headers.items():
    if hk != "host":
        req.add_header(hk, hv)
req.add_header("Authorization", auth)
try:
    with urllib.request.urlopen(req, timeout=10) as resp:
        print(f"Bucket ready (HTTP {resp.status})")
except urllib.error.HTTPError as e:
    assert e.code == 409, f"bucket creation failed: {e.code} {e.read()}"
    print("Bucket already exists (HTTP 409)")
PYEOF

echo "==> Building kelson binary..."
cargo build -p kelson-server --bin kelson

echo "==> Running unit + chaos + HTTP E2E tests..."
cargo test --workspace -- --nocapture

export KELSON_S3_ENDPOINT="http://127.0.0.1:${S3_PORT}"
export KELSON_S3_BUCKET="${BUCKET}"
export KELSON_S3_ACCESS_KEY="kelsonadmin"
export KELSON_S3_SECRET_KEY="kelsonsecret123"
export KELSON_PG_URL="host=127.0.0.1 port=${PG_PORT} user=postgres password=kelsonpass dbname=kelson_dev"

echo "==> Running LIVE RustFS S3 + PostgreSQL 17 + Docker Sandbox + PG/S3 HTTP E2E tests..."
cargo test -p kelson-server --test live_infra -- --ignored --nocapture

echo "==> Running Python SDK E2E tests..."
PYTHONPATH=sdks/python python3 -m unittest discover -s sdks/python/tests -v

echo "==> Running Go SDK vet and E2E tests..."
(cd sdks/go && go vet ./... && go test -v ./...)

echo "==> Running TypeScript @kelsonfs/sdk build and E2E tests..."
./packages/pi-durable-env/node_modules/.bin/tsc -p sdks/typescript/tsconfig.json
node --test sdks/typescript/test/sdk.test.mjs sdks/typescript/test/unit_r2.test.mjs sdks/typescript/test/unit_w2.test.mjs sdks/typescript/test/redirect.test.mjs

echo "==> Running OFFICIAL Pi Durable ExecutionEnv conformance + integration suite (live PG17 + RustFS S3)..."
(cd packages/pi-durable-env && npm test)

echo "==> ALL LIVE VERIFICATION SUITES PASSED"
