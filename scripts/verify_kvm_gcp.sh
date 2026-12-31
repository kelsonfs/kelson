#!/usr/bin/env bash
set -euo pipefail

WORK_DIR="${WORK_DIR:-/tmp/kelson-kvm-verify}"
OUT_JSON="${OUT_JSON:-/tmp/kelson-kvm-results.json}"
FC_VERSION="${FC_VERSION:-v1.19.0}"
ITERATIONS="${ITERATIONS:-20}"
RUN_PI_CONFORMANCE="${RUN_PI_CONFORMANCE:-0}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [[ -n "${BIN_DIR:-}" ]]; then
  RESOLVED_BIN_DIR="${BIN_DIR}"
elif [[ -x "${REPO_ROOT}/target/release/kelson-kvm-bench" ]]; then
  RESOLVED_BIN_DIR="${REPO_ROOT}/target/release"
else
  RESOLVED_BIN_DIR="${SCRIPT_DIR}"
fi
if [[ -d "${REPO_ROOT}/packages/pi-durable-env" ]]; then
  PI_DIR="${REPO_ROOT}/packages/pi-durable-env"
else
  PI_DIR="${SCRIPT_DIR}/pi-durable-env"
fi

echo "=== [1/5] Installing host prerequisites ==="
sudo apt-get update -qq
if ! modinfo ublk_drv >/dev/null 2>&1; then
  sudo apt-get install -y -qq "linux-modules-extra-$(uname -r)"
fi
sudo apt-get install -y -qq squashfs-tools e2fsprogs util-linux curl jq tar ca-certificates

echo "=== [2/5] Enabling ublk_drv & checking hardware virtualization ==="
sudo modprobe ublk_drv
ls -la /dev/kvm /dev/ublk-control
KERNEL_RELEASE="$(uname -r)"
IO_URING_DISABLED="$(sysctl -n kernel.io_uring_disabled 2>/dev/null || echo unknown)"
CPU_MODEL="$(lscpu | awk -F: '/Model name/ {gsub(/^ +/, "", $2); print $2; exit}')"
VCPUS="$(nproc)"
echo "KERNEL=${KERNEL_RELEASE} CPU=${CPU_MODEL} VCPUS=${VCPUS} IO_URING_DISABLED=${IO_URING_DISABLED}"

mkdir -p "${WORK_DIR}"
cd "${WORK_DIR}"

echo "=== [3/5] Downloading Firecracker ${FC_VERSION} & CI guest kernel/rootfs ==="
if [[ ! -x "${WORK_DIR}/firecracker" ]]; then
  FC_TGZ="firecracker-${FC_VERSION}-x86_64.tgz"
  curl -fsSL -o "${FC_TGZ}" "https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/${FC_TGZ}"
  tar -xzf "${FC_TGZ}"
  cp "release-${FC_VERSION}-x86_64/firecracker-${FC_VERSION}-x86_64" "${WORK_DIR}/firecracker"
  chmod +x "${WORK_DIR}/firecracker"
fi
"${WORK_DIR}/firecracker" --version

S3="https://s3.amazonaws.com/spec.ccfc.min"
ARCH="x86_64"
LATEST_KERNEL_KEY=""
LATEST_UBUNTU_KEY=""
for PREFIX in "firecracker-ci/v1.19/" "firecracker-ci/v1.15/" "firecracker-ci/v1.14/" "firecracker-ci/v1.13/" "firecracker-ci/v1.12/" "firecracker-ci/v1.11/"; do
  K="$(curl -fsSL "${S3}?list-type=2&prefix=${PREFIX}${ARCH}/vmlinux-" \
    | grep -oP "(?<=<Key>)(${PREFIX}${ARCH}/vmlinux-[0-9]+\.[0-9]+\.[0-9]{1,3})(?=</Key>)" \
    | sort -V | tail -n 1 || true)"
  U="$(curl -fsSL "${S3}?list-type=2&prefix=${PREFIX}${ARCH}/ubuntu-" \
    | grep -oP "(?<=<Key>)(${PREFIX}${ARCH}/ubuntu-[0-9]+\.[0-9]+\.squashfs)(?=</Key>)" \
    | sort -V | tail -n 1 || true)"
  if [[ -n "${K}" && -n "${U}" ]]; then
    LATEST_KERNEL_KEY="${K}"
    LATEST_UBUNTU_KEY="${U}"
    break
  fi
done

if [[ -z "${LATEST_KERNEL_KEY}" || -z "${LATEST_UBUNTU_KEY}" ]]; then
  echo "ERROR: Could not discover Firecracker CI kernel/ubuntu squashfs artifacts" >&2
  exit 1
fi
echo "KERNEL_KEY=${LATEST_KERNEL_KEY}"
echo "UBUNTU_KEY=${LATEST_UBUNTU_KEY}"

if [[ ! -f "${WORK_DIR}/vmlinux" ]]; then
  curl -fsSL -o "${WORK_DIR}/vmlinux" "${S3}/${LATEST_KERNEL_KEY}"
fi
if [[ ! -f "${WORK_DIR}/ubuntu.squashfs" ]]; then
  curl -fsSL -o "${WORK_DIR}/ubuntu.squashfs" "${S3}/${LATEST_UBUNTU_KEY}"
fi

echo "=== [4/5] Building minimal guest rootfs with kelson-guest-agent PID 1 init ==="
sudo rm -rf "${WORK_DIR}/squashfs-root" "${WORK_DIR}/rootfs.ext4"
sudo unsquashfs -d "${WORK_DIR}/squashfs-root" "${WORK_DIR}/ubuntu.squashfs" >/dev/null
echo "Guest glibc:"
sudo chroot "${WORK_DIR}/squashfs-root" /lib/x86_64-linux-gnu/libc.so.6 2>/dev/null | head -n 1 || true

sudo install -m 0755 "${RESOLVED_BIN_DIR}/kelson-guest-agent" "${WORK_DIR}/squashfs-root/usr/local/bin/kelson-guest-agent"
sudo mkdir -p "${WORK_DIR}/squashfs-root/workspace"
sudo tee "${WORK_DIR}/squashfs-root/sbin/kelson-init" >/dev/null <<'INIT_EOF'
#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /tmp /run /var/tmp /workspace
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
mount -t tmpfs tmpfs /var/tmp 2>/dev/null || true
ip link set lo up 2>/dev/null || true
exec /usr/local/bin/kelson-guest-agent --vsock-port 5200 --privileged-guest
INIT_EOF
sudo chmod 0755 "${WORK_DIR}/squashfs-root/sbin/kelson-init"

ROOTFS_MB="$(sudo du -sm "${WORK_DIR}/squashfs-root" | awk '{print $1}')"
IMG_MB=$(( ROOTFS_MB + 256 ))
truncate -s "${IMG_MB}M" "${WORK_DIR}/rootfs.ext4"
sudo /sbin/mke2fs -t ext4 -d "${WORK_DIR}/squashfs-root" -F "${WORK_DIR}/rootfs.ext4" >/dev/null
sudo rm -rf "${WORK_DIR}/squashfs-root"

echo "=== [5/5] Running kelson-kvm-bench (all 4 real KVM + ublk + Firecracker suites, Phase 4) ==="
RAW_JSON="${WORK_DIR}/raw-results.json"
sudo "${RESOLVED_BIN_DIR}/kelson-kvm-bench" \
  --firecracker-bin "${WORK_DIR}/firecracker" \
  --kernel "${WORK_DIR}/vmlinux" \
  --rootfs "${WORK_DIR}/rootfs.ext4" \
  --ublkd-bin "${RESOLVED_BIN_DIR}/kelson-ublkd" \
  --work-dir "${WORK_DIR}/run" \
  --iterations "${ITERATIONS}" \
  --output "${RAW_JSON}"

jq --arg kernel "${KERNEL_RELEASE}" \
   --arg cpu "${CPU_MODEL}" \
   --argjson vcpus "${VCPUS}" \
   --arg fc_version "${FC_VERSION}" \
   --arg guest_kernel "${LATEST_KERNEL_KEY}" \
   --arg guest_rootfs "${LATEST_UBUNTU_KEY}" \
   --arg io_uring "${IO_URING_DISABLED}" \
   '{host: {kernel: $kernel, cpu: $cpu, vcpus: $vcpus, firecracker_version: $fc_version, guest_kernel_artifact: $guest_kernel, guest_rootfs_artifact: $guest_rootfs, io_uring_disabled: $io_uring}} + .' \
   "${RAW_JSON}" | sudo tee "${OUT_JSON}" >/dev/null
sudo chmod 0644 "${OUT_JSON}"
echo "Saved enriched report to ${OUT_JSON}"

if [[ "${RUN_PI_CONFORMANCE}" == "1" ]]; then
  echo "=== [Bonus] Running OFFICIAL Pi Durable 24/24 conformance LIVE on Firecracker + ublk + PG17 + RustFS S3 ==="
  if ! command -v docker >/dev/null 2>&1; then
    sudo apt-get install -y -qq docker.io
  fi
  if ! command -v node >/dev/null 2>&1 || [[ "$(node -v | sed 's/v//' | cut -d. -f1)" -lt 22 ]]; then
    curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - >/dev/null
    sudo apt-get install -y -qq nodejs >/dev/null
  fi
  sudo systemctl start docker || true

  S3_CONTAINER="kelson-kvm-s3"
  PG_CONTAINER="kelson-kvm-pg"
  S3_VOL="kelson-kvm-rustfs-data"
  cleanup_pi() {
    sudo docker rm -f "${S3_CONTAINER}" "${PG_CONTAINER}" >/dev/null 2>&1 || true
    sudo docker volume rm -f "${S3_VOL}" >/dev/null 2>&1 || true
  }
  trap cleanup_pi EXIT

  sudo docker rm -f "${S3_CONTAINER}" "${PG_CONTAINER}" >/dev/null 2>&1 || true
  sudo docker volume rm -f "${S3_VOL}" >/dev/null 2>&1 || true
  sudo docker volume create "${S3_VOL}" >/dev/null
  sudo docker run -d --name "${S3_CONTAINER}" -p 127.0.0.1:19000:9000 -v "${S3_VOL}:/data" \
    -e RUSTFS_ACCESS_KEY=kelsonadmin -e RUSTFS_SECRET_KEY=kelsonsecret123 -e RUSTFS_ADDRESS=:9000 -e RUSTFS_CONSOLE_ENABLE=false \
    rustfs/rustfs:latest /data >/dev/null
  sudo docker run -d --name "${PG_CONTAINER}" -p 127.0.0.1:15432:5432 \
    -e POSTGRES_PASSWORD=kelsonpass -e POSTGRES_DB=kelson_dev postgres:17-alpine >/dev/null

  S3_READY=0
  for i in $(seq 1 30); do
    if curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:19000/" | grep -qE '^(200|403|404)$'; then
      S3_READY=1
      break
    fi
    sleep 1
  done
  if [[ "${S3_READY}" != "1" ]]; then
    echo "ERROR: RustFS S3 did not become ready on port 19000" >&2
    exit 1
  fi
  PG_READY=0
  for i in $(seq 1 30); do
    if sudo docker exec "${PG_CONTAINER}" pg_isready -U postgres -d kelson_dev >/dev/null 2>&1; then
      PG_READY=1
      break
    fi
    sleep 1
  done
  if [[ "${PG_READY}" != "1" ]]; then
    echo "ERROR: PostgreSQL did not become ready on port 15432" >&2
    exit 1
  fi

  python3 - <<'PYEOF'
import datetime, hashlib, hmac, urllib.request, urllib.error
def sign(key, msg): return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()
now = datetime.datetime.now(datetime.timezone.utc)
amz_date, date_stamp = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
payload_hash = hashlib.sha256(b"").hexdigest()
host, path = "127.0.0.1:19000", "/kelson-dev"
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
    if hk != "host": req.add_header(hk, hv)
req.add_header("Authorization", auth)
try:
    with urllib.request.urlopen(req, timeout=10) as resp: print(f"Bucket ready ({resp.status})")
except urllib.error.HTTPError as e:
    assert e.code == 409, f"bucket failed: {e.code} {e.read()}"
PYEOF

  sudo rm -rf "${WORK_DIR}/fc-pi-runtime"
  sudo mkdir -p "${WORK_DIR}/fc-pi-runtime"

  (
    cd "${PI_DIR}"
    npm ci --no-audit --no-fund >/dev/null
    sudo env \
      "PATH=${PATH}" \
      KELSON_BIN="${RESOLVED_BIN_DIR}/kelson" \
      KELSON_COMPUTE_BACKEND="firecracker-ublk" \
      KELSON_FC_BIN="${WORK_DIR}/firecracker" \
      KELSON_FC_KERNEL="${WORK_DIR}/vmlinux" \
      KELSON_FC_ROOTFS="${WORK_DIR}/rootfs.ext4" \
      KELSON_UBLKD_BIN="${RESOLVED_BIN_DIR}/kelson-ublkd" \
      KELSON_FC_SLOTS="2" \
      KELSON_FC_WORK_DIR="${WORK_DIR}/fc-pi-runtime" \
      KELSON_PG_URL="host=127.0.0.1 port=15432 user=postgres password=kelsonpass dbname=kelson_dev" \
      KELSON_S3_ENDPOINT="http://127.0.0.1:19000" \
      KELSON_S3_BUCKET="kelson-dev" \
      KELSON_S3_ACCESS_KEY="kelsonadmin" \
      KELSON_S3_SECRET_KEY="kelsonsecret123" \
      npm test
  )
fi
