#!/usr/bin/env bash
# Reproducible Kelson GCP Nested-KVM + GCS 6-Workload Verification & Benchmark Script.
#
# Usage (Single GCP Nested-KVM VM running E1..E6 against GCS or local store):
#   STORE_URI="gs://<bucket>/kelson-bench-$(date +%s)" \
#   SLOT_PAIRS=8 ITERATIONS=10 \
#   ./scripts/bench_gcp_kvm.sh
#
# Usage (True 2-VM GCP Cross-Node Spot Evacuation for E6 + live E5 upload sink):
#   # On VM B (cold receiver, also runs ephemeral HTTP upload echo sink for E5):
#   MODE=e5-sink E5_SINK_PORT=18080 ./scripts/bench_gcp_kvm.sh &
#   # On VM A (runs E1..E5 + E6 checkpoint-save to real GCS):
#   MODE=node-a STORE_URI="gs://<bucket>/run1" E5_URL="http://<VM_B_PUBLIC_IP>:18080/upload" \
#     CPU_TEMPLATE="T2S" CHECKPOINT_ID="cp-spot-evac-1" ./scripts/bench_gcp_kvm.sh
#   # On VM B (cold resume from real GCS with empty local NVMe cache & zero local template):
#   MODE=node-b STORE_URI="gs://<bucket>/run1" \
#     CPU_TEMPLATE="T2S" CHECKPOINT_ID="cp-spot-evac-1" ./scripts/bench_gcp_kvm.sh
set -euo pipefail

MODE="${MODE:-all}"
WORK_DIR="${WORK_DIR:-/tmp/kelson-bench}"
OUT_JSON="${OUT_JSON:-/tmp/kelson-bench-results.json}"
FC_VERSION="${FC_VERSION:-v1.19.0}"
ITERATIONS="${ITERATIONS:-10}"
SLOT_PAIRS="${SLOT_PAIRS:-4}"
MEM_MIB="${MEM_MIB:-512}"
VCPU="${VCPU:-2}"
SOURCE_GB="${SOURCE_GB:-16}"
SCRATCH_GB="${SCRATCH_GB:-32}"
CPU_TEMPLATE="${CPU_TEMPLATE:-}"
CHECKPOINT_ID="${CHECKPOINT_ID:-cp-spot-evac-1}"
STORE_URI="${STORE_URI:-file://${WORK_DIR}/store}"
E5_URL="${E5_URL:-}"
E5_SINK_PORT="${E5_SINK_PORT:-18080}"
REPO_DIR="${REPO_DIR:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [[ -n "${BIN_DIR:-}" ]]; then
  RESOLVED_BIN_DIR="${BIN_DIR}"
elif [[ -x "${REPO_ROOT}/target/release/kelson-bench" ]]; then
  RESOLVED_BIN_DIR="${REPO_ROOT}/target/release"
else
  RESOLVED_BIN_DIR="${SCRIPT_DIR}"
fi

if [[ "${MODE}" == "e5-sink" ]]; then
  echo "=== Starting ephemeral E5 16 MiB streaming upload + DLP verification sink on 0.0.0.0:${E5_SINK_PORT} ==="
  exec python3 - "${E5_SINK_PORT}" <<'PYEOF'
import hashlib, http.server, json, sys

PORT = int(sys.argv[1])
FORBIDDEN = b"KELSON_FORBIDDEN_EXFIL_SPLIT_PH_"
STATE = {"uploads": [], "leaked_forbidden_count": 0}

class SinkHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):
        sys.stderr.write("[e5-sink] " + (fmt % args) + "\n")
    def do_GET(self):
        body = json.dumps(STATE).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        auth = self.headers.get("Authorization", "")
        h = hashlib.sha256()
        rem = length
        received = 0
        tail = b""
        leaked = False
        try:
            while rem > 0:
                chunk = self.rfile.read(min(65536, rem))
                if not chunk:
                    break
                received += len(chunk)
                rem -= len(chunk)
                h.update(chunk)
                window = tail + chunk
                if FORBIDDEN in window:
                    leaked = True
                tail = window[-len(FORBIDDEN):]
        except Exception as e:
            sys.stderr.write(f"[e5-sink] stream aborted after {received} bytes: {e}\n")
        if leaked:
            STATE["leaked_forbidden_count"] += 1
        rec = {
            "expected_bytes": length,
            "received_bytes": received,
            "complete": received == length,
            "sha256": h.hexdigest(),
            "saw_injected_secret": "sk-real-live-secret" in auth,
            "saw_placeholder": "kelson_ph_" in auth,
            "leaked_forbidden": leaked,
        }
        STATE["uploads"].append(rec)
        if received == length:
            body = json.dumps(rec).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

srv = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), SinkHandler)
srv.serve_forever()
PYEOF
fi

echo "=== [1/5] Installing host prerequisites ==="
sudo apt-get update -qq
if ! modinfo ublk_drv >/dev/null 2>&1; then
  sudo apt-get install -y -qq "linux-modules-extra-$(uname -r)"
fi
sudo apt-get install -y -qq squashfs-tools e2fsprogs util-linux curl jq tar ca-certificates python3

echo "=== [2/5] Enabling ublk_drv & checking hardware virtualization ==="
sudo modprobe ublk_drv
ls -la /dev/kvm /dev/ublk-control
KERNEL_RELEASE="$(uname -r)"
IO_URING_DISABLED="$(sysctl -n kernel.io_uring_disabled 2>/dev/null || echo unknown)"
CPU_MODEL="$(lscpu | awk -F: '/Model name/ {gsub(/^ +/, "", $2); print $2; exit}')"
VCPUS="$(nproc)"
echo "KERNEL=${KERNEL_RELEASE} CPU=${CPU_MODEL} VCPUS=${VCPUS} IO_URING_DISABLED=${IO_URING_DISABLED} MODE=${MODE} STORE_URI=${STORE_URI}"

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
if [[ ! -f "${WORK_DIR}/vmlinux" ]]; then
  curl -fsSL -o "${WORK_DIR}/vmlinux" "${S3}/${LATEST_KERNEL_KEY}"
fi
if [[ ! -f "${WORK_DIR}/ubuntu.squashfs" ]]; then
  curl -fsSL -o "${WORK_DIR}/ubuntu.squashfs" "${S3}/${LATEST_UBUNTU_KEY}"
fi

echo "=== [4/5] Building minimal guest rootfs with kelson-guest-agent PID 1 init ==="
if [[ ! -f "${WORK_DIR}/rootfs.ext4" ]]; then
  sudo rm -rf "${WORK_DIR}/squashfs-root" "${WORK_DIR}/rootfs.ext4"
  sudo unsquashfs -d "${WORK_DIR}/squashfs-root" "${WORK_DIR}/ubuntu.squashfs" >/dev/null
  sudo install -m 0755 "${RESOLVED_BIN_DIR}/kelson-guest-agent" "${WORK_DIR}/squashfs-root/usr/local/bin/kelson-guest-agent"
  sudo mkdir -p "${WORK_DIR}/squashfs-root/workspace" "${WORK_DIR}/squashfs-root/run/kelson-scratch"
  sudo tee "${WORK_DIR}/squashfs-root/sbin/kelson-init" >/dev/null <<'INIT_EOF'
#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /tmp /run /var/tmp /workspace /run/kelson-scratch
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
fi

echo "=== [5/5] Running kelson-bench (MODE=${MODE}, STORE_URI=${STORE_URI}) ==="
RAW_JSON="${WORK_DIR}/raw-bench-results.json"

BENCH_SUITE="${MODE}"
if [[ "${MODE}" == "node-a" ]]; then
  # On VM A in 2-VM mode, run E1..E5 and E6 save (caller can also pass MODE=e6-save directly).
  BENCH_SUITE="host-a"
elif [[ "${MODE}" == "node-b" ]]; then
  BENCH_SUITE="e6-resume"
fi

EXTRA_ARGS=()
if [[ -n "${CPU_TEMPLATE}" ]]; then
  EXTRA_ARGS+=(--cpu-template "${CPU_TEMPLATE}")
fi
if [[ -n "${REPO_DIR}" ]]; then
  EXTRA_ARGS+=(--repo-dir "${REPO_DIR}")
fi
if [[ -n "${E5_URL}" ]]; then
  EXTRA_ARGS+=(--e5-url "${E5_URL}")
fi

sudo -E "${RESOLVED_BIN_DIR}/kelson-bench" \
  --firecracker-bin "${WORK_DIR}/firecracker" \
  --kernel "${WORK_DIR}/vmlinux" \
  --rootfs "${WORK_DIR}/rootfs.ext4" \
  --ublkd-bin "${RESOLVED_BIN_DIR}/kelson-ublkd" \
  --work-dir "${WORK_DIR}/run" \
  --store-uri "${STORE_URI}" \
  --suite "${BENCH_SUITE}" \
  --iterations "${ITERATIONS}" \
  --slot-pairs "${SLOT_PAIRS}" \
  --mem-mib "${MEM_MIB}" \
  --vcpu "${VCPU}" \
  --source-gb "${SOURCE_GB}" \
  --scratch-gb "${SCRATCH_GB}" \
  --checkpoint-id "${CHECKPOINT_ID}" \
  --output "${RAW_JSON}" \
  "${EXTRA_ARGS[@]}"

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
echo "Saved enriched benchmark report to ${OUT_JSON}"
