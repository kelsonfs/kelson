#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const pkg = require("../package.json");
const REPO = process.env.KELSON_REPO || "kelsonfs/kelson";
const EXPLICIT_VERSION = (process.env.KELSON_VERSION || "").trim();
const rawVersion = EXPLICIT_VERSION || `v${pkg.version}`;
const VERSION = /^[0-9]/.test(rawVersion) ? `v${rawVersion}` : rawVersion;
const IS_WIN = process.platform === "win32";
const IS_LINUX = process.platform === "linux";
const BIN_NAME = IS_WIN ? "kelson.exe" : "kelson";

function validateTag(tag) {
  if (!/^v?[0-9A-Za-z._-]+$/.test(tag) || tag.includes("..")) {
    throw new Error(`Invalid release tag: ${tag}`);
  }
}

function targetTriple() {
  const osMap = {
    linux: "unknown-linux-gnu",
    darwin: "apple-darwin",
    win32: "pc-windows-msvc",
  };
  const osPart = osMap[process.platform];
  if (!osPart) {
    throw new Error(`Unsupported platform: ${process.platform} ${process.arch}`);
  }
  let arch;
  if (process.platform === "win32" && process.arch === "arm64") {
    // Ship x86_64 Windows binary (runs under Windows ARM64 emulation).
    arch = "x86_64";
  } else {
    const archMap = { x64: "x86_64", arm64: "aarch64" };
    arch = archMap[process.arch];
  }
  if (!arch) {
    throw new Error(`Unsupported platform: ${process.platform} ${process.arch}`);
  }
  return `${arch}-${osPart}`;
}

function looksLikeNpmShim(dir, cand) {
  const normDir = dir.split(path.sep).join("/");
  if (normDir.includes("/node_modules/.bin")) {
    return true;
  }
  if (IS_WIN) {
    const stem = cand.replace(/\.exe$/i, "");
    for (const ext of [".cmd", ".ps1"]) {
      const shim = stem + ext;
      if (fs.existsSync(shim)) {
        try {
          const text = fs.readFileSync(shim, "utf8");
          if (text.includes("kelson-cli") || text.includes("kelson.js")) {
            return true;
          }
        } catch {
          // Ignore unreadable shim files.
        }
      }
    }
  }
  return false;
}

function findInPath() {
  if (process.env.KELSON_LAUNCHER_ACTIVE === "1") {
    return null;
  }
  const selfResolved = fs.realpathSync(__filename);
  const dirs = (process.env.PATH || "").split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    const cand = path.join(dir, BIN_NAME);
    try {
      const st = fs.statSync(cand);
      if (!st.isFile()) continue;
      if (!IS_WIN && (st.mode & 0o111) === 0) continue;
      if (fs.realpathSync(cand) === selfResolved) continue;
      if (looksLikeNpmShim(dir, cand)) continue;
      return cand;
    } catch {
      continue;
    }
  }
  return null;
}

function cacheDir() {
  validateTag(VERSION);
  const home = process.env.KELSON_HOME || path.join(os.homedir(), ".kelson");
  return path.join(home, "bin", VERSION);
}

function atomicInstallFile(src, dest, makeExec) {
  const tmp = `${dest}.tmp-${process.pid}`;
  fs.copyFileSync(src, tmp);
  if (makeExec && !IS_WIN) {
    fs.chmodSync(tmp, 0o755);
  }
  fs.renameSync(tmp, dest);
}

function findExpectedChecksum(sumsText, archiveName) {
  for (const rawLine of sumsText.split(/\r?\n/)) {
    const m = /^([0-9a-f]{64})\s+\*?(.+)$/i.exec(rawLine.trim());
    if (m && m[2].trim() === archiveName) {
      return m[1].toLowerCase();
    }
  }
  return null;
}

async function downloadAndVerify(target, destDir) {
  validateTag(VERSION);
  const verNoV = VERSION.replace(/^v/, "");
  const ext = IS_WIN ? "zip" : "tar.gz";
  const archiveName = `kelson-${verNoV}-${target}.${ext}`;
  const baseUrl = `https://github.com/${REPO}/releases/download/${VERSION}`;

  process.stderr.write(`kelson: downloading ${archiveName} (${VERSION})...\n`);
  const sumsRes = await fetch(`${baseUrl}/SHA256SUMS.txt`);
  if (!sumsRes.ok) {
    throw new Error(`Failed to fetch SHA256SUMS.txt: HTTP ${sumsRes.status}`);
  }
  const sumsText = await sumsRes.text();
  const expected = findExpectedChecksum(sumsText, archiveName);
  if (!expected) {
    throw new Error(`Checksum entry missing for ${archiveName}`);
  }

  const binRes = await fetch(`${baseUrl}/${archiveName}`);
  if (!binRes.ok) {
    throw new Error(`Failed to download ${archiveName}: HTTP ${binRes.status}`);
  }
  const buf = Buffer.from(await binRes.arrayBuffer());
  const actual = crypto.createHash("sha256").update(buf).digest("hex");
  if (actual !== expected) {
    throw new Error(
      `SHA-256 mismatch for ${archiveName}: expected ${expected}, got ${actual}`,
    );
  }

  fs.mkdirSync(destDir, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kelson-cli-"));
  const archivePath = path.join(tmpDir, archiveName);
  fs.writeFileSync(archivePath, buf);

  try {
    if (IS_WIN) {
      const ps = spawnSync(
        "powershell",
        [
          "-NoProfile",
          "-Command",
          "Expand-Archive -LiteralPath $env:KELSON_ARCHIVE -DestinationPath $env:KELSON_DEST -Force",
        ],
        {
          stdio: ["ignore", process.stderr, process.stderr],
          env: {
            ...process.env,
            KELSON_ARCHIVE: archivePath,
            KELSON_DEST: tmpDir,
          },
        },
      );
      if (ps.status !== 0) throw new Error("Failed to extract Windows zip archive");
    } else {
      const tar = spawnSync("tar", ["-xzf", archivePath, "-C", tmpDir], {
        stdio: ["ignore", process.stderr, process.stderr],
      });
      if (tar.status !== 0) throw new Error("Failed to extract tarball archive");
    }

    const extractRoot = path.join(tmpDir, `kelson-${verNoV}-${target}`);
    const extracted = path.join(extractRoot, BIN_NAME);
    if (!fs.existsSync(extracted)) {
      throw new Error(`Expected binary missing at ${extracted}`);
    }
    const destBin = path.join(destDir, BIN_NAME);
    atomicInstallFile(extracted, destBin, true);

    if (IS_LINUX) {
      for (const companion of ["kelson-ublkd", "kelson-guest-agent"]) {
        const compSrc = path.join(extractRoot, companion);
        if (fs.existsSync(compSrc)) {
          atomicInstallFile(compSrc, path.join(destDir, companion), true);
        }
      }
    }
    return destBin;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function resolveBinary() {
  if (process.env.KELSON_BIN && fs.existsSync(process.env.KELSON_BIN)) {
    return process.env.KELSON_BIN;
  }
  validateTag(VERSION);
  const destDir = cacheDir();
  const cached = path.join(destDir, BIN_NAME);
  if (fs.existsSync(cached)) return cached;

  if (!EXPLICIT_VERSION) {
    const existing = findInPath();
    if (existing) return existing;
  }

  return downloadAndVerify(targetTriple(), destDir);
}

(async () => {
  const bin = await resolveBinary();
  const env = { ...process.env, KELSON_LAUNCHER_ACTIVE: "1" };
  const res = spawnSync(bin, process.argv.slice(2), { stdio: "inherit", env });
  if (res.error) throw res.error;
  process.exit(res.status === null ? 1 : res.status);
})().catch((err) => {
  process.stderr.write(`kelson launcher error: ${err.message}\n`);
  process.exit(1);
});
