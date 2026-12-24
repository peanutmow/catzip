'use strict';

// Downloads the official catzip binary for this platform from the GitHub
// release whose tag matches this npm package's version. The archive is
// verified against the release's SHA256SUMS before it is unpacked.

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const pkg = require('./package.json');

const TARGETS = {
  'darwin-arm64': { asset: 'catzip-macos-arm64.tar.gz', binary: 'catzip' },
  'darwin-x64': { asset: 'catzip-macos-x64.tar.gz', binary: 'catzip' },
  'linux-arm64': { asset: 'catzip-linux-arm64.tar.gz', binary: 'catzip' },
  'linux-x64': { asset: 'catzip-linux-x64.tar.gz', binary: 'catzip' },
  'win32-arm64': { asset: 'catzip-windows-arm64.zip', binary: 'catzip.exe' },
  'win32-x64': { asset: 'catzip-windows-x64.zip', binary: 'catzip.exe' },
};

async function download(url, destination) {
  const response = await fetch(url, {
    headers: { 'User-Agent': 'catzip-npm-installer' },
  });
  if (!response.ok) {
    throw new Error(`GET ${url} failed: ${response.status} ${response.statusText}`);
  }
  fs.writeFileSync(destination, Buffer.from(await response.arrayBuffer()));
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

async function main() {
  const key = `${process.platform}-${process.arch}`;
  const target = TARGETS[key];
  if (!target) {
    throw new Error(
      `Unsupported platform ${key}. catzip supports Windows, macOS, and Linux on x64 and ARM64.`
    );
  }

  const version = pkg.version;
  const base = `https://github.com/peanutmow/catzip/releases/download/v${version}`;
  const binDir = path.join(__dirname, 'bin');
  const output = path.join(binDir, target.binary);
  if (fs.existsSync(output)) return;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'catzip-'));
  try {
    const archive = path.join(tmp, target.asset);
    const sumsFile = path.join(tmp, 'SHA256SUMS');
    await download(`${base}/${target.asset}`, archive);
    await download(`${base}/SHA256SUMS`, sumsFile);

    const lines = fs.readFileSync(sumsFile, 'utf8').split(/\r?\n/);
    const line = lines.find((entry) => {
      const parts = entry.trim().split(/\s+/);
      return parts.length === 2 && parts[1].replace(/^\*/, '') === target.asset;
    });
    if (!line) throw new Error(`SHA256SUMS has no entry for ${target.asset}`);
    const expected = line.trim().split(/\s+/)[0].toLowerCase();
    const actual = sha256(archive);
    if (actual !== expected) {
      throw new Error(`checksum mismatch for ${target.asset}`);
    }

    if (process.platform === 'win32') {
      const quote = (value) => `'${value.replace(/'/g, "''")}'`;
      execFileSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          `Expand-Archive -LiteralPath ${quote(archive)} -DestinationPath ${quote(tmp)} -Force`,
        ],
        { stdio: 'inherit' }
      );
    } else {
      execFileSync('tar', ['-xzf', archive, '-C', tmp, target.binary], {
        stdio: 'inherit',
      });
    }

    const extracted = path.join(tmp, target.binary);
    if (!fs.existsSync(extracted)) {
      throw new Error(`archive did not contain ${target.binary}`);
    }
    fs.mkdirSync(binDir, { recursive: true });
    fs.copyFileSync(extracted, output);
    if (process.platform !== 'win32') fs.chmodSync(output, 0o755);
    console.log(`catzip ${version} installed`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(`catzip install failed: ${error.message}`);
  process.exit(1);
});
