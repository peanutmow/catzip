#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const binaryName = process.platform === 'win32' ? 'catzip.exe' : 'catzip';
const binary = path.join(__dirname, binaryName);

if (!fs.existsSync(binary)) {
  console.error(
    'catzip binary is missing. Reinstall with postinstall scripts enabled: npm install -g catzip'
  );
  process.exit(1);
}

const result = spawnSync(binary, process.argv.slice(2), { stdio: 'inherit' });
if (result.error) {
  console.error(result.error.message);
  process.exit(1);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status === null ? 1 : result.status);
