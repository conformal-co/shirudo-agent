// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// SemVer's order of two versions: node-semver, which npm uses. A string
// it does not parse strictly (1.0, a fourth number) is "invalid".
const dir = '/usr/local/lib/node_modules/npm/node_modules/semver';
const semver = require(dir);
console.log('# node-semver ' + require(dir + '/package.json').version + ' compare');
const lines = require('fs').readFileSync(0, 'utf8').split('\n');
for (const line of lines) {
  if (line === '') continue;
  const [a, b] = line.split('\t');
  if (!semver.valid(a) || !semver.valid(b)) console.log('invalid');
  else console.log(semver.compare(a, b));
}
