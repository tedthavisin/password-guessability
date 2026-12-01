// Compare the estimator's current scores with a saved snapshot, to see what a model change moved.
//
//   node scripts/check_scores.js            # table of passwords whose estimate changed
//   node scripts/check_scores.js --update   # save the current scores as the new snapshot
//
// The snapshot (data/score_snapshot.json) holds the passwords from the checkpoint report's tables
// and the examples shown in the page.
'use strict';
const fs = require('fs');
const path = require('path');
const ROOT = path.join(__dirname, '..');
const E = require(path.join(ROOT, 'prototype', 'estimator.js'));
E.init(require(path.join(ROOT, 'prototype', 'wordlists.js')));

const SNAPSHOT = path.join(ROOT, 'data', 'score_snapshot.json');
const PASSWORDS = [
  // Checkpoint, table 1 and the first-page table
  'password', 'P@ssw0rd!', 'Summer2024!', 'Dragon$2025', 'Jessica1990', 'qwerty12345', 'Tr0ub4dor&3',
  'correcthorsebatterystaple', 'blue-Otter-candle-91', 'qwerty123', 'kazteZ-rizwak-gibwy6', 'HelloWorld!',
  'OtterCowSnakeBootFrog', 'Xk9#mQ2$vL',
  // Checkpoint, table 2
  'Password', 'Password1', 'P@ssw0rd', 'P@ssw0rd1', 'P@ssw0rd1!',
  // Page examples and score_samples.js
  'iloveyou123', 'kT7#q',
];

const current = {};
for (const pw of PASSWORDS) {
  const est = E.estimate(pw);
  current[pw] = { log10: Math.round(est.overall.log10 * 100) / 100, weakest: est.overall.weakest, meter: est.conventional.label };
}

if (process.argv.includes('--update')) {
  fs.writeFileSync(SNAPSHOT, JSON.stringify(current, null, 2) + '\n');
  console.log(`saved ${PASSWORDS.length} scores to ${path.relative(ROOT, SNAPSHOT)}`);
  process.exit(0);
}
if (!fs.existsSync(SNAPSHOT)) {
  console.error('no snapshot yet: run with --update first');
  process.exit(1);
}
const saved = JSON.parse(fs.readFileSync(SNAPSHOT, 'utf8'));
const rows = [];
for (const pw of PASSWORDS) {
  const a = saved[pw], b = current[pw];
  if (!a) { rows.push(`| \`${pw}\` | (new) | ${E.formatGuesses(b.log10)} | | ${b.weakest} |`); continue; }
  const delta = b.log10 - a.log10;
  if (Math.abs(delta) < 0.005 && a.weakest === b.weakest) continue;
  rows.push(`| \`${pw}\` | ${E.formatGuesses(a.log10)} | ${E.formatGuesses(b.log10)} | ${delta >= 0 ? '+' : ''}${delta.toFixed(2)} | ${a.weakest} → ${b.weakest} |`);
}
if (!rows.length) { console.log('No changes from the snapshot.'); process.exit(0); }
console.log('| Password | Snapshot guesses | Now | Δ log10 | Weakest attack |');
console.log('| --- | --- | --- | --- | --- |');
rows.forEach((r) => console.log(r));
