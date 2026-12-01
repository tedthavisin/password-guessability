// Build prototype/evaldata.js: the two RockYou samples behind the "Breach dump" and "Evidence" tabs.
//
//   node scripts/build_eval_data.js [path/to/rockyou-withcount.txt]
//
// Inputs:  RockYou with usage counts (SecLists, Passwords/Leaked-Databases/rockyou-withcount.txt.tar.gz),
//          one "<count> <password>" per line, sorted by count, most used first.
// Outputs: prototype/evaldata.js, loaded by the prototype with a <script> tag.
//
// Ground truth comes from RockYou. The estimator's dictionaries come from a different source
// (the xato.net list + English words), so the tool is not graded against its own word list.
'use strict';
const fs = require('fs');
const path = require('path');
const readline = require('readline');

const ROOT = path.join(__dirname, '..');
const E = require(path.join(ROOT, 'prototype', 'estimator.js'));
E.init(require(path.join(ROOT, 'prototype', 'wordlists.js')));

const FILE = process.argv[2] || path.join(ROOT, 'data', 'raw', 'rockyou', 'rockyou-withcount.txt');
const OUT = path.join(ROOT, 'prototype', 'evaldata.js');
const SEED = 435;
const DUMP_ACCOUNTS = 10000; // accounts drawn for the breach-dump view
const EVIDENCE_POINTS = 2000; // distinct passwords drawn for the evidence scatter

function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(SEED);

function parse(line) {
  const m = /^ *(\d+) (.*)$/.exec(line);
  return m ? { count: +m[1], pw: m[2] } : null;
}

async function eachLine(fn) {
  const rl = readline.createInterface({ input: fs.createReadStream(FILE, { encoding: 'latin1' }), crlfDelay: Infinity });
  let i = 0;
  for await (const line of rl) { const p = parse(line); if (p) fn(p, i++); }
}

// Spearman rank correlation with average ranks for ties.
function avgRanks(v) {
  const idx = v.map((x, i) => i).sort((a, b) => v[a] - v[b]);
  const r = new Array(v.length);
  for (let i = 0; i < idx.length;) {
    let j = i;
    while (j + 1 < idx.length && v[idx[j + 1]] === v[idx[i]]) j++;
    for (let k = i; k <= j; k++) r[idx[k]] = (i + j) / 2 + 1;
    i = j + 1;
  }
  return r;
}
function spearman(x, y) {
  const rx = avgRanks(x), ry = avgRanks(y), n = x.length;
  const mx = rx.reduce((a, b) => a + b) / n, my = ry.reduce((a, b) => a + b) / n;
  let sxy = 0, sxx = 0, syy = 0;
  for (let i = 0; i < n; i++) { const dx = rx[i] - mx, dy = ry[i] - my; sxy += dx * dy; sxx += dx * dx; syy += dy * dy; }
  return sxy / Math.sqrt(sxx * syy);
}

async function main() {
  // Pass 1: counts per line, totals, tie groups.
  const counts = [];
  await eachLine((p) => counts.push(p.count));
  const lines = counts.length;
  const accounts = counts.reduce((a, b) => a + b, 0);
  let repeated = 0;
  while (repeated < lines && counts[repeated] >= 2) repeated++;
  console.log(`RockYou: ${accounts.toLocaleString()} accounts, ${lines.toLocaleString()} distinct, ${repeated.toLocaleString()} used 2+ times`);

  // Tie-averaged popularity rank of each line (1 = most used).
  const rankOf = new Float64Array(lines);
  for (let i = 0; i < lines;) {
    let j = i;
    while (j + 1 < lines && counts[j + 1] === counts[i]) j++;
    for (let k = i; k <= j; k++) rankOf[k] = (i + j) / 2 + 1;
    i = j + 1;
  }

  // Sample A: accounts drawn uniformly from all 32.6M, so popular passwords recur as often as in the breach.
  const draws = Array.from({ length: DUMP_ACCOUNTS }, () => Math.floor(rand() * accounts)).sort((a, b) => a - b);
  const dumpHits = new Map(); // line index -> accounts drawn
  let cum = 0, d = 0;
  for (let i = 0; i < lines && d < draws.length; i++) {
    cum += counts[i];
    while (d < draws.length && draws[d] < cum) { dumpHits.set(i, (dumpHits.get(i) || 0) + 1); d++; }
  }

  // Sample B: distinct passwords used 2+ times, spread evenly over log(rank) so head and tail both show.
  const evid = new Set();
  for (let k = 0; k < EVIDENCE_POINTS; k++) {
    const u = (k + rand()) / EVIDENCE_POINTS;
    evid.add(Math.min(repeated - 1, Math.floor(Math.exp(u * Math.log(repeated)))));
  }

  // Pass 2: fetch the passwords for the chosen lines.
  const want = new Map();
  await eachLine((p, i) => { if (dumpHits.has(i) || evid.has(i)) want.set(i, p.pw); });

  const score = (pw) => {
    const est = E.estimate(pw);
    return { g: Math.round(est.overall.log10 * 100) / 100, list: est.dictionary.rank ? 1 : 0, meter: est.conventional.score };
  };

  const dump = [];
  for (const [i, n] of dumpHits) {
    const s = score(want.get(i));
    dump.push([want.get(i), n, s.g, s.list, s.meter]);
  }
  const evidence = [];
  for (const i of [...evid].sort((a, b) => a - b)) {
    const pw = want.get(i);
    const s = score(pw);
    evidence.push([pw, counts[i], rankOf[i], s.g, s.meter, s.list]);
  }

  const rho = {
    ours: spearman(evidence.map((e) => e[2]), evidence.map((e) => e[3])),
    meter: spearman(evidence.map((e) => e[2]), evidence.map((e) => e[4])),
  };
  console.log(`dump sample: ${DUMP_ACCOUNTS} accounts, ${dump.length} distinct passwords`);
  console.log(`evidence: ${evidence.length} passwords; Spearman vs. RockYou rank: ours ${rho.ours.toFixed(3)}, meter ${rho.meter.toFixed(3)}`);

  const data = {
    source: 'RockYou (2009 breach), with usage counts, via SecLists',
    seed: SEED,
    rockyou: { accounts, distinct: lines, repeated },
    dump: { accounts: DUMP_ACCOUNTS, fields: ['password', 'accountsInSample', 'log10Guesses', 'inPublicList', 'meterScore'], rows: dump },
    evidence: { fields: ['password', 'rockyouCount', 'rockyouRank', 'log10Guesses', 'meterScore', 'inPublicList'], rows: evidence, spearman: rho },
  };
  fs.writeFileSync(OUT,
    '// Generated by scripts/build_eval_data.js. Do not edit by hand.\n' +
    '(function (root) {\n' +
    `  var data = ${JSON.stringify(data)};\n` +
    "  if (typeof module === 'object' && module.exports) module.exports = data;\n" +
    '  else root.EVAL_DATA = data;\n' +
    "})(typeof self !== 'undefined' ? self : this);\n");
  console.log(`wrote ${path.relative(ROOT, OUT)} (${(fs.statSync(OUT).size / 1e3).toFixed(0)} KB)`);
}

main().catch((e) => { console.error(e); process.exit(1); });
