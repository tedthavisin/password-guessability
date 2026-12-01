// Build prototype/evaldata.js: the RockYou samples behind the "Evidence" and "Breach dump" tabs.
//
//   node scripts/build_eval_data.js [--save-baseline] [--tune-out=file.json] [path/to/rockyou-withcount.txt]
//
// Inputs:  RockYou with usage counts (SecLists, Passwords/Leaked-Databases/rockyou-withcount.txt.tar.gz),
//          one "<count> <password>" per line, sorted by count, most used first.
// Outputs: prototype/evaldata.js, loaded by the prototype with a <script> tag.
//          With --save-baseline, also data/eval_baseline.json: the current model's scores, kept so later
//          versions of the model can be compared with it on the same samples.
//          With --tune-out, also the tuning sample's rows, for looking at where the model goes wrong.
//
// Ground truth comes from RockYou. The estimator's dictionaries come from other sources
// (the xato.net list, English and Spanish words, US first names), so the tool is not graded against its own list.
//
// Two evidence samples are drawn:
//   tune: the sample looked at password by password while improving the rule-based model.
//   test: a held-out sample, disjoint from tune, used only for the reported numbers.
'use strict';
const fs = require('fs');
const path = require('path');
const readline = require('readline');

const ROOT = path.join(__dirname, '..');
const E = require(path.join(ROOT, 'prototype', 'estimator.js'));
E.init(require(path.join(ROOT, 'prototype', 'wordlists.js')));

const args = process.argv.slice(2);
const SAVE_BASELINE = args.includes('--save-baseline');
const FILE = args.find((a) => !a.startsWith('--')) || path.join(ROOT, 'data', 'raw', 'rockyou', 'rockyou-withcount.txt');
const OUT = path.join(ROOT, 'prototype', 'evaldata.js');
const BASELINE = path.join(ROOT, 'data', 'eval_baseline.json');

const SEED = 435;        // breach-dump sample, then the tuning sample (same random stream as the first version)
const TEST_SEED = 2026;  // held-out sample
const DUMP_ACCOUNTS = 10000; // accounts drawn for the breach-dump view
// Draws spread evenly over log(rank). Near the top of the list several draws land on the same rank,
// so each sample ends up with fewer distinct passwords than draws.
const TUNE_DRAWS = 2000;
const TEST_DRAWS = 3000;

function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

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

// Evidence rows: [password, rockyouCount, rockyouRank, log10Guesses, meterScore, inPublicList]
const round3 = (v) => Math.round(v * 1000) / 1000;
const rhoOurs = (rs) => spearman(rs.map((r) => r[2]), rs.map((r) => r[3]));
const rhoMeter = (rs) => spearman(rs.map((r) => r[2]), rs.map((r) => r[4]));

// 95% bootstrap interval for (ours - meter): resample passwords with replacement, fixed seed.
function diffInterval(rs, reps = 1000) {
  const rand = mulberry32(7);
  const diffs = [];
  for (let b = 0; b < reps; b++) {
    const s = Array.from({ length: rs.length }, () => rs[Math.floor(rand() * rs.length)]);
    diffs.push(rhoOurs(s) - rhoMeter(s));
  }
  diffs.sort((a, b) => a - b);
  return [round3(diffs[Math.floor(reps * 0.025)]), round3(diffs[Math.ceil(reps * 0.975) - 1])];
}

function rhoGroups(rows, withInterval) {
  const group = (rs) => Object.assign(
    { n: rs.length, ours: round3(rhoOurs(rs)), meter: round3(rhoMeter(rs)) },
    withInterval ? { diff95: diffInterval(rs) } : {});
  return { all: group(rows), inList: group(rows.filter((r) => r[5])), notInList: group(rows.filter((r) => !r[5])) };
}

function logRankSample(rand, draws, repeated, exclude) {
  const out = new Set();
  for (let k = 0; k < draws; k++) {
    const u = (k + rand()) / draws;
    const i = Math.min(repeated - 1, Math.floor(Math.exp(u * Math.log(repeated))));
    if (!exclude || !exclude.has(i)) out.add(i);
  }
  return out;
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

  const rand = mulberry32(SEED);

  // Breach-dump sample: accounts drawn uniformly from all 32.6M, so popular passwords recur as often as in the breach.
  const draws = Array.from({ length: DUMP_ACCOUNTS }, () => Math.floor(rand() * accounts)).sort((a, b) => a - b);
  const dumpHits = new Map(); // line index -> accounts drawn
  let cum = 0, d = 0;
  for (let i = 0; i < lines && d < draws.length; i++) {
    cum += counts[i];
    while (d < draws.length && draws[d] < cum) { dumpHits.set(i, (dumpHits.get(i) || 0) + 1); d++; }
  }

  // Evidence samples: distinct passwords used 2+ times, spread evenly over log(rank) so head and tail both show.
  // The held-out sample leaves out everything in the tuning sample, so it is disjoint by construction.
  // (The most popular ~100 passwords are therefore only in the tuning sample.)
  const tune = logRankSample(rand, TUNE_DRAWS, repeated);
  const test = logRankSample(mulberry32(TEST_SEED), TEST_DRAWS, repeated, tune);

  // Pass 2: fetch the passwords for the chosen lines.
  const want = new Map();
  await eachLine((p, i) => { if (dumpHits.has(i) || tune.has(i) || test.has(i)) want.set(i, p.pw); });

  const score = (pw) => {
    const est = E.estimate(pw);
    return { g: Math.round(est.overall.log10 * 100) / 100, list: est.dictionary.rank ? 1 : 0, meter: est.conventional.score };
  };

  const dump = [];
  for (const [i, n] of dumpHits) {
    const s = score(want.get(i));
    dump.push([want.get(i), n, s.g, s.list, s.meter]);
  }
  const evidenceRows = (set) => [...set].sort((a, b) => a - b).map((i) => {
    const pw = want.get(i), s = score(pw);
    return [pw, counts[i], rankOf[i], s.g, s.meter, s.list];
  });
  const tuneRows = evidenceRows(tune), testRows = evidenceRows(test);
  const tuneOut = args.find((a) => a.startsWith('--tune-out='));
  if (tuneOut) fs.writeFileSync(tuneOut.slice(11), JSON.stringify(tuneRows));
  const rho = { tune: rhoGroups(tuneRows, false), test: rhoGroups(testRows, true) };

  const fmt = (g) => `ours ${g.ours.toFixed(2)} vs meter ${g.meter.toFixed(2)} (n=${g.n}` +
    (g.diff95 ? `, difference 95% CI ${g.diff95[0].toFixed(2)} to ${g.diff95[1].toFixed(2)})` : ')');
  console.log(`dump sample: ${DUMP_ACCOUNTS} accounts, ${dump.length} distinct passwords`);
  for (const k of ['tune', 'test']) {
    console.log(`${k}: all ${fmt(rho[k].all)}; in list ${fmt(rho[k].inList)}; not in list ${fmt(rho[k].notInList)}`);
  }

  if (SAVE_BASELINE) {
    fs.writeFileSync(BASELINE, JSON.stringify({
      note: 'Spearman rho of the model as of the project checkpoint (Nov 15), on the same samples. Written by build_eval_data.js --save-baseline.',
      seeds: { tune: SEED, test: TEST_SEED }, rho,
    }, null, 2) + '\n');
    console.log(`wrote ${path.relative(ROOT, BASELINE)}`);
  }
  let baseline = null;
  if (fs.existsSync(BASELINE)) {
    const b = JSON.parse(fs.readFileSync(BASELINE, 'utf8'));
    const same = b.seeds.tune === SEED && b.seeds.test === TEST_SEED && b.rho.test.all.n === rho.test.all.n && b.rho.tune.all.n === rho.tune.all.n;
    if (same) baseline = b.rho;
    else console.warn('warning: data/eval_baseline.json was made on different samples; not included');
  }

  const data = {
    source: 'RockYou (2009 breach), with usage counts, via SecLists',
    seeds: { dumpAndTune: SEED, test: TEST_SEED },
    rockyou: { accounts, distinct: lines, repeated },
    dump: { accounts: DUMP_ACCOUNTS, fields: ['password', 'accountsInSample', 'log10Guesses', 'inPublicList', 'meterScore'], rows: dump },
    evidence: {
      fields: ['password', 'rockyouCount', 'rockyouRank', 'log10Guesses', 'meterScore', 'inPublicList'],
      rows: testRows, // the held-out sample; the charts show these
      rho, baseline,
    },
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
