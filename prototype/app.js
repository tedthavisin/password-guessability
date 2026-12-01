/* app.js: UI for the four views (Password, Compare, Breach dump, Evidence). */
(function () {
  'use strict';
  const E = window.Estimator;
  const EV = window.EVAL_DATA;
  E.init(window.WORDLISTS);

  const $ = (id) => document.getElementById(id);
  const state = Object.assign({}, E.DEFAULT_SCENARIO);
  const TABS = ['password', 'compare', 'dump', 'evidence'];
  let tab = TABS.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'password';

  const MODELS = [
    { key: 'bruteforce', name: 'Brute force', desc: 'every string over its character set, shortest first' },
    { key: 'dictionary', name: 'Dictionary', desc: 'leaked-password list, most common first' },
    { key: 'rules', name: 'Rule-based', desc: 'words + mangling, digits, years, patterns' },
  ];
  const MODEL_NAME = { bruteforce: 'brute force', dictionary: 'dictionary attack', rules: 'rule-based attack' };
  const EXAMPLES = ['P@ssw0rd!', 'Summer2024!', 'iloveyou123', 'correcthorsebatterystaple', 'Xk9#mQ2$vL', 'blue-Otter-candle-91'];
  const TICKS = [[1, 'instant'], [60, '1 min'], [3600, '1 hour'], [86400, '1 day'], [31557600, '1 year'], [3155760000, '100 yr+']];
  const TICKS_COMPACT = [[1, '1 s'], [3600, '1 hr'], [31557600, '1 yr'], [3155760000, '100 yr']];
  const METER_NAMES = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'];
  const YEAR = 31557600;

  // ---- helpers -----------------------------------------------------------------
  const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const factorial = (k) => (k <= 1 ? 1 : k * factorial(k - 1));
  const meterName = (score) => METER_NAMES[Math.min(score, 4)];
  const sci = (x) => {
    if (x < 1000) return x < 1 ? x.toPrecision(2) : Math.round(x).toLocaleString('en-US');
    const e = Math.floor(Math.log10(x));
    return `${(x / Math.pow(10, e)).toFixed(1)} × 10^${e}`;
  };
  const pct = (v) => (v === 0 ? '0%' : v < 0.001 ? '<0.1%' : v < 0.1 ? `${(v * 100).toFixed(1)}%`
    : v > 0.999 && v < 1 ? '>99.9%' : `${Math.round(v * 100)}%`);
  function riskColor(seconds) {
    const t = E.safety(seconds);
    return `hsl(${Math.round(t * 125)}, 68%, ${t > 0.45 && t < 0.7 ? 40 : 44}%)`;
  }
  const timeText = (t, key) => (t[key].lookup ? 'instantly (lookup)' : E.formatSeconds(t[key].seconds));

  // ---- tabs ----------------------------------------------------------------------
  function setTab(t) {
    tab = t;
    document.querySelectorAll('.tab').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === t)));
    document.querySelectorAll('[data-tabs]').forEach((el) => { el.hidden = !el.dataset.tabs.split(' ').includes(t); });
    try { if (location.hash.slice(1) !== t) history.replaceState(null, '', `#${t}`); } catch (e) { /* sandboxed or file:// quirks */ }
    render();
  }
  document.querySelector('.tabs').addEventListener('click', (e) => {
    const b = e.target.closest('.tab'); if (b) setTab(b.dataset.tab);
  });

  // ---- threat model controls --------------------------------------------------------
  for (const [k, h] of Object.entries(E.HASHES)) {
    const o = document.createElement('option'); o.value = k; o.textContent = h.label; $('hash').appendChild(o);
  }
  $('hash').value = state.hash;
  $('accounts').value = String(state.accounts);
  $('gpus').value = String(state.gpus);

  function bindSeg(id, onPick) {
    $(id).addEventListener('click', (e) => {
      const b = e.target.closest('button');
      if (!b || b.disabled) return;
      onPick(b.dataset.v); render();
    });
  }
  bindSeg('mode', (v) => { state.mode = v; });
  bindSeg('salt', (v) => { state.salted = v === '1'; });
  $('hash').addEventListener('change', (e) => { state.hash = e.target.value; render(); });
  $('accounts').addEventListener('change', (e) => { state.accounts = +e.target.value; render(); });
  $('gpus').addEventListener('change', (e) => { state.gpus = +e.target.value; render(); });

  function setSeg(id, value, disabledAll) {
    $(id).querySelectorAll('button').forEach((b) => {
      b.setAttribute('aria-pressed', String(b.dataset.v === value)); b.disabled = !!disabledAll;
    });
  }

  function renderControls() {
    const sc = E.resolveScenario(state);
    const offline = state.mode === 'offline';
    const h = E.HASHES[state.hash];
    setSeg('mode', state.mode);
    $('hash').disabled = !offline;
    $('gpus').disabled = !offline;
    setSeg('salt', sc.salted === null ? '' : sc.salted ? '1' : '0', !offline || h.salt !== 'choice');
    $('accounts').disabled = !offline || !sc.salted;
    $('mode-hint').textContent = offline ? 'Stolen hash database: no lockout applies' : `${E.ONLINE[state.mode].note} against the live login`;
    $('hash-hint').textContent = offline ? (h.note || `${sci(h.rate)} guesses/s per GPU`) : 'Not used online: the server hashes';
    $('salt-hint').textContent = !offline ? 'Not used online'
      : h.salt === 'always' ? `${h.label.split(' ')[0]} always salts`
      : h.salt === 'never' ? 'NTLM is never salted'
      : sc.salted ? 'Each account must be attacked separately' : 'One guess tests every account; lookup tables work';
    $('accounts-hint').textContent = offline && sc.salted ? 'Salt multiplies the work by this many accounts'
      : offline ? 'Unsalted: size of the dump costs nothing extra' : 'Not used online';
    $('gpus-hint').textContent = offline ? 'Speeds from hashcat benchmarks' : 'Not used online';
    $('rate-line').innerHTML = `Attacker speed against <i>one</i> account: <b>${sci(sc.rate)} guesses/second</b> · ${esc(sc.label)}`;
  }

  // ---- spectrum rows (shared by Password and Compare) -----------------------------------
  function buildSpectrum(container, prefix, compact) {
    const row = (id, name, desc, extra) => `
      <div class="row ${extra || ''}" id="${prefix}-${id}">
        <div class="name">${name}${compact ? '' : `<small>${desc}</small>`}</div>
        <div class="track"><div class="marker"></div></div>
        <div class="time">–</div>
      </div>`;
    container.innerHTML = MODELS.map((m) => row(m.key, m.name, m.desc)).join('') +
      row('overall', 'Overall', 'anchored by the worst case', 'overall') +
      `<div class="scale"><div></div><div class="ticks">${(compact ? TICKS_COMPACT : TICKS).map(([s, l]) =>
        `<span style="left:${(E.safety(s) * 100).toFixed(1)}%">${l}</span>`).join('')}</div><div></div></div>`;
  }

  function fillSpectrum(prefix, est, t) {
    MODELS.forEach((m) => {
      const row = $(`${prefix}-${m.key}`);
      const s = t[m.key].seconds;
      const none = m.key === 'rules' && !!est.rules.none;
      row.classList.toggle('na', s === Infinity || none);
      row.querySelector('.marker').style.left = `${(E.safety(s) * 100).toFixed(1)}%`;
      row.querySelector('.time').textContent = m.key === 'dictionary' && s === Infinity ? 'not in list'
        : none ? 'no pattern found' : timeText(t, m.key);
    });
    const ov = $(`${prefix}-overall`);
    ov.classList.remove('na');
    ov.querySelector('.marker').style.left = `${(E.safety(t.overall.seconds) * 100).toFixed(1)}%`;
    ov.querySelector('.marker').style.borderColor = riskColor(t.overall.seconds);
    ov.querySelector('.time').textContent = t.overall.lookup ? 'instantly (lookup)' : E.formatSeconds(t.overall.seconds);
  }

  function clearSpectrum(prefix) {
    [...MODELS.map((m) => m.key), 'overall'].forEach((k) => {
      const row = $(`${prefix}-${k}`);
      row.classList.toggle('na', k !== 'overall');
      row.querySelector('.time').textContent = '–';
      row.querySelector('.marker').style.left = '0%';
      row.querySelector('.marker').style.borderColor = '';
    });
  }

  function verdictText(est, t) {
    const big = t.overall.lookup ? 'Cracked instantly' : E.verdict(t.overall.seconds);
    const sub = (t.overall.lookup ? 'lookup-table hit (unsalted, already in public lists)'
      : (t.overall.seconds >= 1 ? `${E.formatSeconds(t.overall.seconds)} · ` : '') + `${E.formatGuesses(est.overall.log10)} guesses`) +
      ` · weakest link: ${MODEL_NAME[t.overall.weakest]}`;
    return { big, sub };
  }

  function fillMeter(el, score) {
    const color = score >= 4 ? 'var(--ok)' : score >= 2 ? '#f9a825' : 'var(--danger)';
    el.style.setProperty('--m-color', color);
    el.querySelectorAll('i').forEach((x, i) => x.classList.toggle('on', i < Math.max(score, 1)));
    return color;
  }

  // ---- Password view -------------------------------------------------------------------------
  EXAMPLES.forEach((ex) => {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'chip'; b.textContent = ex;
    b.addEventListener('click', () => { $('pw').value = ex; resetBreach(); render(); });
    $('examples').appendChild(b);
  });
  buildSpectrum($('rows'), 'row', false);
  $('pw').addEventListener('input', () => { resetBreach(); render(); });
  $('toggle').addEventListener('click', () => {
    const show = $('pw').type === 'password';
    $('pw').type = show ? 'text' : 'password';
    $('toggle').textContent = show ? 'Hide' : 'Show';
    $('toggle').setAttribute('aria-pressed', String(show));
  });

  function renderPassword() {
    const pw = $('pw').value;
    if (!pw) {
      $('v-main').style.removeProperty('--v-color');
      $('v-big').textContent = 'Type a password'; $('v-sub').innerHTML = '&nbsp;';
      $('meter').querySelectorAll('i').forEach((el) => el.classList.remove('on'));
      $('meter-label').innerHTML = '&nbsp;'; $('clash').classList.remove('show');
      ['r-bf', 'r-g', 'r-c'].forEach((id) => { $(id).textContent = '–'; $(`${id}-d`).innerHTML = '&nbsp;'; });
      clearSpectrum('row');
      $('pieces').innerHTML = '<span class="empty">Type a password to see its structure.</span>';
      $('advice').innerHTML = '<tbody><tr><td class="empty">Type a password to see which changes help.</td></tr></tbody>';
      adviceRows = [];
      return;
    }
    const est = E.estimate(pw);
    const t = E.times(est, state);
    const v = verdictText(est, t);
    $('v-main').style.setProperty('--v-color', riskColor(t.overall.seconds));
    $('v-big').textContent = v.big;
    $('v-sub').textContent = v.sub;

    const cm = est.conventional;
    const mColor = fillMeter($('meter'), cm.score);
    $('meter-label').textContent = cm.label; $('meter-label').style.color = mColor;
    const clash = cm.score >= 3 && t.overall.seconds < 86400;
    $('clash').classList.toggle('show', clash);
    if (clash) {
      $('clash').textContent = `The conventional meter rates this “${cm.label}”, but a ${MODEL_NAME[t.overall.weakest]} reaches it ` +
        `in about ${E.formatGuesses(est.overall.log10)} guesses (${E.formatSeconds(t.overall.seconds)} under this threat model).`;
    }

    $('r-bf').textContent = E.formatSeconds(t.bruteforce.seconds);
    $('r-bf-d').textContent = `${est.bruteforce.charset}-character set, length ${est.bruteforce.length} → ${E.formatGuesses(est.bruteforce.log10)} guesses`;
    $('r-g').textContent = E.formatGuesses(est.overall.log10);
    $('r-g-d').textContent = `minimum over 3 models (${MODEL_NAME[est.overall.weakest]})`;
    const d = est.dictionary;
    const base = est.rules.segments.find((s) => s.kind === 'word');
    if (d.rank) {
      $('r-c').textContent = `#${d.rank.toLocaleString('en-US')}`;
      $('r-c-d').textContent = `of the ${d.listSize.toLocaleString('en-US')} most common leaked passwords`;
    } else {
      $('r-c').textContent = 'Not in list';
      $('r-c-d').textContent = base && !est.rules.none ? `but built from ${base.label.replace(/ ×.*$/, '')}`
        : `not among the ${d.listSize.toLocaleString('en-US')} most common`;
    }

    fillSpectrum('row', est, t);

    if (est.rules.none) {
      $('pieces').innerHTML = '<span class="empty">No dictionary word, year, sequence or keyboard pattern found, so the rule-based attack has no shortcut. It falls back to brute force.</span>';
    } else {
      const parts = est.rules.segments.map((s) =>
        `<div class="piece"><code>${esc(s.token)}</code><div>${esc(s.label)}</div><div>≈ ${E.formatGuesses(s.log10)} guesses${s.floored ? ' (minimum per piece)' : ''}</div></div>`);
      const k = est.rules.orderFactor;
      const after = est.rules.segments[0].kind === 'lead-in' ? ' after the lead-in' : '';
      if (k > 1) parts.push(`<div class="piece"><code>${k}!</code><div>orderings of the ${k} pieces${after}</div><div>× ${factorial(k).toLocaleString('en-US')}</div></div>`);
      $('pieces').innerHTML = parts.join('<span class="op">×</span>') +
        `<span class="op">=</span><div class="piece"><code>${E.formatGuesses(est.rules.log10)}</code><div>guesses in total</div></div>`;
    }
    renderAdvice(pw, est);
  }

  // ---- "What would actually make it stronger" ------------------------------------------------------
  // Each edit is applied to the password and scored by the same estimator. Random edits use a PRNG
  // seeded by the password, so the table stays put while the threat model changes.
  const ADVICE_SAMPLES = 7;
  const RANDOM_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&*+-=?@^_~';
  const LOOKALIKE = { a: '@', o: '0', e: '3', s: '$' };
  const THIS_YEAR = String(new Date().getFullYear());
  let adviceWords = null; // English words ranked 2,000-20,000: a large dictionary an attacker can't shortcut much
  const words = () => adviceWords || (adviceWords = window.WORDLISTS.english.split('\n').slice(2000).filter((w) => /^[a-z]{4,}$/.test(w)));
  function seeded(str) {
    let a = 2166136261;
    for (const c of str) { a ^= c.charCodeAt(0); a = Math.imul(a, 16777619); }
    return () => {
      a |= 0; a = (a + 0x6d2b79f5) | 0;
      let x = Math.imul(a ^ (a >>> 15), 1 | a);
      x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x;
      return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
    };
  }
  const pick = (list, rnd) => list[Math.floor(rnd() * list.length)];
  const EDITS = [
    { label: 'Add one random word from a large dictionary', random: true, make: (pw, rnd) => pw + pick(words(), rnd) },
    { label: 'Insert 4 random characters in the middle', random: true, make: (pw, rnd) => {
      const m = Math.floor(pw.length / 2);
      return pw.slice(0, m) + Array.from({ length: 4 }, () => pick(RANDOM_CHARS, rnd)).join('') + pw.slice(m);
    } },
    // A replacement, not an edit: only listed when it beats the current password by a wide margin.
    { label: 'Use 4 random words instead (a passphrase)', random: true, replaces: true, make: (pw, rnd) => Array.from({ length: 4 }, () => pick(words(), rnd)).join('') },
    { label: 'Capitalize the first letter', when: (pw) => /^[a-z]/.test(pw), make: (pw) => pw[0].toUpperCase() + pw.slice(1) },
    { label: 'Swap letters for look-alikes (a→@, o→0, e→3, s→$)', when: (pw) => /[aoes]/.test(pw), make: (pw) => pw.replace(/[aoes]/g, (c) => LOOKALIKE[c]) },
    { label: 'Add “1” at the end', make: (pw) => pw + '1' },
    { label: 'Add “!” at the end', make: (pw) => pw + '!' },
    { label: `Add the year (${THIS_YEAR}) at the end`, make: (pw) => pw + THIS_YEAR },
  ];
  const HELPS = 4; // at least 10^4 = 10,000x more guesses: about what one random dictionary word adds

  let adviceRows = [];
  function renderAdvice(pw, est) {
    adviceRows = [];
    for (const edit of EDITS) {
      if (edit.when && !edit.when(pw)) continue;
      let tries;
      if (edit.random) {
        const rnd = seeded(`${edit.label}\u0000${pw}`);
        tries = Array.from({ length: ADVICE_SAMPLES }, () => edit.make(pw, rnd));
      } else {
        tries = [edit.make(pw)];
      }
      const scored = tries.map((p) => ({ pw: p, est: E.estimate(p) })).sort((a, b) => a.est.overall.log10 - b.est.overall.log10);
      const mid = scored[Math.floor(scored.length / 2)];
      const delta = mid.est.overall.log10 - est.overall.log10;
      if (edit.replaces && delta < HELPS) continue;
      adviceRows.push({ label: edit.label, pw: mid.pw, est: mid.est, t: E.times(mid.est, state), delta });
    }
    adviceRows.sort((a, b) => b.delta - a.delta);

    const times = (d) => (d < 0.05 && d > -0.05 ? 'about the same'
      : d < 0 ? `${d > -3 ? `${Math.round(Math.pow(10, -d)).toLocaleString('en-US')}×` : `10^${(-d).toFixed(1)}×`} fewer`
      : d < 3 ? `×${Math.round(Math.pow(10, d)).toLocaleString('en-US')}` : `×10^${d.toFixed(1)}`);
    const meter = (r) => (r.est.conventional.label === est.conventional.label ? `${r.est.conventional.label} <small>(no change)</small>`
      : `${est.conventional.label} → <b>${r.est.conventional.label}</b>`);
    const row = (r, i) => `<tr><td>${esc(r.label)}</td><td>${meter(r)}</td>` +
      `<td class="num"><span class="${r.delta >= HELPS ? 'up' : 'flat'}">${times(r.delta)}</span><br><small>${E.formatGuesses(r.est.overall.log10)} guesses</small></td>` +
      `<td class="num">${esc(timeText(r.t, 'overall'))}</td>` +
      `<td class="num"><button class="btn" type="button" data-advice="${i}">Compare</button></td></tr>`;
    const helps = adviceRows.filter((r) => r.delta >= HELPS), barely = adviceRows.filter((r) => r.delta < HELPS);
    const group = (title, rows) => (rows.length ? `<tr class="group"><td colspan="5">${title}</td></tr>` +
      rows.map((r) => row(r, adviceRows.indexOf(r))).join('') : '');
    $('advice').innerHTML = '<thead><tr><th>Change</th><th>Conventional meter</th><th class="num">Guesses needed</th>' +
      '<th class="num">Time, this threat model</th><th></th></tr></thead><tbody>' +
      group('Helps a lot: at least 10,000× more guesses', helps) +
      group('Looks stronger, helps little: under 10,000× more guesses', barely) + '</tbody>';
  }
  $('advice').addEventListener('click', (e) => {
    const b = e.target.closest('[data-advice]');
    if (!b) return;
    $('cmp-a').value = $('pw').value;
    $('cmp-b').value = adviceRows[+b.dataset.advice].pw;
    setTab('compare');
  });

  // Breach presence (Have I Been Pwned range API, k-anonymity).
  let breachSeq = 0;
  function resetBreach() { breachSeq++; $('r-b').textContent = 'Not checked'; $('r-b-d').textContent = 'Have I Been Pwned, opt-in'; }
  $('hibp').addEventListener('click', async () => {
    const pw = $('pw').value;
    if (!pw) return;
    const seq = ++breachSeq;
    $('r-b').textContent = 'Checking…';
    try {
      if (!window.crypto || !crypto.subtle) throw new Error('needs https or localhost');
      const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(pw));
      const hex = [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
      const res = await fetch(`https://api.pwnedpasswords.com/range/${hex.slice(0, 5)}`, { headers: { 'Add-Padding': 'true' } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      let count = 0;
      for (const line of (await res.text()).split('\n')) {
        const [suffix, n] = line.trim().split(':');
        if (suffix === hex.slice(5)) { count = parseInt(n, 10); break; }
      }
      if (seq !== breachSeq) return;
      $('r-b').textContent = count > 0 ? `${count.toLocaleString('en-US')}×` : 'Not found';
      $('r-b-d').textContent = count > 0 ? 'times seen in breach corpora (HIBP)' : 'not in HIBP Pwned Passwords';
    } catch (err) {
      if (seq !== breachSeq) return;
      $('r-b').textContent = 'Unavailable'; $('r-b-d').textContent = String(err.message || err);
    }
  });

  // ---- Compare view ---------------------------------------------------------------------------
  ['a', 'b'].forEach((k) => {
    $(`cmp-col-${k}`).innerHTML = `
      <div class="cmp-head"><span class="panel-title">Password ${k.toUpperCase()}</span><code id="cmp-${k}-pw"></code></div>
      <div class="big" id="cmp-${k}-big"></div>
      <div class="sub" id="cmp-${k}-sub"></div>
      <div class="cmp-meter">Conventional meter: <b id="cmp-${k}-meter-label">–</b></div>
      <div class="meter" id="cmp-${k}-meter"><i></i><i></i><i></i><i></i><i></i></div>
      <div id="cmp-${k}-rows"></div>`;
    buildSpectrum($(`cmp-${k}-rows`), `cmp-${k}-row`, true);
    $(`cmp-${k}`).addEventListener('input', render);
  });
  $('cmp-toggle').addEventListener('click', () => {
    const show = $('cmp-a').type === 'password';
    ['cmp-a', 'cmp-b'].forEach((id) => { $(id).type = show ? 'text' : 'password'; });
    $('cmp-toggle').textContent = show ? 'Hide both' : 'Show both';
    $('cmp-toggle').setAttribute('aria-pressed', String(show));
    render();
  });
  $('cmp-swap').addEventListener('click', () => {
    const a = $('cmp-a').value; $('cmp-a').value = $('cmp-b').value; $('cmp-b').value = a; render();
  });

  function renderCompare() {
    const shown = $('cmp-a').type === 'text';
    const res = {};
    ['a', 'b'].forEach((k) => {
      const pw = $(`cmp-${k}`).value;
      $(`cmp-${k}-pw`).textContent = shown ? pw : '•'.repeat(Math.min(pw.length, 24));
      const col = $(`cmp-col-${k}`);
      if (!pw) {
        col.style.removeProperty('--v-color');
        $(`cmp-${k}-big`).textContent = 'Type a password'; $(`cmp-${k}-sub`).innerHTML = '&nbsp;';
        $(`cmp-${k}-meter-label`).textContent = '–';
        $(`cmp-${k}-meter`).querySelectorAll('i').forEach((el) => el.classList.remove('on'));
        clearSpectrum(`cmp-${k}-row`);
        return;
      }
      const est = E.estimate(pw), t = E.times(est, state), v = verdictText(est, t);
      res[k] = { est, t };
      col.style.setProperty('--v-color', riskColor(t.overall.seconds));
      $(`cmp-${k}-big`).textContent = v.big;
      $(`cmp-${k}-sub`).textContent = v.sub;
      $(`cmp-${k}-meter-label`).textContent = est.conventional.label;
      fillMeter($(`cmp-${k}-meter`), est.conventional.score);
      fillSpectrum(`cmp-${k}-row`, est, t);
    });

    const s = $('cmp-summary');
    if (!res.a || !res.b) { s.textContent = 'Enter two passwords to compare them under the same threat model.'; return; }
    const ga = res.a.est.overall.log10, gb = res.b.est.overall.log10;
    const ma = res.a.est.conventional.score, mb = res.b.est.conventional.score;
    const diff = Math.abs(ga - gb);
    if (diff < 0.05) {
      s.innerHTML = 'A and B need about the same number of guesses.';
      return;
    }
    const [strong, weak, ms, mw] = ga > gb ? ['A', 'B', ma, mb] : ['B', 'A', mb, ma];
    const ratio = diff < 3 ? `${Math.round(Math.pow(10, diff)).toLocaleString('en-US')} times` : `10^${diff.toFixed(1)} times`;
    const meter = ms > mw ? 'The conventional meter agrees.'
      : ms === mw ? `The conventional meter can't tell them apart: both are “${meterName(ms)}”.`
      : `<b>The conventional meter gets it backwards</b>: it rates ${weak} “${meterName(mw)}” and ${strong} only “${meterName(ms)}”.`;
    s.innerHTML = `<b>${strong}</b> needs <b>${ratio}</b> as many guesses as ${weak}. ${meter}`;
  }

  // ---- Breach dump view -------------------------------------------------------------------------
  // The comparison line: unsalted MD5, or salted bcrypt when the current setting already is unsalted MD5.
  const REFS = [
    { sc: { mode: 'offline', hash: 'md5', salted: false, gpus: 1 }, name: 'Reference: offline, unsalted MD5, 1 GPU', short: 'unsalted MD5' },
    { sc: { mode: 'offline', hash: 'bcrypt10', salted: true, gpus: 1 }, name: 'Reference: offline, salted bcrypt (cost 10), 1 GPU', short: 'salted bcrypt' },
  ];
  const XS = Array.from({ length: 241 }, (_, i) => i * 0.05); // log10 seconds, 1 s .. 10^12 s
  const X_TICKS = [[0, '1 s'], [Math.log10(60), '1 min'], [Math.log10(3600), '1 hr'], [Math.log10(86400), '1 day'],
    [Math.log10(YEAR), '1 yr'], [Math.log10(100 * YEAR), '100 yr'], [Math.log10(1e4 * YEAR), '10K yr']].map(([v, label]) => ({ v, label }));

  function crackTimes(sc) {
    const r = E.resolveScenario(Object.assign({}, state, sc));
    return EV.dump.rows.map(([, n, g, inList, meter]) => ({ n, meter, t: r.precomputed && inList ? 0 : Math.pow(10, g) / r.rate }))
      .sort((a, b) => a.t - b.t);
  }
  function shareWithin(items, seconds) {
    let c = 0, tot = 0;
    for (const it of items) { tot += it.n; if (it.t <= seconds) c += it.n; }
    return c / tot;
  }
  function curve(items) {
    const tot = items.reduce((a, it) => a + it.n, 0);
    const out = []; let c = 0, j = 0;
    for (const x of XS) {
      const lim = Math.pow(10, x);
      while (j < items.length && items[j].t <= lim) { c += items[j].n; j++; }
      out.push(c / tot);
    }
    return out;
  }

  function renderDump() {
    const cur = crackTimes({});
    const rc = E.resolveScenario(state);
    const REF = REFS.find((r) => {
      const rr = E.resolveScenario(Object.assign({}, state, r.sc));
      return !(rc.rate === rr.rate && rc.precomputed === rr.precomputed);
    });
    const ref = crackTimes(REF.sc);

    $('dump-n').textContent = EV.dump.accounts.toLocaleString('en-US');
    const h1 = shareWithin(cur, 3600), d1 = shareWithin(cur, 86400);
    $('dump-headline').textContent = h1 > 0
      ? `Under this threat model, ${pct(h1)} of accounts are cracked within the first hour, and ${pct(d1)} within a day.`
      : `Under this threat model, no sampled account falls within the first hour (${pct(d1)} within a day).`;

    const stats = [['Within 1 second', 1], ['Within 1 hour', 3600], ['Within 1 day', 86400], ['Within 1 year', YEAR]];
    $('dump-stats').innerHTML = stats.map(([label, s]) => {
      const v = shareWithin(cur, s), rv = shareWithin(ref, s);
      return `<div class="readout"><div class="k">${label}</div><div class="v">${pct(v)}</div>` +
        `<div class="d">vs. ${pct(rv)} with ${REF.short}</div></div>`;
    }).join('');

    const series = [
      { name: 'This threat model', short: 'this threat model', color: css('--series-1'), values: curve(cur) },
      { name: REF.name, short: REF.short, color: css('--ref'), values: curve(ref) },
    ];
    $('dump-legend').replaceChildren(...series.map((s) => {
      const item = document.createElement('span'); item.className = 'legend-item';
      const k = document.createElement('span'); k.className = 'key-line'; k.style.background = s.color;
      const t = document.createElement('span'); t.textContent = s.name;
      item.append(k, t); return item;
    }));
    Charts.line($('dump-chart'), {
      xs: XS, series, xDomain: [0, 12], yDomain: [0, 1], height: 300,
      xTicks: X_TICKS, yTicks: [0, 0.25, 0.5, 0.75, 1].map((v) => ({ v, label: `${v * 100}%` })),
      xTitle: 'Time since the attack started (log scale)', yTitle: 'Accounts cracked',
      label: 'Share of sampled accounts cracked over time',
      tip: (i) => ({
        title: `Within ${E.formatSeconds(Math.pow(10, XS[i]))}`,
        rows: series.map((s) => ({ value: pct(s.values[i]), name: s.short, color: s.color })),
      }),
    });

    const marks = [['1 second', 1], ['1 minute', 60], ['1 hour', 3600], ['1 day', 86400], ['1 month', YEAR / 12],
      ['1 year', YEAR], ['100 years', 100 * YEAR], ['10,000 years', 1e4 * YEAR]];
    $('dump-table').innerHTML = `<table class="data"><thead><tr><th>Within</th><th class="num">This threat model</th>` +
      `<th class="num">${esc(REF.short[0].toUpperCase() + REF.short.slice(1))}</th></tr></thead><tbody>` +
      marks.map(([l, s]) => `<tr><td>${l}</td><td class="num">${pct(shareWithin(cur, s))}</td>` +
        `<td class="num">${pct(shareWithin(ref, s))}</td></tr>`).join('') + '</tbody></table>';

    // Meter verdicts among accounts cracked within a day.
    const byScore = [0, 0, 0, 0, 0];
    let cracked = 0;
    for (const it of cur) if (it.t <= 86400) { byScore[Math.min(it.meter, 4)] += it.n; cracked += it.n; }
    if (!cracked) {
      $('dump-meter-note').textContent = 'No sampled account is cracked within a day under this threat model.';
      $('dump-meter').replaceChildren();
      return;
    }
    const goodPlus = (byScore[3] + byScore[4]) / cracked;
    $('dump-meter-note').textContent = `${cracked.toLocaleString('en-US')} sampled accounts fall within a day. ` +
      `The meter rated ${pct(goodPlus)} of them Good or Strong. RockYou predates password-composition rules, ` +
      `so most of its weak passwords also look weak; the meter's blind spot shows on modern “P@ssw0rd!”-style passwords (Password and Compare views).`;
    Charts.segbar($('dump-meter'), {
      parts: METER_NAMES.map((name, i) => ({ name, value: byScore[i], color: css(`--ramp-${i + 1}`), ink: css(`--ramp-ink-${i + 1}`) })),
      format: (v, share) => `${v.toLocaleString('en-US')} accounts (${pct(share)})`,
    });
  }

  // ---- Evidence view --------------------------------------------------------------------------------
  // Correlations are computed by scripts/build_eval_data.js; this view only displays them.
  function medianLine(points) {
    const bins = new Map();
    for (const p of points) {
      const b = Math.floor(p.x / 0.5);
      if (!bins.has(b)) bins.set(b, []);
      bins.get(b).push(p.yTrue);
    }
    return [...bins.entries()].filter(([, v]) => v.length >= 5).sort((a, b) => a[0] - b[0]).map(([b, v]) => {
      v.sort((a, c) => a - c);
      const m = v.length % 2 ? v[(v.length - 1) / 2] : (v[v.length / 2 - 1] + v[v.length / 2]) / 2;
      return { x: b * 0.5 + 0.25, y: m };
    });
  }

  function renderEvidence() {
    const rows = EV.evidence.rows; // held-out sample: [password, count, rank, log10Guesses, meterScore, inList]
    const inList = rows.filter((r) => r[5]), notIn = rows.filter((r) => !r[5]);
    const { test, tune } = EV.evidence.rho;
    const base = EV.evidence.baseline;
    const all = test.all, b = test.notInList;
    const f = (v) => v.toFixed(2);
    const num = (n) => n.toLocaleString('en-US');

    $('ev-headline').textContent = `On held-out passwords, our estimate tracks real-world popularity far better than the conventional meter ` +
      `(ρ = ${f(all.ours)} vs. ${f(all.meter)}).`;
    const ci = b.diff95;
    const gap = `ρ = ${f(b.ours)} vs. ${f(b.meter)}; difference ${f(b.ours - b.meter)}, 95% interval ${f(ci[0])} to ${f(ci[1])}`;
    const tail = ci[0] > 0 ? `our lead is smaller but still there (${gap})`
      : ci[1] < 0 ? `the meter does better (${gap})` : `the two are statistically tied (${gap})`;
    const then = base ? ` At the project checkpoint our model scored ${f(base.test.notInList.ours)} on these; first names, Spanish words, ` +
      'text-speak and lead-ins like “ilove…” raised it.' : '';
    $('ev-intro').textContent = `Most of that lead comes from knowing which passwords have leaked before. On the ${num(b.n)} held-out passwords ` +
      `that are not in our leaked-password list, ${tail}.${then} Popularity among rare passwords is hard for either estimator to see.`;

    const groups = (g) => [['All', g.all], ['In our leaked-password list', g.inList], ['Not in our list', g.notInList]];
    const row = (label, r, then, muted) => `<tr${muted ? ' class="muted"' : ''}><td>${label}</td><td class="num">${num(r.n)}</td>` +
      `<td class="num"><b>${f(r.ours)}</b></td><td class="num">${f(r.meter)}</td><td class="num">${then ? f(then.ours) : '–'}</td></tr>`;
    const section = (title) => `<tr class="group"><td colspan="5">${title}</td></tr>`;
    $('ev-table').innerHTML =
      section('Held-out sample (reported; never looked at while changing the model)') +
      groups(test).map(([l, r], i) => row(l, r, base && groups(base.test)[i][1])).join('') +
      section('Tuning sample (looked at password by password while improving the model)') +
      groups(tune).map(([l, r], i) => row(l, r, base && groups(base.tune)[i][1], true)).join('');

    const c1 = css('--series-1'), c2 = css('--series-2');
    const legend = $('ev-legend');
    legend.replaceChildren();
    [[c1, `In our leaked-password list (${inList.length.toLocaleString('en-US')})`, 'key-dot'],
      [c2, `Not in our list (${notIn.length.toLocaleString('en-US')})`, 'key-dot'],
      [css('--text'), 'Median per rank band', 'key-line']].forEach(([color, text, cls]) => {
      const item = document.createElement('span'); item.className = 'legend-item';
      const k = document.createElement('span'); k.className = cls; k.style.background = color;
      const t = document.createElement('span'); t.textContent = text;
      item.append(k, t); legend.appendChild(item);
    });
    $('ev-meter-sub').textContent = `Score 0 to 5 (jittered so dots don't stack) · ρ = ${f(all.meter)}`;
    $('ev-ours-sub').textContent = `Estimated guesses, log scale · ρ = ${f(all.ours)}`;

    const xMax = Math.log10(EV.rockyou.repeated);
    const xTicks = [[0, '1'], [1, '10'], [2, '100'], [3, '1K'], [4, '10K'], [5, '100K'], [6, '1M']].map(([v, label]) => ({ v, label }));
    const jitter = (i) => ((Math.sin(i * 12.9898) * 43758.5453) % 1) * 0.3;
    const tip = (p) => {
      const r = p.ref;
      return {
        title: r[0].length > 40 ? `${r[0].slice(0, 40)}…` : r[0],
        rows: [
          { value: `#${Math.round(r[2]).toLocaleString('en-US')}`, name: `RockYou rank (${r[1].toLocaleString('en-US')} users)` },
          { value: meterName(r[4]), name: 'conventional meter' },
          { value: E.formatGuesses(r[3]), name: 'our estimated guesses' },
          { value: r[5] ? 'yes' : 'no', name: 'in our leaked list', color: r[5] ? c1 : c2, kind: 'dot' },
        ],
      };
    };
    const meterPts = rows.map((r, i) => ({ x: Math.log10(r[2]), y: r[4] + jitter(i), yTrue: r[4], color: r[5] ? c1 : c2, ref: r }));
    const oursPts = rows.map((r) => ({ x: Math.log10(r[2]), y: r[3], yTrue: r[3], color: r[5] ? c1 : c2, ref: r }));
    const yMax = Math.max(20, Math.ceil(Math.max(...rows.map((r) => r[3])) / 5) * 5);
    const common = { xDomain: [0, xMax], xTicks, xTitle: 'RockYou popularity rank (1 = most used)', height: 320, tip };
    Charts.scatter($('ev-meter'), Object.assign({}, common, {
      points: meterPts, median: medianLine(meterPts), yDomain: [-0.5, 5.5],
      yTicks: [0, 1, 2, 3, 4, 5].map((v) => ({ v, label: String(v) })), yTitle: 'score', label: 'Conventional meter score vs RockYou rank',
    }));
    Charts.scatter($('ev-ours'), Object.assign({}, common, {
      points: oursPts, median: medianLine(oursPts), yDomain: [0, yMax],
      yTicks: Array.from({ length: yMax / 5 + 1 }, (_, i) => ({ v: i * 5, label: i ? `10^${i * 5}` : '1' })), yTitle: 'guesses',
      label: 'Our estimated guesses vs RockYou rank',
    }));
    const share = Math.round((100 * inList.length) / rows.length);
    $('ev-method').textContent = `Charts show the held-out sample: ${num(rows.length)} distinct passwords used at least twice in RockYou ` +
      `(${num(EV.rockyou.repeated)} such passwords out of ${num(EV.rockyou.distinct)} distinct), sampled evenly across log rank with a ` +
      `fixed seed and leaving out every password in the tuning sample (so the ~100 most popular passwords appear only there). ` +
      `Equally popular passwords share an averaged rank. Our leaked-password list comes from a different collection (xato.net), ` +
      `yet ${share}% of the sample appears there too. The 95% interval comes from 1,000 bootstrap resamples.`;
  }

  // ---- render loop ---------------------------------------------------------------------------------------
  function render() {
    if (tab !== 'evidence') renderControls();
    if (tab === 'password') renderPassword();
    else if (tab === 'compare') renderCompare();
    else if (tab === 'dump') renderDump();
    else renderEvidence();
  }
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', render);
  window.addEventListener('hashchange', () => { const t = location.hash.slice(1); if (TABS.includes(t) && t !== tab) setTab(t); });

  const src = window.WORDLISTS.sources;
  const link = (s) => `<a href="${s.url}">${esc(s.name)}</a>`;
  $('footer').innerHTML = `Dictionary: ${link(src.passwords)}. ` +
    `Base words and names from ${['english', 'names', 'spanish'].filter((k) => src[k]).map((k) => link(src[k])).join('; ')}. ` +
    `Breach dump and evidence: ${esc(EV.source)} (${EV.rockyou.accounts.toLocaleString('en-US')} accounts). Offline speeds: one RTX 4090, ` +
    `<a href="https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd">hashcat v6.2.6 benchmark</a>; iterated hashes scaled to the cost shown. ` +
    `Online speeds follow zxcvbn's scenarios. Rule model inspired by PCFG (Weir et al., IEEE S&amp;P 2009) and zxcvbn (Wheeler, USENIX Security 2016). ` +
    `Estimates are upper bounds on attacker effort for these models only.`;

  setTab(tab);
})();
