/*
 * charts.js: small hand-rolled SVG charts for the prototype (no dependencies).
 *   Charts.line(el, opts)    line chart with a snapping crosshair + tooltip
 *   Charts.scatter(el, opts) scatter with a nearest-point tooltip and an optional median line
 *   Charts.segbar(el, opts)  one whole split into parts (tall segmented bar) + legend
 * Colours come from CSS custom properties, so light/dark themes swap in one place.
 * Any text that comes from data is inserted with textContent.
 */
(function (root) {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';

  function svgEl(tag, attrs, parent) {
    const n = document.createElementNS(NS, tag);
    for (const k in attrs) n.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(n);
    return n;
  }

  function scale(d0, d1, r0, r1) {
    return (v) => r0 + ((v - d0) / (d1 - d0)) * (r1 - r0);
  }

  // Re-draw on width change.
  const observed = new WeakMap();
  function observe(el, draw) {
    observed.set(el, draw);
    if (el.__ro) return;
    let lastW = el.clientWidth;
    el.__ro = new ResizeObserver(() => {
      if (Math.abs(el.clientWidth - lastW) < 2) return;
      lastW = el.clientWidth;
      const fn = observed.get(el);
      if (fn) fn();
    });
    el.__ro.observe(el);
  }

  function tooltip(el) {
    let t = el.querySelector(':scope > .tip');
    if (!t) { t = document.createElement('div'); t.className = 'tip'; el.appendChild(t); }
    return t;
  }

  // content = { title, rows: [{ value, name, color, kind: 'line'|'dot' }] }
  function showTip(tip, el, x, y, content) {
    tip.replaceChildren();
    const h = document.createElement('div'); h.className = 'tip-title'; h.textContent = content.title; tip.appendChild(h);
    for (const r of content.rows) {
      const row = document.createElement('div'); row.className = 'tip-row';
      if (r.color) {
        const k = document.createElement('span'); k.className = r.kind === 'dot' ? 'key-dot' : 'key-line';
        k.style.background = r.color; row.appendChild(k);
      }
      const v = document.createElement('b'); v.textContent = r.value; row.appendChild(v);
      if (r.name) { const n = document.createElement('span'); n.textContent = ' ' + r.name; row.appendChild(n); }
      tip.appendChild(row);
    }
    tip.style.display = 'block';
    const w = tip.offsetWidth, hgt = tip.offsetHeight, W = el.clientWidth;
    let left = x + 14; if (left + w > W) left = x - w - 14; if (left < 0) left = 0;
    let top = y - hgt - 10; if (top < 0) top = y + 14;
    tip.style.left = `${left}px`; tip.style.top = `${top}px`;
  }

  function axes(svg, o) {
    const { x, y, m, W, H, xTicks, yTicks, xTitle, yTitle } = o;
    const g = svgEl('g', { class: 'axes' }, svg);
    for (const t of yTicks) {
      const yy = Math.round(y(t.v)) + 0.5;
      svgEl('line', { x1: m.l, x2: W - m.r, y1: yy, y2: yy, class: t.v === yTicks[0].v ? 'baseline' : 'grid' }, g);
      const tx = svgEl('text', { x: m.l - 8, y: yy + 4, 'text-anchor': 'end', class: 'tick' }, g); tx.textContent = t.label;
    }
    for (const t of xTicks) {
      const xx = x(t.v);
      const tx = svgEl('text', { x: xx, y: H - m.b + 18, 'text-anchor': 'middle', class: 'tick' }, g); tx.textContent = t.label;
    }
    if (xTitle) { const tx = svgEl('text', { x: m.l + (W - m.l - m.r) / 2, y: H - 4, 'text-anchor': 'middle', class: 'axis-title' }, g); tx.textContent = xTitle; }
    if (yTitle) { const tx = svgEl('text', { x: 0, y: m.t - 10, 'text-anchor': 'start', class: 'axis-title' }, g); tx.textContent = yTitle; }
  }

  // ---------------------------------------------------------------------------
  // Line chart. opts: { xs:[...], series:[{name, color, values:[...]}], xDomain, yDomain,
  //   xTicks, yTicks, xTitle, yTitle, height, tip(i) -> {title, rows} }
  // ---------------------------------------------------------------------------
  function line(el, opts) {
    const draw = () => {
      const W = Math.max(280, el.clientWidth), H = opts.height || 300;
      const m = { l: 48, r: 16, t: 24, b: opts.xTitle ? 46 : 30 };
      el.querySelectorAll(':scope > svg').forEach((s) => s.remove());
      const svg = svgEl('svg', { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': opts.label || '' });
      el.prepend(svg);
      const x = scale(opts.xDomain[0], opts.xDomain[1], m.l, W - m.r);
      const y = scale(opts.yDomain[0], opts.yDomain[1], H - m.b, m.t);
      axes(svg, { x, y, m, W, H, xTicks: opts.xTicks, yTicks: opts.yTicks, xTitle: opts.xTitle, yTitle: opts.yTitle });

      // Draw back to front so the first series (the story) sits on top.
      for (const s of [...opts.series].reverse()) {
        const d = opts.xs.map((xv, i) => `${i ? 'L' : 'M'}${x(xv).toFixed(1)},${y(s.values[i]).toFixed(1)}`).join('');
        svgEl('path', { d, fill: 'none', stroke: s.color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }, svg);
      }

      const cross = svgEl('line', { y1: m.t, y2: H - m.b, class: 'crosshair', visibility: 'hidden' }, svg);
      const dots = opts.series.map((s) => svgEl('circle', { r: 4, fill: s.color, class: 'ring', visibility: 'hidden' }, svg));
      const hit = svgEl('rect', { x: m.l, y: m.t, width: W - m.l - m.r, height: H - m.t - m.b, fill: 'transparent' }, svg);
      const tip = tooltip(el);
      const move = (ev) => {
        const r = svg.getBoundingClientRect();
        const px = ev.clientX - r.left;
        let best = 0, bd = Infinity;
        opts.xs.forEach((xv, i) => { const dd = Math.abs(x(xv) - px); if (dd < bd) { bd = dd; best = i; } });
        const cx = x(opts.xs[best]);
        cross.setAttribute('x1', cx); cross.setAttribute('x2', cx); cross.setAttribute('visibility', 'visible');
        opts.series.forEach((s, k) => {
          dots[k].setAttribute('cx', cx); dots[k].setAttribute('cy', y(s.values[best])); dots[k].setAttribute('visibility', 'visible');
        });
        showTip(tip, el, cx, y(opts.series[0].values[best]), opts.tip(best));
      };
      hit.addEventListener('pointermove', move);
      hit.addEventListener('pointerleave', () => {
        cross.setAttribute('visibility', 'hidden'); dots.forEach((d) => d.setAttribute('visibility', 'hidden')); tip.style.display = 'none';
      });
    };
    observe(el, draw);
    draw();
  }

  // ---------------------------------------------------------------------------
  // Scatter. opts: { points:[{x, y, color, ref}], xDomain, yDomain, xTicks, yTicks, xTitle, yTitle,
  //   height, median:[{x,y}], tip(point) -> {title, rows} }
  // ---------------------------------------------------------------------------
  function scatter(el, opts) {
    const draw = () => {
      const W = Math.max(260, el.clientWidth), H = opts.height || 320;
      const m = { l: 48, r: 12, t: 24, b: opts.xTitle ? 46 : 30 };
      el.querySelectorAll(':scope > svg').forEach((s) => s.remove());
      const svg = svgEl('svg', { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': opts.label || '' });
      el.prepend(svg);
      const x = scale(opts.xDomain[0], opts.xDomain[1], m.l, W - m.r);
      const y = scale(opts.yDomain[0], opts.yDomain[1], H - m.b, m.t);
      axes(svg, { x, y, m, W, H, xTicks: opts.xTicks, yTicks: opts.yTicks, xTitle: opts.xTitle, yTitle: opts.yTitle });

      const pts = opts.points.map((p) => ({ p, px: x(p.x), py: y(p.y) }));
      const g = svgEl('g', {}, svg);
      for (const q of pts) svgEl('circle', { cx: q.px.toFixed(1), cy: q.py.toFixed(1), r: 3, fill: q.p.color, 'fill-opacity': 0.55 }, g);
      if (opts.median && opts.median.length > 1) {
        const d = opts.median.map((p, i) => `${i ? 'L' : 'M'}${x(p.x).toFixed(1)},${y(p.y).toFixed(1)}`).join('');
        svgEl('path', { d, fill: 'none', class: 'median', 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }, svg);
      }
      const ring = svgEl('circle', { r: 6, class: 'hover-ring', visibility: 'hidden' }, svg);
      const hit = svgEl('rect', { x: m.l, y: m.t, width: W - m.l - m.r, height: H - m.t - m.b, fill: 'transparent' }, svg);
      const tip = tooltip(el);
      hit.addEventListener('pointermove', (ev) => {
        const r = svg.getBoundingClientRect();
        const px = ev.clientX - r.left, py = ev.clientY - r.top;
        let best = null, bd = 24 * 24;
        for (const q of pts) { const dd = (q.px - px) ** 2 + (q.py - py) ** 2; if (dd < bd) { bd = dd; best = q; } }
        if (!best) { ring.setAttribute('visibility', 'hidden'); tip.style.display = 'none'; return; }
        ring.setAttribute('cx', best.px); ring.setAttribute('cy', best.py); ring.setAttribute('stroke', best.p.color); ring.setAttribute('visibility', 'visible');
        showTip(tip, el, best.px, best.py, opts.tip(best.p));
      });
      hit.addEventListener('pointerleave', () => { ring.setAttribute('visibility', 'hidden'); tip.style.display = 'none'; });
    };
    observe(el, draw);
    draw();
  }

  // ---------------------------------------------------------------------------
  // Tall segmented bar. opts: { parts:[{name, value, color, ink}], format(v, share) }
  // ---------------------------------------------------------------------------
  function segbar(el, opts) {
    el.replaceChildren();
    const total = opts.parts.reduce((a, p) => a + p.value, 0);
    const bar = document.createElement('div'); bar.className = 'segbar';
    const legend = document.createElement('div'); legend.className = 'legend';
    const tip = tooltip(el);
    for (const p of opts.parts) {
      const share = total ? p.value / total : 0;
      if (p.value > 0) {
        const b = document.createElement('div');
        b.style.flex = `${share} 1 0`; b.style.background = p.color; b.style.color = p.ink; b.tabIndex = 0;
        const label = `${Math.round(share * 100)}%`;
        b.setAttribute('aria-label', `${p.name}: ${opts.format(p.value, share)}`);
        if (share >= 0.07) b.textContent = label;
        const show = () => {
          const r = b.getBoundingClientRect(), er = el.getBoundingClientRect();
          showTip(tip, el, r.left - er.left + r.width / 2, r.top - er.top, { title: p.name, rows: [{ value: opts.format(p.value, share) }] });
        };
        b.addEventListener('pointerenter', show); b.addEventListener('focus', show);
        b.addEventListener('pointerleave', () => { tip.style.display = 'none'; }); b.addEventListener('blur', () => { tip.style.display = 'none'; });
        bar.appendChild(b);
      }
      const item = document.createElement('span'); item.className = 'legend-item';
      const sw = document.createElement('span'); sw.className = 'key-rect'; sw.style.background = p.color; item.appendChild(sw);
      const t = document.createElement('span');
      t.textContent = share > 0 && share < 0.07 ? `${p.name} ${share < 0.01 && share > 0 ? '<1' : Math.round(share * 100)}%` : p.name;
      item.appendChild(t);
      legend.appendChild(item);
    }
    el.appendChild(bar); el.appendChild(legend);
  }

  root.Charts = { line, scatter, segbar };
})(typeof self !== 'undefined' ? self : this);
