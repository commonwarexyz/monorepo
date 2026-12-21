// Interactive & animated figures + @pierre/highlights Rust syntax highlighting
const SVG_NS = 'http://www.w3.org/2000/svg';
const clamp = (v, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, v));
const lerp = (a, b, t) => a + (b - a) * t;
const ease = (t) => {
  const c = clamp(t);
  return c < 0.5 ? 4 * c * c * c : 1 - Math.pow(-2 * c + 2, 3) / 2;
};
const seg = (now, t0, t1) => ease((now - t0) / (t1 - t0));

function svgEl(tag, attrs, parent) {
  const n = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
  if (parent) parent.appendChild(n);
  return n;
}

function svgTxt(x, y, str, attrs, parent) {
  const n = svgEl('text', { x, y, ...attrs }, parent);
  n.textContent = str;
  return n;
}

// 1. Animated Figure 1: Lazy Linux Reservation & Flat Chunk-Map Lookup
function initFig1Anim() {
  const svg = document.getElementById('rts-fig1-svg');
  if (!svg) return;
  const statusEl = document.getElementById('rts-fig1-status');
  const pauseBtn = document.getElementById('rts-fig1-pause');
  const stepBtns = [...document.querySelectorAll('[data-rts-f1-step]')];

  const STEPS = [
    { t: 0.0, inspect: 2.2, msg: 'Both ends commit inward as needed. Small slabs grow from the bottom, large runs from the top, and the middle stays inaccessible (0 RAM).' },
    { t: 2.8, inspect: 4.5, msg: 'Thread B drops a 96-byte buffer inside chunk #2. The address alone tells mailloc where to look.' },
    { t: 5.0, inspect: 7.2, msg: 'Subtracting base (chunk #0) and shifting right by 16 computes chunk index #2 directly in the flat chunk map.' },
    { t: 7.6, inspect: 9.8, msg: 'One flat array load reads entry #2 and returns both the owning heap (Heap A) and size class (96 B).' },
  ];
  const TOTAL = 10.8;

  svgEl('rect', { x: 0, y: 0, width: 760, height: 250, fill: '#fff' }, svg);
  svgTxt(264, 38, '▼ base', { 'text-anchor': 'start', 'font-size': 9.5, 'font-weight': 'bold', fill: '#555' }, svg);
  svgEl('rect', { x: 14, y: 46, width: 732, height: 78, rx: 3, fill: '#fafafa', stroke: '#d6d6d6', 'stroke-width': 1 }, svg);

  svgEl('rect', { x: 22, y: 54, width: 88, height: 62, rx: 2, fill: '#eceef2', stroke: '#c8c8c8', 'stroke-width': 1 }, svg);
  svgTxt(66, 89, 'Bookkeeping', { 'text-anchor': 'middle', 'font-size': 10.5, 'font-weight': 'bold', fill: '#222' }, svg);

  svgEl('rect', { x: 118, y: 54, width: 136, height: 62, rx: 2, fill: '#f0f2ff', stroke: '#2424d4', 'stroke-width': 1.1 }, svg);
  svgTxt(186, 70, 'Chunk map', { 'text-anchor': 'middle', 'font-size': 10.5, 'font-weight': 'bold', fill: '#2424d4' }, svg);
  const mapCells = [];
  for (let i = 0; i < 5; i++) {
    const cx = 126 + i * 24;
    const r = svgEl('rect', { x: cx, y: 80, width: 20, height: 26, rx: 1.5, fill: '#fff', stroke: '#9aa4e8', 'stroke-width': 1 }, svg);
    const t = svgTxt(cx + 10, 97, String(i), { 'text-anchor': 'middle', 'font-size': 10, fill: '#555' }, svg);
    mapCells.push({ r, t, cx: cx + 10 });
  }

  svgEl('rect', { x: 264, y: 54, width: 474, height: 62, rx: 2, fill: '#fff', stroke: '#999', 'stroke-width': 1.1, 'stroke-dasharray': '5 4' }, svg);
  const midLabel = svgTxt(501, 80, 'Uncommitted', { 'text-anchor': 'middle', 'font-size': 10.5, fill: '#777' }, svg);
  const midSub = svgTxt(501, 96, 'inaccessible · 0 RAM', { 'text-anchor': 'middle', 'font-size': 9.5, fill: '#888' }, svg);

  const lowRect = svgEl('rect', { x: 264, y: 54, width: 114, height: 62, rx: 2, fill: '#e9f5ec', stroke: '#0e8f3e', 'stroke-width': 1.2 }, svg);
  svgTxt(272, 70, 'Small slabs →', { 'text-anchor': 'start', 'font-size': 10, 'font-weight': 'bold', fill: '#0e8f3e' }, svg);
  const chunkCells = [];
  for (let i = 0; i < 4; i++) {
    const cx = 272 + i * 38;
    const r = svgEl('rect', { x: cx, y: 80, width: 30, height: 26, rx: 1.5, fill: '#fff', stroke: '#6ab884', 'stroke-width': 1 }, svg);
    const t = svgTxt(cx + 15, 97, '#' + i, { 'text-anchor': 'middle', 'font-size': 9.5, fill: '#22663a' }, svg);
    chunkCells.push({ r, t, x: cx, right: cx + 30, cx: cx + 15 });
  }

  const highRect = svgEl('rect', { x: 630, y: 54, width: 108, height: 62, rx: 2, fill: '#fdf3e3', stroke: '#b45f06', 'stroke-width': 1.2 }, svg);
  const highLbl = svgTxt(684, 80, '← Large runs', { 'text-anchor': 'middle', 'font-size': 10, 'font-weight': 'bold', fill: '#b45f06' }, svg);
  const highSub = svgTxt(684, 96, 'multi-chunk', { 'text-anchor': 'middle', 'font-size': 9.5, fill: '#8a5514' }, svg);

  const lowMark = svgTxt(378, 138, '▲ low_mark', { 'text-anchor': 'middle', 'font-size': 9.5, 'font-weight': 'bold', fill: '#0e8f3e' }, svg);
  const highMark = svgTxt(630, 138, '▲ high_mark', { 'text-anchor': 'middle', 'font-size': 9.5, 'font-weight': 'bold', fill: '#b45f06' }, svg);

  const ptrBadgeG = svgEl('g', { opacity: 0 }, svg);
  svgEl('rect', { x: 301, y: 6, width: 124, height: 22, rx: 2, fill: '#2424d4' }, ptrBadgeG);
  svgTxt(363, 21, 'B drops 96 B ptr', { 'text-anchor': 'middle', 'font-size': 10, 'font-weight': 'bold', fill: '#fff' }, ptrBadgeG);
  svgEl('line', { x1: 363, y1: 28, x2: 363, y2: 75, stroke: '#2424d4', 'stroke-width': 1.6, 'stroke-dasharray': '3 2' }, ptrBadgeG);
  svgEl('polygon', { points: '359,72 367,72 363,79', fill: '#2424d4' }, ptrBadgeG);

  const busX0 = chunkCells[2].cx;
  const busX1 = mapCells[2].cx;
  const busY0 = 106;
  const busY1 = 162;
  const dSeg1 = busY1 - busY0;
  const dSeg2 = busX0 - busX1;
  const dSeg3 = busY1 - busY0;
  const busLen = dSeg1 + dSeg2 + dSeg3;
  const busD = 'M ' + busX0 + ' ' + busY0 + ' V ' + busY1 + ' H ' + busX1 + ' V ' + busY0;

  const busBg = svgEl('path', { d: busD, fill: 'none', stroke: '#dce3ff', 'stroke-width': 4, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', opacity: 0 }, svg);
  const busPath = svgEl('path', { d: busD, fill: 'none', stroke: '#2424d4', 'stroke-width': 2.2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', opacity: 0 }, svg);
  busPath.setAttribute('stroke-dasharray', String(busLen));
  const busDot = svgEl('circle', { cx: busX0, cy: busY0, r: 4.5, fill: '#2424d4', stroke: '#fff', 'stroke-width': 1.5, opacity: 0 }, svg);

  const arithG = svgEl('g', { opacity: 0 }, svg);
  svgEl('rect', { x: 184, y: 172, width: 179, height: 22, rx: 2, fill: '#fff', stroke: '#2424d4', 'stroke-width': 1 }, arithG);
  svgTxt(273.5, 187, '(ptr - base) >> 16 = 2', { 'text-anchor': 'middle', 'font-size': 10, 'font-weight': 'bold', fill: '#2424d4' }, arithG);

  const resultG = svgEl('g', { opacity: 0 }, svg);
  svgEl('rect', { x: 118, y: 206, width: 326, height: 28, rx: 2, fill: '#e9f5ec', stroke: '#0e8f3e', 'stroke-width': 1.1 }, resultG);
  svgTxt(281, 224, 'chunk_map[2] -> owner: Heap A · class: 96 B', { 'text-anchor': 'middle', 'font-size': 10.2, 'font-weight': 'bold', fill: '#0e8f3e' }, resultG);

  let now = 0, paused = false, lastTs = null;
  function activeStep(t) {
    let idx = 0;
    for (let i = 0; i < STEPS.length; i++) if (t >= STEPS[i].t) idx = i;
    return idx;
  }

  function renderFrame(t) {
    const g = seg(t, 0.2, 2.0);
    const lowW = lerp(114, 168, g);
    const highW = lerp(108, 144, g);
    const lowRight = 264 + lowW;
    const highLeft = 738 - highW;

    lowRect.setAttribute('width', lowW.toFixed(1));
    lowMark.setAttribute('x', lowRight.toFixed(1));
    highRect.setAttribute('x', highLeft.toFixed(1));
    highRect.setAttribute('width', highW.toFixed(1));
    highLbl.setAttribute('x', (highLeft + highW / 2).toFixed(1));
    highSub.setAttribute('x', (highLeft + highW / 2).toFixed(1));
    highMark.setAttribute('x', highLeft.toFixed(1));

    const midCenter = (lowRight + highLeft) / 2;
    midLabel.setAttribute('x', midCenter.toFixed(1));
    midSub.setAttribute('x', midCenter.toFixed(1));

    for (let i = 0; i < chunkCells.length; i++) {
      const c = chunkCells[i];
      const op = i < 2 ? 1 : clamp((lowRight - (c.right + 6)) / 10, 0, 1);
      c.r.setAttribute('opacity', op.toFixed(2));
      c.t.setAttribute('opacity', op.toFixed(2));
    }

    const p2 = seg(t, 2.8, 3.6);
    ptrBadgeG.setAttribute('opacity', p2.toFixed(3));
    chunkCells[2].r.setAttribute('fill', p2 > 0.3 ? '#dce3ff' : '#fff');
    chunkCells[2].r.setAttribute('stroke', p2 > 0.3 ? '#2424d4' : '#6ab884');
    chunkCells[2].t.setAttribute('fill', p2 > 0.3 ? '#2424d4' : '#22663a');

    const p3 = seg(t, 5.0, 6.8);
    busBg.setAttribute('opacity', p3 > 0.02 ? 1 : 0);
    busPath.setAttribute('opacity', p3 > 0.02 ? 1 : 0);
    busPath.setAttribute('stroke-dashoffset', (busLen * (1 - p3)).toFixed(1));
    arithG.setAttribute('opacity', seg(t, 5.4, 6.1).toFixed(3));

    if (p3 > 0.02 && p3 < 0.99) {
      busDot.setAttribute('opacity', 1);
      const dist = p3 * busLen;
      let dx = busX0, dy = busY0;
      if (dist <= dSeg1) { dx = busX0; dy = busY0 + dist; }
      else if (dist <= dSeg1 + dSeg2) { dx = busX0 - (dist - dSeg1); dy = busY1; }
      else { dx = busX1; dy = busY1 - (dist - dSeg1 - dSeg2); }
      busDot.setAttribute('cx', dx.toFixed(1));
      busDot.setAttribute('cy', dy.toFixed(1));
    } else {
      busDot.setAttribute('opacity', 0);
    }

    const p4 = seg(t, 7.3, 8.1);
    mapCells[2].r.setAttribute('fill', p4 > 0.2 ? '#2424d4' : '#fff');
    mapCells[2].r.setAttribute('stroke', p4 > 0.2 ? '#2424d4' : '#9aa4e8');
    mapCells[2].t.setAttribute('fill', p4 > 0.2 ? '#fff' : '#555');
    resultG.setAttribute('opacity', p4.toFixed(3));

    const si = activeStep(t);
    stepBtns.forEach((b, i) => b.classList.toggle('active', i === si));
    statusEl.textContent = STEPS[si].msg;
  }

  function loop(ts) {
    if (lastTs == null) lastTs = ts;
    const dt = Math.min(0.08, (ts - lastTs) / 1000);
    lastTs = ts;
    if (!paused) {
      now = (now + dt) % TOTAL;
      renderFrame(now);
    }
    requestAnimationFrame(loop);
  }

  stepBtns.forEach((b) => b.addEventListener('click', () => {
    const idx = parseInt(b.dataset.rtsF1Step, 10);
    now = STEPS[idx].inspect;
    paused = true;
    pauseBtn.textContent = 'Play';
    renderFrame(now);
  }));
  const togglePause = () => {
    paused = !paused;
    pauseBtn.textContent = paused ? 'Play' : 'Pause';
  };
  pauseBtn.addEventListener('click', togglePause);
  svg.addEventListener('click', togglePause);

  renderFrame(STEPS[0].inspect);
  requestAnimationFrame(loop);
}

// 2. Animated Figure 2: In-Block Free List vs mailloc Batched Mail
function initFig2Anim() {
  const svg = document.getElementById('rts-fig2-svg');
  if (!svg) return;
  const statusEl = document.getElementById('rts-fig2-status');
  const pauseBtn = document.getElementById('rts-fig2-pause');
  const stepBtns = [...document.querySelectorAll('[data-rts-f2-step]')];

  const STEPS = [
    { t: 0.0, inspect: 2.8, msg: 'Step 1. An in-block free list pushes links into all three 96-byte blocks (#1 -> null, #2 -> #1, #3 -> #2). mailloc leaves the blocks untouched and appends three pointers to its outbox.' },
    { t: 3.6, inspect: 5.5, msg: 'Step 2. Thread B flushes its outbox (3 of up to 62 pointers shown) to Thread A in one atomic push, emptying the outbox.' },
    { t: 6.4, inspect: 8.8, msg: "Step 3. The in-block list makes Thread A walk #3 -> #2 -> #1. mailloc detaches the inbox in one swap and copies the pointers into Thread A's cache." },
  ];
  const TOTAL = 10.6;

  svgEl('rect', { x: 0, y: 0, width: 760, height: 326, fill: '#fff' }, svg);

  svgEl('rect', { x: 10, y: 8, width: 740, height: 126, rx: 3, fill: '#fafafa', stroke: '#d6d6d6', 'stroke-width': 1 }, svg);
  svgTxt(22, 26, 'In-block free list (next-pointer written inside each block)', { 'font-size': 10.8, 'font-weight': 'bold', fill: '#d9251c' }, svg);
  svgTxt(738, 26, 'Writes can pull cache lines across cores', { 'text-anchor': 'end', 'font-size': 9.8, fill: '#666' }, svg);

  svgEl('rect', { x: 22, y: 40, width: 94, height: 54, rx: 2, fill: '#fff', stroke: '#ccc', 'stroke-width': 1 }, svg);
  svgTxt(69, 63, 'Thread B', { 'text-anchor': 'middle', 'font-size': 10.5, 'font-weight': 'bold', fill: '#222' }, svg);
  svgTxt(69, 79, '(frees)', { 'text-anchor': 'middle', 'font-size': 9.5, fill: '#666' }, svg);

  svgEl('rect', { x: 644, y: 40, width: 94, height: 54, rx: 2, fill: '#fff', stroke: '#ccc', 'stroke-width': 1 }, svg);
  svgTxt(691, 63, 'Thread A', { 'text-anchor': 'middle', 'font-size': 10.5, 'font-weight': 'bold', fill: '#222' }, svg);
  svgTxt(691, 79, '(refills)', { 'text-anchor': 'middle', 'font-size': 9.5, fill: '#666' }, svg);

  const cLinkLabels = ['next -> null', 'next -> #1', 'next -> #2'];
  const cBlocks = [160, 326, 492].map((bx, i) => {
    const r = svgEl('rect', { x: bx, y: 40, width: 112, height: 54, rx: 2, fill: '#fff', stroke: '#bbb', 'stroke-width': 1 }, svg);
    svgTxt(bx + 56, 56, '96 B Block #' + (i + 1), { 'text-anchor': 'middle', 'font-size': 9.8, fill: '#444' }, svg);
    const linkBg = svgEl('rect', { x: bx + 8, y: 64, width: 96, height: 22, rx: 1.5, fill: '#fdecec', stroke: '#d9251c', 'stroke-width': 0.9, opacity: 0 }, svg);
    const linkTxt = svgTxt(bx + 56, 79, cLinkLabels[i], { 'text-anchor': 'middle', 'font-size': 9.5, 'font-weight': 'bold', fill: '#d9251c', opacity: 0 }, svg);
    return { bx, r, linkBg, linkTxt };
  });
  const cArrow1 = svgTxt(299, 71, '←', { 'text-anchor': 'middle', 'font-size': 15, 'font-weight': 'bold', fill: '#d9251c', opacity: 0 }, svg);
  const cArrow2 = svgTxt(465, 71, '←', { 'text-anchor': 'middle', 'font-size': 15, 'font-weight': 'bold', fill: '#d9251c', opacity: 0 }, svg);

  const cWriteDot = svgEl('circle', { cx: 116, cy: 67, r: 5, fill: '#d9251c', stroke: '#fff', 'stroke-width': 1.5, opacity: 0 }, svg);
  const cChaseDot = svgEl('circle', { cx: 644, cy: 67, r: 5, fill: '#b45f06', stroke: '#fff', 'stroke-width': 1.5, opacity: 0 }, svg);
  const cFoot = svgTxt(380, 120, '', { 'text-anchor': 'middle', 'font-size': 10, fill: '#666' }, svg);

  svgEl('rect', { x: 10, y: 146, width: 740, height: 172, rx: 3, fill: '#f4f5ff', stroke: '#2424d4', 'stroke-width': 1.1 }, svg);
  svgTxt(22, 165, 'mailloc batched mail (pointers packed in sender outbox)', { 'font-size': 10.8, 'font-weight': 'bold', fill: '#2424d4' }, svg);
  svgTxt(738, 165, 'Freed blocks stay untouched', { 'text-anchor': 'end', 'font-size': 9.8, fill: '#0e8f3e', 'font-weight': 'bold' }, svg);

  const bBlocks = [160, 326, 492].map((bx, i) => {
    const r = svgEl('rect', { x: bx, y: 178, width: 112, height: 38, rx: 2, fill: '#fff', stroke: '#c8c8c8', 'stroke-width': 1 }, svg);
    svgTxt(bx + 56, 194, '96 B Block #' + (i + 1), { 'text-anchor': 'middle', 'font-size': 9.8, fill: '#222' }, svg);
    svgTxt(bx + 56, 209, 'untouched', { 'text-anchor': 'middle', 'font-size': 9.5, fill: '#0e8f3e' }, svg);
    return { bx, r };
  });

  svgEl('rect', { x: 22, y: 232, width: 256, height: 62, rx: 2, fill: '#fff', stroke: '#2424d4', 'stroke-width': 1 }, svg);
  svgTxt(150, 248, 'Thread B outbox (3 of up to 62 ptrs)', { 'text-anchor': 'middle', 'font-size': 9.8, 'font-weight': 'bold', fill: '#2424d4' }, svg);
  const outSlots = [0, 1, 2].map((i) => {
    const sx = 32 + i * 58;
    const r = svgEl('rect', { x: sx, y: 258, width: 52, height: 24, rx: 1.5, fill: '#dce3ff', stroke: '#2424d4', 'stroke-width': 0.9, opacity: 0 }, svg);
    const t = svgTxt(sx + 26, 274, 'ptr #' + (i + 1), { 'text-anchor': 'middle', 'font-size': 9.5, 'font-weight': 'bold', fill: '#2424d4', opacity: 0 }, svg);
    return { sx, r, t };
  });
  const outEmpty = svgTxt(116, 274, 'outbox empty', { 'text-anchor': 'middle', 'font-size': 9.5, fill: '#888', opacity: 0 }, svg);
  svgEl('rect', { x: 206, y: 258, width: 62, height: 24, rx: 1.5, fill: '#fafafa', stroke: '#d0d0d0', 'stroke-width': 0.9 }, svg);
  svgTxt(237, 274, '... #62', { 'text-anchor': 'middle', 'font-size': 9.5, fill: '#888' }, svg);

  svgEl('line', { x1: 286, y1: 263, x2: 432, y2: 263, stroke: '#9aa4e8', 'stroke-width': 2, 'stroke-dasharray': '4 3' }, svg);
  svgTxt(359, 244, '1 atomic push', { 'text-anchor': 'middle', 'font-size': 9.8, 'font-weight': 'bold', fill: '#2424d4' }, svg);

  const envG = svgEl('g', { opacity: 0 }, svg);
  svgEl('rect', { x: 0, y: 249, width: 92, height: 28, rx: 2, fill: '#2424d4', stroke: '#fff', 'stroke-width': 1.2 }, envG);
  svgTxt(46, 267, '[#1,#2,#3]', { 'text-anchor': 'middle', 'font-size': 9.5, 'font-weight': 'bold', fill: '#fff' }, envG);

  svgEl('rect', { x: 440, y: 232, width: 136, height: 62, rx: 2, fill: '#fff', stroke: '#0e8f3e', 'stroke-width': 1.1 }, svg);
  svgTxt(508, 248, 'Thread A inbox', { 'text-anchor': 'middle', 'font-size': 10, 'font-weight': 'bold', fill: '#0e8f3e' }, svg);
  const inBadge = svgEl('g', { opacity: 0 }, svg);
  svgEl('rect', { x: 454, y: 258, width: 108, height: 24, rx: 1.5, fill: '#dcf3e3', stroke: '#0e8f3e', 'stroke-width': 0.9 }, inBadge);
  svgTxt(508, 274, 'msg [#1,#2,#3]', { 'text-anchor': 'middle', 'font-size': 9.5, 'font-weight': 'bold', fill: '#0e8f3e' }, inBadge);

  svgEl('line', { x1: 580, y1: 263, x2: 616, y2: 263, stroke: '#6ab884', 'stroke-width': 2 }, svg);
  svgTxt(598, 244, '1 swap', { 'text-anchor': 'middle', 'font-size': 9, 'font-weight': 'bold', fill: '#0e8f3e' }, svg);

  svgEl('rect', { x: 620, y: 232, width: 118, height: 62, rx: 2, fill: '#fff', stroke: '#2424d4', 'stroke-width': 1 }, svg);
  svgTxt(679, 248, 'Thread A cache', { 'text-anchor': 'middle', 'font-size': 10, 'font-weight': 'bold', fill: '#2424d4' }, svg);
  const cacheItems = [0, 1, 2].map((i) => {
    const r = svgEl('rect', { x: 628 + i * 35, y: 258, width: 31, height: 24, rx: 1.5, fill: '#dce3ff', stroke: '#2424d4', 'stroke-width': 0.9, opacity: 0 }, svg);
    const t = svgTxt(643 + i * 35, 274, '#' + (i + 1), { 'text-anchor': 'middle', 'font-size': 9.5, 'font-weight': 'bold', fill: '#2424d4', opacity: 0 }, svg);
    return { r, t };
  });

  const ptrDots = [0, 1, 2].map(() => svgEl('circle', { cx: 0, cy: 0, r: 4, fill: '#2424d4', stroke: '#fff', 'stroke-width': 1.2, opacity: 0 }, svg));

  let now = 0, paused = false, lastTs = null;
  function activeStep(t) {
    let idx = 0;
    for (let i = 0; i < STEPS.length; i++) if (t >= STEPS[i].t) idx = i;
    return idx;
  }

  function renderFrame(t) {
    const flushed = t >= 3.85;
    for (let i = 0; i < 3; i++) {
      const t0 = 0.2 + i * 0.85;
      const t1 = t0 + 0.65;
      const p = seg(t, t0, t1);
      const stamped = t >= t1 - 0.1 ? 1 : 0;
      cBlocks[i].linkBg.setAttribute('opacity', stamped);
      cBlocks[i].linkTxt.setAttribute('opacity', stamped);
      cBlocks[i].r.setAttribute('stroke', stamped ? '#d9251c' : '#bbb');

      if (p > 0.02 && p < 0.98) {
        ptrDots[i].setAttribute('opacity', 1);
        ptrDots[i].setAttribute('cx', lerp(bBlocks[i].bx + 56, outSlots[i].sx + 26, p).toFixed(1));
        ptrDots[i].setAttribute('cy', lerp(216, 270, p).toFixed(1));
      } else {
        ptrDots[i].setAttribute('opacity', 0);
      }
      const inOut = (!flushed && t >= t1 - 0.08) ? 1 : 0;
      outSlots[i].r.setAttribute('opacity', inOut);
      outSlots[i].t.setAttribute('opacity', inOut);
    }
    outEmpty.setAttribute('opacity', flushed ? 1 : 0);
    cArrow1.setAttribute('opacity', t >= 1.65 ? 1 : 0);
    cArrow2.setAttribute('opacity', t >= 2.50 ? 1 : 0);

    if (t >= 0.2 && t <= 2.75) {
      const idx = Math.min(2, Math.floor((t - 0.2) / 0.85));
      const p = seg(t, 0.2 + idx * 0.85, 0.2 + idx * 0.85 + 0.65);
      cWriteDot.setAttribute('opacity', 1);
      cWriteDot.setAttribute('cx', lerp(116, cBlocks[idx].bx + 56, p).toFixed(1));
    } else {
      cWriteDot.setAttribute('opacity', 0);
    }

    const pShip = seg(t, 3.85, 5.3);
    if (pShip > 0.02 && pShip < 0.98) {
      envG.setAttribute('opacity', 1);
      envG.setAttribute('transform', 'translate(' + lerp(210, 446, pShip).toFixed(1) + ',0)');
    } else {
      envG.setAttribute('opacity', 0);
    }
    const arrived = t >= 5.2 && t < 6.75;
    inBadge.setAttribute('opacity', arrived ? 1 : 0);

    if (t >= 6.5 && t <= 9.2) {
      const pChase = (t - 6.5) / 2.7;
      let cx;
      if (pChase < 0.33) cx = lerp(644, cBlocks[2].bx + 56, ease(pChase / 0.33));
      else if (pChase < 0.66) cx = lerp(cBlocks[2].bx + 56, cBlocks[1].bx + 56, ease((pChase - 0.33) / 0.33));
      else cx = lerp(cBlocks[1].bx + 56, cBlocks[0].bx + 56, ease((pChase - 0.66) / 0.34));
      cChaseDot.setAttribute('opacity', 1);
      cChaseDot.setAttribute('cx', cx.toFixed(1));
      cFoot.textContent = 'Thread A walks the list from head (#3 -> #2 -> #1) one pointer load at a time.';
    } else {
      cChaseDot.setAttribute('opacity', 0);
      if (t < 3.6) cFoot.textContent = 'Thread B writes next-links directly into each freed 96-byte block.';
      else if (t > 9.2) cFoot.textContent = 'Walk complete. Thread A touched all three blocks to refill.';
      else cFoot.textContent = 'Head points to #3 -> #2 -> #1, waiting to be walked when Thread A refills.';
    }

    const pRefill = seg(t, 6.75, 7.55);
    cacheItems.forEach((ci) => {
      ci.r.setAttribute('opacity', pRefill.toFixed(3));
      ci.t.setAttribute('opacity', pRefill.toFixed(3));
    });

    const si = activeStep(t);
    stepBtns.forEach((b, i) => b.classList.toggle('active', i === si));
    statusEl.textContent = STEPS[si].msg;
  }

  function loop(ts) {
    if (lastTs == null) lastTs = ts;
    const dt = Math.min(0.08, (ts - lastTs) / 1000);
    lastTs = ts;
    if (!paused) {
      now = (now + dt) % TOTAL;
      renderFrame(now);
    }
    requestAnimationFrame(loop);
  }

  stepBtns.forEach((b) => b.addEventListener('click', () => {
    const idx = parseInt(b.dataset.rtsF2Step, 10);
    now = STEPS[idx].inspect;
    paused = true;
    pauseBtn.textContent = 'Play';
    renderFrame(now);
  }));
  const togglePause = () => {
    paused = !paused;
    pauseBtn.textContent = paused ? 'Play' : 'Pause';
  };
  pauseBtn.addEventListener('click', togglePause);
  svg.addEventListener('click', togglePause);

  renderFrame(STEPS[0].inspect);
  requestAnimationFrame(loop);
}

// 3. Auto-Playing & Interactive Figure 3: 2 MiB Huge-Page Packing
function initBitFold() {
  const gridA = document.getElementById('rts-bf-grid-a');
  if (!gridA) return;
  const MASK64 = (1n << 64n) - 1n;
  const LO32 = (1n << 32n) - 1n;
  const HI32 = LO32 << 32n;

  function popcnt32(x) {
    let n = Number(x & 0xffffffffn) >>> 0;
    n = n - ((n >>> 1) & 0x55555555);
    n = (n & 0x33333333) + ((n >>> 2) & 0x33333333);
    return (((n + (n >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
  }
  function ctz64(x) { for (let i = 0; i < 64; i++) if ((x >> BigInt(i)) & 1n) return i; return 64; }
  function clz64(x) { for (let i = 63; i >= 0; i--) if ((x >> BigInt(i)) & 1n) return 63 - i; return 64; }

  function findRun(usedMask, runLen) {
    let m = (~usedMask) & MASK64;
    let span = 1;
    while (span < runLen) {
      const step = Math.min(span, runLen - span);
      m = m & (m >> BigInt(step));
      span += step;
    }
    const maxStart = 64 - runLen;
    m &= (maxStart === 63 ? MASK64 : ((1n << BigInt(maxStart + 1)) - 1n));
    const usedA = popcnt32(usedMask & LO32);
    const usedB = popcnt32((usedMask >> 32n) & LO32);
    if (m === 0n) return { picked: null, usedA, usedB, note: 'No ' + runLen + '-chunk gap left in this 4 MiB word.' };

    let inA = 0n, inB = 0n;
    if (runLen <= 32) {
      inA = m & ((1n << BigInt(33 - runLen)) - 1n);
      inB = m & HI32;
    }
    const pickFrom = (cand) => (runLen === 1 ? ctz64(cand) : (63 - clz64(cand)));
    let picked, note;
    if ((inA | inB) !== 0n) {
      if (inA !== 0n && inB !== 0n) {
        if (usedA > usedB) {
          picked = pickFrom(inA);
          note = 'Both huge pages fit. Huge Page 0 is fuller (' + usedA + '/32 vs ' + usedB + '/32), so mailloc packs there' + (usedB === 0 ? ' and keeps Huge Page 1 completely empty.' : '.');
        } else if (usedB > usedA) {
          picked = pickFrom(inB);
          note = 'Both huge pages fit. Huge Page 1 is fuller (' + usedB + '/32 vs ' + usedA + '/32), so mailloc packs there' + (usedA === 0 ? ' and keeps Huge Page 0 completely empty.' : '.');
        } else {
          picked = pickFrom(runLen === 1 ? inA : inB);
          note = 'Both huge pages are equally full (' + usedA + '/32), placing at chunk ' + picked + '.';
        }
      } else if (inA !== 0n) {
        picked = pickFrom(inA);
        note = 'Only Huge Page 0 has a ' + runLen + '-chunk gap (chunk ' + picked + ').';
      } else {
        picked = pickFrom(inB);
        note = 'Huge Page 0 has no ' + runLen + '-chunk gap left, so this run spills into Huge Page 1 (chunk ' + picked + ').';
      }
    } else {
      picked = pickFrom(m);
      note = 'Only fits by spanning the 2 MiB boundary at chunks ' + picked + '-' + (picked + runLen - 1) + '.';
    }
    return { picked, usedA, usedB, note };
  }

  function defaultMask() {
    let u = 0n;
    [0, 1, 2, 3, 4, 5, 9, 10, 11, 12, 16, 17, 18, 19, 20, 21, 26, 27, 28].forEach((i) => { u |= (1n << BigInt(i)); });
    return u;
  }

  let usedMask = defaultMask();
  let k = 3;
  let lastClaim = null;
  let demoTimer = null;
  let demoStep = 0;
  let paused = false;

  const gridB = document.getElementById('rts-bf-grid-b');
  const statA = document.getElementById('rts-bf-stat-a');
  const statB = document.getElementById('rts-bf-stat-b');
  const halfAEl = document.getElementById('rts-bf-half-a');
  const halfBEl = document.getElementById('rts-bf-half-b');
  const decisionEl = document.getElementById('rts-bf-decision');
  const pauseBtn = document.getElementById('rts-bf-pause');

  function setPaused(nextPaused) {
    paused = nextPaused;
    pauseBtn.textContent = paused ? 'Play' : 'Pause';
    if (paused && demoTimer) {
      clearInterval(demoTimer);
      demoTimer = null;
    } else if (!paused && !demoTimer) {
      if (k !== 3) {
        k = 3;
        usedMask = defaultMask();
        lastClaim = null;
        demoStep = 0;
        document.querySelectorAll('[data-rts-bf-k]').forEach((b) => b.classList.toggle('active', b.dataset.rtsBfK === '3'));
        render();
      }
      demoTimer = setInterval(demoTick, 1350);
    }
  }

  function render() {
    const res = findRun(usedMask, k);
    statA.textContent = res.usedA === 0 ? '0/32 (empty)' : (res.usedA + '/32 used');
    statB.textContent = res.usedB === 0 ? '0/32 (empty)' : (res.usedB + '/32 used');
    halfAEl.className = 'rts-bf-half' + (res.usedA === 0 ? ' empty-thp' : (res.picked !== null && res.picked < 32 ? ' chosen' : ''));
    halfBEl.className = 'rts-bf-half' + (res.usedB === 0 ? ' empty-thp' : (res.picked !== null && res.picked >= 32 ? ' chosen' : ''));

    gridA.innerHTML = '';
    gridB.innerHTML = '';
    for (let i = 0; i < 64; i++) {
      const cell = document.createElement('button');
      cell.type = 'button';
      const isUsed = Boolean((usedMask >> BigInt(i)) & 1n);
      const isClaimed = lastClaim && i >= lastClaim.start && i < lastClaim.start + lastClaim.len;
      const isNext = res.picked !== null && i >= res.picked && i < res.picked + k;
      let cls = 'rts-bf-cell';
      if (isClaimed) cls += ' claimed';
      else if (isUsed) cls += ' used';
      else if (isNext) cls += ' next-pick';
      cell.className = cls;
      cell.textContent = String(i);
      cell.setAttribute('aria-pressed', isUsed ? 'true' : 'false');
      cell.setAttribute('aria-label', 'Chunk ' + i + (isUsed ? ' used' : ' free'));
      cell.addEventListener('click', () => { setPaused(true); usedMask ^= (1n << BigInt(i)); lastClaim = null; render(); });
      (i < 32 ? gridA : gridB).appendChild(cell);
    }
    const prefix = (!paused && demoStep > 0 && demoStep <= 5) ? (demoStep + '/5 allocated · Next pick: ') : '';
    decisionEl.textContent = prefix + res.note;
  }

  function stepClaim() {
    const res = findRun(usedMask, k);
    if (res.picked !== null) {
      for (let j = 0; j < k; j++) usedMask |= (1n << BigInt(res.picked + j));
      lastClaim = { start: res.picked, len: k };
      render();
      return true;
    }
    return false;
  }

  function demoTick() {
    if (paused) return;
    demoStep++;
    if (demoStep <= 5) {
      if (!stepClaim()) {
        usedMask = defaultMask();
        k = 3;
        lastClaim = null;
        demoStep = 0;
        render();
      }
    } else if (demoStep === 6) {
      return;
    } else {
      usedMask = defaultMask();
      k = 3;
      lastClaim = null;
      demoStep = 0;
      document.querySelectorAll('[data-rts-bf-k]').forEach((b) => b.classList.toggle('active', b.dataset.rtsBfK === '3'));
      render();
    }
  }

  document.querySelectorAll('[data-rts-bf-k]').forEach((btn) => btn.addEventListener('click', () => {
    setPaused(true);
    k = parseInt(btn.dataset.rtsBfK, 10);
    lastClaim = null;
    document.querySelectorAll('[data-rts-bf-k]').forEach((b) => b.classList.toggle('active', b === btn));
    render();
  }));
  document.getElementById('rts-bf-claim').addEventListener('click', () => { setPaused(true); stepClaim(); });
  document.getElementById('rts-bf-reset').addEventListener('click', () => {
    setPaused(true);
    usedMask = defaultMask();
    k = 3;
    lastClaim = null;
    demoStep = 0;
    document.querySelectorAll('[data-rts-bf-k]').forEach((b) => b.classList.toggle('active', b.dataset.rtsBfK === '3'));
    render();
  });
  pauseBtn.addEventListener('click', () => setPaused(!paused));

  render();
  demoTimer = setInterval(demoTick, 1350);
}

// 4. Enhance Rust code blocks with @pierre/highlights (falls back to static Pandoc tokens if offline)
async function initPierreHighlights() {
  const blocks = [...document.querySelectorAll('div.sourceCode pre.rust')];
  if (!blocks.length) return;
  try {
    const [{ codeToHtml }, { pierreLight }] = await Promise.all([
      import('https://esm.sh/@pierre/highlights@0.5.1'),
      import('https://esm.sh/@pierre/highlights@0.5.1/themes'),
    ]);
    const decoder = new TextDecoder();
    for (const pre of blocks) {
      const src = pre.textContent || '';
      const htmlBytes = codeToHtml(src.trimEnd(), { lang: 'rust', theme: pierreLight });
      const html = decoder.decode(htmlBytes);
      const wrap = document.createElement('div');
      wrap.innerHTML = html;
      const highlighted = wrap.firstElementChild;
      if (highlighted) {
        pre.replaceWith(highlighted);
      }
    }
  } catch {
    // Keep Pandoc's static syntax-highlighted markup
  }
}

initFig1Anim();
initFig2Anim();
initBitFold();
initPierreHighlights();
