// Calm animated SVG loop showing tag submission, slicing, distribution, and voting consensus
// for n = 6 validators (f = 1 under n >= 5f + 1).
// Click any step label to inspect that beat, or click the figure to pause/resume.

const SVG_NS = 'http://www.w3.org/2000/svg';
const W = 1040;
const H = 552;

const COLS = [
  { id: 1, stroke: '#2424d4', fill: '#dce6ff' }, // p1: blue
  { id: 2, stroke: '#0e8f3e', fill: '#dcf3e3' }, // p2: green
  { id: 3, stroke: '#b45f06', fill: '#fcebd6' }, // p3: amber
  { id: 4, stroke: '#7a3db8', fill: '#eee0fa' }, // p4: purple
  { id: 5, stroke: '#0e7490', fill: '#dcf2f7' }, // p5: teal
  { id: 6, stroke: '#c02652', fill: '#fce3ea' }, // p6: rose
];

// Each validator's report vector rho_j over [tr1, tr2, tr3, tr4] (n = 6, f = 1, threshold 2f+1 = 3)
// tr1: 6/6 -> accept | tr2: 5/6 -> accept | tr3: 2/6 -> reject | tr4: 6/6 -> accept
const REPORTS = [
  [true,  true,  true,  true],  // p1
  [true,  true,  false, true],  // p2
  [true,  true,  true,  true],  // p3
  [true,  false, false, true],  // p4
  [true,  true,  false, true],  // p5
  [true,  true,  false, true],  // p6
];

const OUTCOMES = [
  { sub: '1', ok: true,  tally: '6/6' },
  { sub: '2', ok: true,  tally: '5/6' },
  { sub: '3', ok: false, tally: '2/6' },
  { sub: '4', ok: true,  tally: '6/6' },
];

const STEPS = [
  { label: '1. submit',        w: 96,  t: 0.4, inspect: 2.7 },
  { label: '2. slice',         w: 88,  t: 3.1, inspect: 4.9 },
  { label: '3. distribute',    w: 126, t: 5.2, inspect: 7.4 },
  { label: '4. vote & decide', w: 150, t: 7.7, inspect: 10.6 },
];

const FADE_IN = 0.3;
const HOLD_END = 12.6;
const FADE_OUT = 0.45;
const TOTAL = HOLD_END + FADE_OUT;

const clamp = (v, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, v));
const lerp = (a, b, t) => a + (b - a) * t;
const ease = t => {
  const c = clamp(t);
  return c < 0.5 ? 4 * c * c * c : 1 - Math.pow(-2 * c + 2, 3) / 2;
};
const seg = (now, t0, t1) => ease((now - t0) / (t1 - t0));

function el(tag, attrs = {}, parent) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (parent) parent.appendChild(node);
  return node;
}

function text(x, y, str, attrs = {}, parent) {
  const node = el('text', { x, y, ...attrs }, parent);
  node.textContent = str;
  return node;
}

function subLabel(x, y, base, sub, attrs = {}, parent) {
  const node = el('text', { x, y, ...attrs }, parent);
  node.appendChild(document.createTextNode(base));
  const ts = el('tspan', { 'font-size': '10', dy: '3' }, node);
  ts.textContent = sub;
  return node;
}

function roundedBusPath(x0, y0, busY, x1, y1, r = 6) {
  const dx = x1 - x0;
  const dir = Math.sign(dx);
  const rad = Math.min(r, Math.abs(dx) / 2, Math.abs(busY - y0), Math.abs(y1 - busY));
  if (rad < 1) return `M ${x0} ${y0} V ${y1}`;
  return [
    `M ${x0} ${y0}`,
    `V ${busY - rad}`,
    `Q ${x0} ${busY} ${x0 + dir * rad} ${busY}`,
    `H ${x1 - dir * rad}`,
    `Q ${x1} ${busY} ${x1} ${busY + rad}`,
    `V ${y1}`,
  ].join(' ');
}

function injectStyles() {
  if (document.getElementById('mac-loops-style')) return;
  const style = document.createElement('style');
  style.id = 'mac-loops-style';
  style.textContent = `
    .mac-loop-svg {
      background: #fff;
      cursor: pointer;
      display: block;
      height: auto;
      width: 100%;
    }
    .mac-loop-svg text {
      font-family: monospace;
      user-select: none;
    }
    .mac-step-btn {
      cursor: pointer;
    }
    .mac-step-btn:hover .mac-step-pill:not(.is-active) {
      fill: #f4f6fb;
    }
    .mac-step-btn:hover .mac-step-lbl:not(.is-active) {
      fill: #444;
    }
    .mac-halo {
      paint-order: stroke;
      stroke: #fff;
      stroke-width: 5px;
      stroke-linejoin: round;
    }
  `;
  document.head.appendChild(style);
}

function mount(container) {
  injectStyles();
  const svg = el('svg', {
    class: 'mac-loop-svg',
    viewBox: `0 0 ${W} ${H}`,
    role: 'img',
    'aria-label': 'Animation for n = 6 validators (f = 1): users submit rows of 6 short tags to the proposer, which slices the tag matrix into 6 vertical columns and distributes block b with each validator\'s column. Validators then broadcast check/cross report vectors and reach consensus on which transactions pass.',
  });
  container.replaceChildren(svg);

  el('rect', { width: W, height: H, fill: '#fff' }, svg);

  // Top 4-step bar (tightly fitted pills, centered across W = 1040)
  const STEP_GAP = 64;
  const totalStepW = STEPS.reduce((sum, s) => sum + s.w, 0) + STEP_GAP * (STEPS.length - 1);
  let cursorX = (W - totalStepW) / 2;
  const stepEls = STEPS.map(s => {
    const g = el('g', { class: 'mac-step-btn' }, svg);
    const pill = el('rect', {
      class: 'mac-step-pill',
      x: cursorX, y: 10, width: s.w, height: 24, rx: 4, fill: '#fff',
    }, g);
    const lbl = text(cursorX + s.w / 2, 26, s.label, {
      class: 'mac-step-lbl', 'font-size': 13, fill: '#888', 'text-anchor': 'middle',
    }, g);
    cursorX += s.w + STEP_GAP;
    return { g, pill, lbl, step: s };
  });
  el('line', { x1: 20, y1: 44, x2: W - 20, y2: 44, stroke: '#ececec', 'stroke-width': 1 }, svg);

  const scene = el('g', {}, svg);

  // Geometry constants
  const CELL = 24;
  const TX_W = 46;
  const ROW_Y0 = 114;
  const ROW_STEP = 32;
  const MATRIX_H = 3 * ROW_STEP + CELL; // 120

  // User start positions (left, x = 20..240, center = 130)
  const U_TX_X = 20;
  const U_TAG_X0 = 76;
  const U_TAG_GAP = 4;

  // Proposer staging frame (right, x = 336..1020, center = 678, flush with validator p6)
  const PROP_X = 336;
  const PROP_Y = 74;
  const PROP_W = 684;
  const PROP_H = 180;

  // Proposer assembled positions (before slice, centered at 678)
  const P_TX_X_IN = 568;
  const P_TAG_X0_IN = 624;
  const P_TAG_GAP_IN = 4;

  // Proposer sliced positions (block b left, 6 vertical columns right)
  const P_TX_X_OUT = 372;
  const P_COL_X0 = 498;
  const P_COL_STEP = 92;

  // Bottom validator cards (6 symmetric horizontal cards across x = 20..1020)
  const VAL_W = 150;
  const VAL_H = 74;
  const VAL_Y = 322;
  const VAL_XS = [20, 190, 360, 530, 700, 870];
  const SLOT_W = 44;
  const SLOT_H = 50;
  const SLOT_Y = VAL_Y + 12;
  const BLK_DX = 36;
  const COL_DX = 96;

  // Step 4 geometry: report vectors below validators -> consensus bar at bottom
  const RHO_Y = 410;
  const RHO_H = 28;
  const RHO_W = 144;
  const CONS_Y = 478;
  const CONS_H = 58;
  const CONS_W = 608;
  const CONS_X = (W - CONS_W) / 2; // 216

  // Zone headers
  text(130, 64, 'Users', { 'font-size': 14, 'font-weight': 700, fill: '#666', 'text-anchor': 'middle' }, scene);
  text(PROP_X + PROP_W / 2, 64, 'Proposer', { 'font-size': 14, 'font-weight': 700, fill: '#666', 'text-anchor': 'middle' }, scene);

  // Proposer subtle staging frame
  el('rect', {
    x: PROP_X, y: PROP_Y, width: PROP_W, height: PROP_H, rx: 4,
    fill: '#fafafa', stroke: '#e0e0e0', 'stroke-width': 1.2, 'stroke-dasharray': '5 4',
  }, scene);

  // Guide paths behind moving elements
  const pathLayer = el('g', {}, scene);

  const blkOriginX = P_TX_X_OUT + TX_W / 2;
  const blkOriginY = ROW_Y0 + MATRIX_H + 8; // 242, flush with bottom of block frame
  const busY = 278;
  const blkPaths = COLS.map((c, j) => {
    const tx = VAL_XS[j] + BLK_DX + SLOT_W / 2;
    const d = roundedBusPath(blkOriginX, blkOriginY, busY, tx, VAL_Y - 2, 6);
    const p = el('path', {
      d, fill: 'none', stroke: '#c4c4c4', 'stroke-width': 1.4, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', opacity: 0,
    }, pathLayer);
    const len = p.getTotalLength() + 2;
    p.setAttribute('stroke-dasharray', len);
    p.setAttribute('stroke-dashoffset', len);
    return { p, len };
  });

  const colPaths = COLS.map((c, j) => {
    const sx = P_COL_X0 + j * P_COL_STEP + CELL / 2;
    const sy = ROW_Y0 + MATRIX_H + 8;
    const ex = VAL_XS[j] + COL_DX + SLOT_W / 2;
    const ey = VAL_Y - 2;
    const cy1 = sy + 34;
    const cy2 = ey - 30;
    const d = `M ${sx} ${sy} C ${sx} ${cy1}, ${ex} ${cy2}, ${ex} ${ey}`;
    const p = el('path', {
      d, fill: 'none', stroke: c.stroke, 'stroke-width': 1.8, 'stroke-linecap': 'round', opacity: 0,
    }, pathLayer);
    const len = p.getTotalLength() + 2;
    p.setAttribute('stroke-dasharray', len);
    p.setAttribute('stroke-dashoffset', len);
    return { p, len };
  });

  // Step 4 converging lines: 6 report vectors -> symmetric landing points on consensus box
  const votePaths = COLS.map((c, j) => {
    const sx = VAL_XS[j] + VAL_W / 2;
    const sy = RHO_Y + RHO_H;
    const ex = 295 + j * 90; // 295..745, symmetric around W/2 = 520
    const ey = CONS_Y - 2;
    const d = `M ${sx} ${sy} C ${sx} ${sy + 18}, ${ex} ${ey - 18}, ${ex} ${ey}`;
    const p = el('path', {
      d, fill: 'none', stroke: c.stroke, 'stroke-width': 1.5, 'stroke-linecap': 'round', opacity: 0,
    }, pathLayer);
    const len = p.getTotalLength() + 2;
    p.setAttribute('stroke-dasharray', len);
    p.setAttribute('stroke-dashoffset', len);
    return { p, len };
  });

  // Static bottom validator cards
  const valCards = COLS.map((c, j) => {
    const vx = VAL_XS[j];
    const g = el('g', {}, scene);
    el('rect', {
      x: vx, y: VAL_Y, width: VAL_W, height: VAL_H, rx: 4,
      fill: '#fff', stroke: '#d6d6d6', 'stroke-width': 1.4,
    }, g);
    subLabel(vx + 18, VAL_Y + 42, 'p', String(c.id), {
      'font-size': 14, 'font-weight': 700, fill: c.stroke, 'text-anchor': 'middle',
    }, g);
    el('rect', {
      x: vx + BLK_DX, y: SLOT_Y, width: SLOT_W, height: SLOT_H, rx: 3,
      fill: '#fafafa', stroke: '#e2e2e2', 'stroke-width': 1.2, 'stroke-dasharray': '3 3',
    }, g);
    text(vx + 88, VAL_Y + 42, '+', { 'font-size': 14, fill: '#999', 'text-anchor': 'middle' }, g);
    const colSlot = el('rect', {
      x: vx + COL_DX, y: SLOT_Y, width: SLOT_W, height: SLOT_H, rx: 3,
      fill: '#fafafa', stroke: '#e2e2e2', 'stroke-width': 1.2, 'stroke-dasharray': '3 3',
    }, g);

    return { g, colSlot };
  });

  // Step 4: report vectors rho_j below each validator card
  const reportGroups = COLS.map((c, j) => {
    const rx = VAL_XS[j] + (VAL_W - RHO_W) / 2;
    const g = el('g', { opacity: 0 }, scene);
    const stem = el('line', {
      x1: VAL_XS[j] + VAL_W / 2, y1: VAL_Y + VAL_H,
      x2: VAL_XS[j] + VAL_W / 2, y2: RHO_Y,
      stroke: '#d6d6d6', 'stroke-width': 1.4, opacity: 0,
    }, scene);
    el('rect', {
      x: rx, y: RHO_Y, width: RHO_W, height: RHO_H, rx: 3,
      fill: '#fafafa', stroke: c.stroke, 'stroke-width': 1.3,
    }, g);
    subLabel(rx + 16, RHO_Y + 18, 'ρ', String(c.id), {
      'font-size': 12, 'font-weight': 700, fill: c.stroke, 'text-anchor': 'middle',
    }, g);
    el('line', {
      x1: rx + 32, y1: RHO_Y + 6, x2: rx + 32, y2: RHO_Y + RHO_H - 6,
      stroke: '#e0e0e0', 'stroke-width': 1,
    }, g);
    REPORTS[j].forEach((ok, idx) => {
      const cx = rx + 46 + idx * 28;
      text(cx, RHO_Y + 19, ok ? '✓' : '✗', {
        'font-size': 14,
        'font-weight': 700,
        fill: ok ? '#0e8f3e' : '#d9251c',
        'text-anchor': 'middle',
      }, g);
    });
    return { g, stem };
  });

  // Step 4: bottom Consensus Decision bar
  const consensusG = el('g', { opacity: 0 }, scene);
  el('rect', {
    x: CONS_X, y: CONS_Y, width: CONS_W, height: CONS_H, rx: 4,
    fill: '#fafafa', stroke: '#222', 'stroke-width': 1.5,
  }, consensusG);
  text(CONS_X + 20, CONS_Y + 34, 'Consensus', {
    'font-size': 14, 'font-weight': 700, fill: '#111',
  }, consensusG);

  const outcomePills = OUTCOMES.map((o, idx) => {
    const px = CONS_X + 120 + idx * 120;
    const py = CONS_Y + 11;
    const pw = 108;
    const ph = 36;
    const g = el('g', { opacity: 0 }, consensusG);
    const stroke = o.ok ? '#0e8f3e' : '#d9251c';
    const fill = o.ok ? '#e9f5ec' : '#fdecec';
    el('rect', { x: px, y: py, width: pw, height: ph, rx: 3, fill, stroke, 'stroke-width': 1.5 }, g);
    subLabel(px + 22, py + 22, 'tr', o.sub, {
      'font-size': 13, 'font-weight': 700, fill: '#111', 'text-anchor': 'middle',
    }, g);
    text(px + 55, py + 23, o.ok ? '✓' : '✗', {
      'font-size': 15, 'font-weight': 700, fill: stroke, 'text-anchor': 'middle',
    }, g);
    text(px + 86, py + 22, o.tally, {
      'font-size': 11, fill: '#666', 'text-anchor': 'middle',
    }, g);
    return g;
  });

  // Ghost outlines on left (where user rows start)
  const ghostLayer = el('g', { opacity: 0.35 }, scene);
  for (let r = 0; r < 4; r++) {
    const y = ROW_Y0 + r * ROW_STEP;
    el('rect', {
      x: U_TX_X, y, width: TX_W, height: CELL, rx: 2,
      fill: 'none', stroke: '#ccc', 'stroke-width': 1, 'stroke-dasharray': '3 3',
    }, ghostLayer);
    for (let c = 0; c < COLS.length; c++) {
      const x = U_TAG_X0 + c * (CELL + U_TAG_GAP);
      el('rect', {
        x, y, width: CELL, height: CELL, rx: 2,
        fill: 'none', stroke: '#ccc', 'stroke-width': 1, 'stroke-dasharray': '3 3',
      }, ghostLayer);
    }
  }

  // Block b outer frame in Proposer
  const blockFrameG = el('g', { opacity: 0 }, scene);
  el('rect', {
    x: P_TX_X_OUT - 8, y: ROW_Y0 - 8, width: TX_W + 16, height: MATRIX_H + 16, rx: 3,
    fill: '#fff', stroke: '#111', 'stroke-width': 1.8,
  }, blockFrameG);
  text(P_TX_X_OUT + TX_W / 2, ROW_Y0 - 17, 'b', {
    'font-size': 14, 'font-weight': 700, fill: '#111', 'text-anchor': 'middle',
  }, blockFrameG);

  // Dashed column frames in Proposer
  const colFrames = COLS.map((c, j) => {
    const g = el('g', { opacity: 0 }, scene);
    const x = P_COL_X0 + j * P_COL_STEP;
    el('rect', {
      x: x - 6, y: ROW_Y0 - 8, width: CELL + 12, height: MATRIX_H + 16, rx: 3,
      fill: 'none', stroke: c.stroke, 'stroke-width': 1.4, 'stroke-dasharray': '4 3',
    }, g);
    subLabel(x + CELL / 2, ROW_Y0 - 17, 'γ', String(c.id), {
      'font-size': 14, 'font-weight': 700, fill: c.stroke, 'text-anchor': 'middle',
    }, g);
    return g;
  });

  const movingLayer = el('g', {}, scene);

  const txNodes = [0, 1, 2, 3].map(r => {
    const g = el('g', {}, movingLayer);
    el('rect', { width: TX_W, height: CELL, rx: 2, fill: '#fff', stroke: '#222', 'stroke-width': 1.4 }, g);
    subLabel(TX_W / 2, 16, 'tr', String(r + 1), {
      'font-size': 12, 'font-weight': 700, fill: '#111', 'text-anchor': 'middle',
    }, g);
    return g;
  });

  const flyBlocks = COLS.map(() => {
    const g = el('g', { opacity: 0 }, movingLayer);
    el('rect', { width: SLOT_W, height: SLOT_H, rx: 3, fill: '#fff', stroke: '#111', 'stroke-width': 1.6 }, g);
    text(SLOT_W / 2, 30, 'b', { 'font-size': 16, 'font-weight': 700, fill: '#111', 'text-anchor': 'middle' }, g);
    return g;
  });

  const tagCells = [0, 1, 2, 3].map(() =>
    COLS.map(c =>
      el('rect', {
        width: CELL, height: CELL, rx: 2,
        fill: c.fill, stroke: c.stroke, 'stroke-width': 1.5,
      }, movingLayer)
    )
  );

  const deliveredLabels = COLS.map((c, j) =>
    subLabel(VAL_XS[j] + COL_DX + SLOT_W / 2, VAL_Y + 42, 'γ', String(c.id), {
      class: 'mac-halo', 'font-size': 14, 'font-weight': 700, fill: c.stroke, 'text-anchor': 'middle', opacity: 0,
    }, movingLayer)
  );

  function bezierPt(p0x, p0y, c1x, c1y, c2x, c2y, p1x, p1y, t) {
    const u = 1 - t;
    const tt = t * t;
    const uu = u * u;
    const uuu = uu * u;
    const ttt = tt * t;
    return [
      uuu * p0x + 3 * uu * t * c1x + 3 * u * tt * c2x + ttt * p1x,
      uuu * p0y + 3 * uu * t * c1y + 3 * u * tt * c2y + ttt * p1y,
    ];
  }

  function render(now) {
    const fadeIn = now < FADE_IN ? clamp(now / FADE_IN) : 1;
    const fadeOut = now > HOLD_END ? clamp(1 - (now - HOLD_END) / FADE_OUT) : 1;
    scene.setAttribute('opacity', Math.min(fadeIn, fadeOut).toFixed(3));

    let activeIdx = 0;
    for (let i = 0; i < STEPS.length; i++) {
      if (now >= STEPS[i].t) activeIdx = i;
    }
    stepEls.forEach(({ pill, lbl }, i) => {
      const on = i === activeIdx;
      pill.setAttribute('fill', on ? '#e8efff' : '#fff');
      pill.setAttribute('class', on ? 'mac-step-pill is-active' : 'mac-step-pill');
      lbl.setAttribute('fill', on ? '#2424d4' : '#888');
      lbl.setAttribute('font-weight', on ? '700' : '400');
      lbl.setAttribute('class', on ? 'mac-step-lbl is-active' : 'mac-step-lbl');
    });

    const pSlice = seg(now, 3.1, 4.4);
    const pWire = seg(now, 5.2, 6.2);
    const pDist = seg(now, 5.3, 7.1);

    blockFrameG.setAttribute('opacity', pSlice.toFixed(3));
    const frameOp = pSlice * lerp(1, 0.3, seg(now, 5.5, 6.8));
    colFrames.forEach(g => g.setAttribute('opacity', frameOp.toFixed(3)));

    for (let r = 0; r < 4; r++) {
      const pSub = seg(now, 0.4 + r * 0.28, 1.55 + r * 0.28);
      const y = ROW_Y0 + r * ROW_STEP;
      const txX = lerp(lerp(U_TX_X, P_TX_X_IN, pSub), P_TX_X_OUT, pSlice);
      txNodes[r].setAttribute('transform', `translate(${txX.toFixed(2)}, ${y})`);
    }

    for (let r = 0; r < 4; r++) {
      const pSub = seg(now, 0.4 + r * 0.28, 1.55 + r * 0.28);
      const yRow = ROW_Y0 + r * ROW_STEP;
      for (let j = 0; j < COLS.length; j++) {
        const uX = U_TAG_X0 + j * (CELL + U_TAG_GAP);
        const pInX = P_TAG_X0_IN + j * (CELL + P_TAG_GAP_IN);
        const pOutX = P_COL_X0 + j * P_COL_STEP;
        const startX = lerp(lerp(uX, pInX, pSub), pOutX, pSlice);

        const dstW = 34;
        const dstH = 8;
        const dstX = VAL_XS[j] + COL_DX + (SLOT_W - dstW) / 2;
        const dstY = SLOT_Y + 4.5 + r * 11;

        let x = startX;
        let y = yRow;
        let w = CELL;
        let h = CELL;

        if (pDist > 0) {
          const cy1 = yRow + 64;
          const cy2 = dstY - 54;
          [x, y] = bezierPt(startX, yRow, startX, cy1, dstX, cy2, dstX, dstY, pDist);
          w = lerp(CELL, dstW, pDist);
          h = lerp(CELL, dstH, pDist);
        }

        const rect = tagCells[r][j];
        rect.setAttribute('x', x.toFixed(2));
        rect.setAttribute('y', y.toFixed(2));
        rect.setAttribute('width', w.toFixed(2));
        rect.setAttribute('height', h.toFixed(2));
      }
    }

    const showWire = pWire > 0.001;
    blkPaths.forEach(({ p, len }) => {
      p.setAttribute('opacity', showWire ? '1' : '0');
      p.setAttribute('stroke-dashoffset', (len * (1 - pWire)).toFixed(2));
    });
    colPaths.forEach(({ p, len }) => {
      p.setAttribute('opacity', showWire ? '0.85' : '0');
      p.setAttribute('stroke-dashoffset', (len * (1 - pWire)).toFixed(2));
    });

    const pLand = seg(now, 6.75, 7.2);
    const bStartX = P_TX_X_OUT + (TX_W - SLOT_W) / 2;
    const bStartY = ROW_Y0 + (MATRIX_H - SLOT_H) / 2;
    COLS.forEach((c, j) => {
      const vx = VAL_XS[j];
      const bEndX = vx + BLK_DX;
      const bEndY = SLOT_Y;
      const [bx, by] = bezierPt(
        bStartX, bStartY,
        bStartX, busY,
        bEndX, busY,
        bEndX, bEndY,
        pDist
      );
      flyBlocks[j].setAttribute('opacity', pDist > 0.02 ? clamp(pDist * 5).toFixed(3) : '0');
      flyBlocks[j].setAttribute('transform', `translate(${bx.toFixed(2)}, ${by.toFixed(2)})`);

      valCards[j].colSlot.setAttribute('stroke', pLand > 0.5 ? c.stroke : '#e2e2e2');
      valCards[j].colSlot.setAttribute('stroke-dasharray', pLand > 0.5 ? 'none' : '3 3');
      valCards[j].colSlot.setAttribute('fill', pLand > 0.5 ? '#fff' : '#fafafa');
      deliveredLabels[j].setAttribute('opacity', pLand.toFixed(3));
    });

    // Step 4a: report vectors appear below each validator
    reportGroups.forEach(({ g, stem }, j) => {
      const pRep = seg(now, 7.75 + j * 0.08, 8.2 + j * 0.08);
      g.setAttribute('opacity', pRep.toFixed(3));
      stem.setAttribute('opacity', pRep.toFixed(3));
      const dy = lerp(-4, 0, pRep);
      g.setAttribute('transform', `translate(0, ${dy.toFixed(2)})`);
    });

    // Step 4b: vote vectors converge into the Consensus bar
    const pVoteWire = seg(now, 8.55, 9.25);
    const showVote = pVoteWire > 0.001;
    votePaths.forEach(({ p, len }) => {
      p.setAttribute('opacity', showVote ? '0.65' : '0');
      p.setAttribute('stroke-dashoffset', (len * (1 - pVoteWire)).toFixed(2));
    });

    const pCons = seg(now, 9.1, 9.55);
    consensusG.setAttribute('opacity', pCons.toFixed(3));
    outcomePills.forEach((g, idx) => {
      const pPill = seg(now, 9.35 + idx * 0.12, 9.75 + idx * 0.12);
      g.setAttribute('opacity', pPill.toFixed(3));
    });
  }

  const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  let paused = reduced;
  let inView = true;
  let elapsed = reduced ? 10.6 : FADE_IN;
  let lastTs = null;
  let rafId = null;

  function schedule() {
    if (!paused && inView && rafId === null) {
      rafId = requestAnimationFrame(tick);
    }
  }

  function stop() {
    if (rafId !== null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    lastTs = null;
  }

  svg.addEventListener('click', () => {
    paused = !paused;
    if (paused) stop();
    else schedule();
  });

  stepEls.forEach(({ g, step }) => {
    g.addEventListener('click', e => {
      e.stopPropagation();
      elapsed = step.inspect;
      paused = true;
      stop();
      render(elapsed);
    });
  });

  if ('IntersectionObserver' in window) {
    new IntersectionObserver(([entry]) => {
      inView = entry.isIntersecting;
      if (inView) schedule();
      else stop();
    }, { threshold: 0.05 }).observe(container);
  }

  render(elapsed);
  schedule();

  function tick(ts) {
    rafId = null;
    if (!paused && inView) {
      if (lastTs !== null) {
        const dt = Math.min((ts - lastTs) / 1000, 0.1);
        elapsed = (elapsed + dt) % TOTAL;
      }
      lastTs = ts;
      render(elapsed);
      schedule();
    }
  }
}

const elTarget = document.getElementById('mac-column-slicing-loop');
if (elTarget) mount(elTarget);
