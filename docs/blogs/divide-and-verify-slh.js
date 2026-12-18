// Unified SLH-DSA-128s (d = 7) animated explainer:
// Phase 1: Proposer verifies the full dependency chain left-to-right (tau0..tau7 -> vk.root).
// Phase 2: Proposer lifts intermediate roots r0..r6 straight up into shared header sigma-bar, cutting the seams.
// Phase 3: Detached pieces ship to 2f+1 = 3 of 6 validators; 4 honest voters cover all 8 checks.
const root = document.getElementById('slh-unified');
if (root) {
  const ns = 'http://www.w3.org/2000/svg';
  const SUBS = ['₀', '₁', '₂', '₃', '₄', '₅', '₆', '₇'];

  const el = (tag, attrs = {}, content) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (content !== undefined) node.textContent = content;
    return node;
  };
  const svgEl = (parent, tag, attrs = {}, content) => {
    const node = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (content !== undefined) node.textContent = content;
    parent.appendChild(node);
    return node;
  };
  const clamp = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v));
  const ease = t => t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;

  // Controls toolbar
  const bar = el('div', { class: 'slh-controls' });
  const stepLabels = ['1. Proposer verifies', '2. Split signature', '3. Ship to validators'];
  const stepStarts = [0.0, 3.15, 5.2];
  const stepSnapshots = [2.75, 5.05, 8.6];
  const stepBtns = stepLabels.map((lbl, idx) => {
    const b = el('button', { type: 'button', class: 'slh-tab', 'data-step': String(idx) }, lbl);
    bar.appendChild(b);
    return b;
  });

  const stage = el('div', { class: 'slh-stage' });
  root.append(bar, stage);

  // Vertical shift DY = 28px to give the Proposer container clean top chrome.
  const DY = 28;
  const H = 354;

  const svg = svgEl(stage, 'svg', {
    xmlns: ns, viewBox: '0 0 760 ' + H, width: '100%', role: 'img',
    'aria-labelledby': 'slh-title slh-desc', 'font-family': 'monospace',
    'font-size': '12', 'text-anchor': 'middle', fill: 'var(--ink)',
  });
  svgEl(svg, 'title', { id: 'slh-title' }, 'Distributed verification for SLH-DSA-128s');
  svgEl(svg, 'desc', { id: 'slh-desc' },
    'First, the proposer verifies the full signature sequentially from mu through FORS tau0 and seven XMSS layers tau1..tau7 to vk.root. ' +
    'Next, the proposer lifts intermediate roots r0..r6 into shared header sigma-bar so all eight checks become independent. ' +
    'Finally, the proposer ships each piece to 2f+1=3 of 6 validators so the four honest voters cover every check.');

  svgEl(svg, 'rect', { width: 760, height: H, fill: 'var(--bg)' });

  // --- PROPOSER CONTAINER ---
  const propFrame = svgEl(svg, 'rect', {
    x: 1, y: 4, width: 758, height: 158, rx: 4,
    fill: 'var(--bg)', stroke: 'var(--border)', 'stroke-width': 1.2,
  });
  const propTitle = svgEl(svg, 'text', {
    x: 14, y: 22, 'text-anchor': 'start', fill: 'var(--blue)', 'font-weight': 700, 'font-size': '12',
  }, 'Proposer');
  const propAction = svgEl(svg, 'text', {
    x: 746, y: 22, 'text-anchor': 'end', fill: 'var(--blue)', 'font-size': '11',
  }, 'verifies full chain once (μ → r₀ → … → vk.root)');

  // --- BAND 1: Shared Header Bar (x = 62..642, y = 36..72) ---
  const hdrY = 12 + DY - 4; // 36
  const hdrBg = svgEl(svg, 'rect', {
    x: 62, y: hdrY, width: 580, height: 36, rx: 3,
    fill: 'var(--panel)', stroke: 'var(--border)', 'stroke-width': 1.2, 'stroke-dasharray': '4 3',
  });
  const hdrLabel = svgEl(svg, 'text', {
    x: 74, y: hdrY + 22, 'text-anchor': 'start', fill: 'var(--muted)', 'font-weight': 700, 'font-size': '11.5',
  }, 'Header σ̄ (128 B): R');

  // --- BAND 2: Signature Bar (x = 62..642, y = 110..146) ---
  const barY = 86 + DY - 4, barH = 36; // 110..146
  const seamXs = [250, 306, 362, 418, 474, 530, 586];

  // Input mu -> tau0
  svgEl(svg, 'text', { x: 24, y: barY + 22, 'font-weight': 700, fill: 'var(--ink)' }, 'μ');
  const muArrow = svgEl(svg, 'g', { fill: 'var(--muted)', stroke: 'var(--muted)' });
  svgEl(muArrow, 'line', { x1: 34, y1: barY + 18, x2: 54, y2: barY + 18, 'stroke-width': 1.6 });
  svgEl(muArrow, 'path', { d: 'M59 ' + (barY + 18) + 'l-7 -4v8Z', stroke: 'none' });

  // Output tau7 -> vk.root
  const vkArrow = svgEl(svg, 'g', { fill: 'var(--muted)', stroke: 'var(--muted)' });
  svgEl(vkArrow, 'line', { x1: 644, y1: barY + 18, x2: 666, y2: barY + 18, 'stroke-width': 1.6 });
  svgEl(vkArrow, 'path', { d: 'M671 ' + (barY + 18) + 'l-7 -4v8Z', stroke: 'none' });
  const vkText = svgEl(svg, 'text', {
    x: 676, y: barY + 22, 'text-anchor': 'start', fill: 'var(--muted)', 'font-weight': 700,
  }, 'vk.root');
  const vkCheck = svgEl(svg, 'path', {
    d: 'M733 ' + (barY + 17) + 'l4 4 9 -11', fill: 'none', stroke: 'var(--green)',
    'stroke-width': 2.2, 'stroke-linecap': 'round', opacity: 0,
  });

  // 8 piece boxes: tau0 (62..250), tau1..tau7 (250 + k*56, w=56)
  const pieceBoxes = [];
  const pieceTexts = [];
  const bundleColors = [
    { stroke: 'var(--blue)', tint: 'var(--tint)' },
    { stroke: 'var(--teal)', tint: 'var(--teal-tint)' },
    { stroke: 'var(--amber)', tint: 'var(--amber-tint)' },
  ];
  const bundleOf = i => (i === 0 ? 0 : i <= 3 ? 1 : 2);

  for (let i = 0; i < 8; i++) {
    const x0 = i === 0 ? 62 : 250 + (i - 1) * 56;
    const w0 = i === 0 ? 188 : 56;
    const rect = svgEl(svg, 'rect', {
      x: x0, y: barY, width: w0, height: barH, rx: 2,
      fill: 'var(--panel)', stroke: 'var(--border)', 'stroke-width': 1.2,
    });
    const label = i === 0 ? 'τ₀ · FORS' : 'τ' + SUBS[i];
    const txt = svgEl(svg, 'text', {
      x: x0 + w0 / 2, y: barY + 22, fill: 'var(--ink)', 'font-weight': 700,
    }, label);
    pieceBoxes.push({ rect, x0, w0, b: bundleOf(i) });
    pieceTexts.push(txt);
  }

  // Faint vertical lift guide lines (seam -> header slot)
  const liftGuides = seamXs.map(sx => svgEl(svg, 'line', {
    x1: sx, y1: hdrY + 36, x2: sx, y2: barY, stroke: 'var(--blue)',
    'stroke-width': 1, 'stroke-dasharray': '2 3', opacity: 0,
  }));
  svgEl(svg, 'text', {
    x: 156, y: barY - 10, fill: 'var(--muted)', 'font-size': '10.5',
    'paint-order': 'stroke', stroke: 'var(--bg)', 'stroke-width': 5, 'stroke-linejoin': 'round',
  }, 'FORS (2,912 B)');
  svgEl(svg, 'text', {
    x: 446, y: barY - 10, fill: 'var(--muted)', 'font-size': '10.5',
    'paint-order': 'stroke', stroke: 'var(--bg)', 'stroke-width': 5, 'stroke-linejoin': 'round',
  }, '7 × XMSS (704 B each)');

  // 7 floating intermediate root pills r0..r6
  const rootPills = seamXs.map((sx, j) => {
    const g = svgEl(svg, 'g', { transform: 'translate(' + sx + ' ' + (barY + 18) + ')', opacity: 0 });
    const bg = svgEl(g, 'rect', {
      x: -14, y: -10, width: 28, height: 20, rx: 3,
      fill: 'var(--tint)', stroke: 'var(--blue)', 'stroke-width': 1.2,
    });
    const tx = svgEl(g, 'text', { x: 0, y: 4, fill: 'var(--blue)', 'font-weight': 700, 'font-size': '11' }, 'r' + SUBS[j]);
    return { g, bg, tx, sx };
  });

  // --- BAND 3: Routing Buses & Validator Cards (V1..V6) ---
  const cardW = 112, cardY = 232, cardH = 72;
  const cardXs = [1, 128, 255, 382, 520, 647];
  const centers = cardXs.map(x => x + cardW / 2);

  // Dashed divider between V4 (honest voters) and V5/V6
  const quorumSplit = svgEl(svg, 'path', {
    d: 'M507 220V350', stroke: 'var(--border)', 'stroke-width': 1.1, 'stroke-dasharray': '3 3', opacity: 0.25,
  });

  // Bundle brackets below tau1..tau3 and tau4..tau7
  const bracket1 = svgEl(svg, 'path', {
    d: 'M256 ' + (barY + barH + 3) + 'V' + (barY + barH + 8) + 'H412V' + (barY + barH + 3),
    fill: 'none', stroke: 'var(--teal)', 'stroke-width': 1.2, opacity: 0,
  });
  const bracket2 = svgEl(svg, 'path', {
    d: 'M424 ' + (barY + barH + 3) + 'V' + (barY + barH + 8) + 'H636V' + (barY + barH + 3),
    fill: 'none', stroke: 'var(--amber)', 'stroke-width': 1.2, opacity: 0,
  });

  // 3 orthogonal bus groups + pulses
  const busSpecs = [
    { srcX: 156, srcY: barY + barH, busY: 176, drops: [centers[0], centers[1], centers[2] - 15], col: 'var(--blue)' },
    { srcX: 334, srcY: barY + barH + 8, busY: 194, drops: [centers[2] + 15, centers[3] - 15, centers[4] - 15], col: 'var(--teal)' },
    { srcX: 530, srcY: barY + barH + 8, busY: 212, drops: [centers[3] + 15, centers[4] + 15, centers[5]], col: 'var(--amber)' },
  ];
  const buses = busSpecs.map(spec => {
    const g = svgEl(svg, 'g', { opacity: 0 });
    const dMain = 'M' + spec.srcX + ' ' + spec.srcY + 'V' + spec.busY +
      ' M' + Math.min(...spec.drops) + ' ' + spec.busY + 'H' + Math.max(...spec.drops);
    svgEl(g, 'path', { d: dMain, fill: 'none', stroke: spec.col, 'stroke-width': 1.5 });
    const pulses = spec.drops.map(dx => {
      svgEl(g, 'path', { d: 'M' + dx + ' ' + spec.busY + 'V' + (cardY - 5), fill: 'none', stroke: spec.col, 'stroke-width': 1.5 });
      svgEl(g, 'path', { d: 'M' + dx + ' ' + (cardY - 1) + 'l-4 -7h8Z', fill: spec.col });
      const dot = svgEl(g, 'circle', { cx: spec.srcX, cy: spec.srcY, r: 3.5, fill: spec.col, opacity: 0 });
      return { dot, dx };
    });
    return { g, spec, pulses };
  });

  // Validator cards V1..V6
  const BUNDLES = [
    { lbl: 'τ₀', fill: 'var(--tint)', stroke: 'var(--blue)', ink: 'var(--blue)' },
    { lbl: 'τ₁–₃', fill: 'var(--teal-tint)', stroke: 'var(--teal)', ink: 'var(--teal)' },
    { lbl: 'τ₄–₇', fill: 'var(--amber-tint)', stroke: 'var(--amber)', ink: 'var(--amber)' },
  ];
  const valSpecs = [
    { idx: 0, assigned: [0], kind: 'honest', foot: 'checked' },
    { idx: 1, assigned: [0], kind: 'honest', foot: 'checked' },
    { idx: 2, assigned: [0, 1], kind: 'honest', foot: 'checked' },
    { idx: 3, assigned: [1, 2], kind: 'honest', foot: 'checked' },
    { idx: 4, assigned: [1, 2], kind: 'byz', foot: 'may skip' },
    { idx: 5, assigned: [2], kind: 'late', foot: 'arrives later' },
  ];

  const valCards = valSpecs.map(v => {
    const x = cardXs[v.idx], cx = centers[v.idx];
    const g = svgEl(svg, 'g', { opacity: 0.25 });
    const cStroke = v.kind === 'honest' ? 'var(--border)' : v.kind === 'byz' ? 'var(--red)' : '#aaa';
    const cFill = v.kind === 'late' ? 'var(--panel)' : 'var(--bg)';
    const cAttrs = { x, y: cardY, width: cardW, height: cardH, rx: 4, fill: cFill, stroke: cStroke, 'stroke-width': 1.2 };
    if (v.kind === 'late') cAttrs['stroke-dasharray'] = '3 2';
    svgEl(g, 'rect', cAttrs);
    svgEl(g, 'text', {
      x: x + 10, y: cardY + 20, 'text-anchor': 'start', 'font-weight': 700,
      fill: v.kind === 'late' ? 'var(--muted)' : 'var(--ink)',
    }, 'V' + SUBS[v.idx + 1]);
    const tag = svgEl(g, 'text', {
      x: x + cardW - 8, y: cardY + 20, 'text-anchor': 'end', 'font-weight': 700, 'font-size': '10.5',
      fill: v.kind === 'honest' ? 'var(--green)' : v.kind === 'byz' ? 'var(--red)' : 'var(--muted)',
      opacity: 0,
    }, v.kind === 'honest' ? '✓' : v.kind === 'byz' ? 'Byzantine' : 'late');

    // Mini packet inside card
    const pktG = svgEl(g, 'g', { opacity: 0 });
    const py = cardY + 34, ph = 26, px = x + 7, innerW = cardW - 14, wHdr = 18;
    svgEl(pktG, 'rect', { x: px, y: py, width: wHdr, height: ph, rx: 2, fill: 'var(--neutral)', stroke: '#999', 'stroke-width': 1 });
    svgEl(pktG, 'text', { x: px + wHdr / 2, y: py + 17, fill: 'var(--body)', 'font-size': '10.5' }, 'σ̄');

    const remW = innerW - wHdr - 3;
    const nP = v.assigned.length, gapP = 3;
    const pw = (remW - gapP * (nP - 1)) / nP;
    let curX = px + wHdr + 3;
    for (const pId of v.assigned) {
      const b = BUNDLES[pId];
      const pf = v.kind === 'late' ? 'var(--panel)' : b.fill;
      const ps = v.kind === 'late' ? '#999' : b.stroke;
      const pt = v.kind === 'late' ? 'var(--muted)' : b.ink;
      svgEl(pktG, 'rect', { x: curX, y: py, width: pw, height: ph, rx: 2, fill: pf, stroke: ps, 'stroke-width': 1.1 });
      svgEl(pktG, 'text', { x: curX + pw / 2, y: py + 17, fill: pt, 'font-weight': 700, 'font-size': '10' }, b.lbl);
      curX += pw + gapP;
    }

    return { g, tag, pktG };
  });

  // Footer coverage bracket with color-coded bundle pills
  const footerG = svgEl(svg, 'g', { opacity: 0 });
  const xH0 = cardXs[0], xH1 = cardXs[3] + cardW;
  svgEl(footerG, 'path', {
    d: 'M' + xH0 + ' 312V320H' + xH1 + 'V312', fill: 'none', stroke: 'var(--green)', 'stroke-width': 1.3,
  });
  svgEl(footerG, 'text', {
    x: 56, y: 342, 'text-anchor': 'start', fill: 'var(--green)', 'font-weight': 700, 'font-size': '11.5',
  }, '4 honest voters cover all 8 pieces:');
  const pillSpec = [
    { x: 310, w: 30, b: BUNDLES[0] },
    { x: 346, w: 40, b: BUNDLES[1] },
    { x: 392, w: 40, b: BUNDLES[2] },
  ];
  pillSpec.forEach(({ x, w, b }) => {
    svgEl(footerG, 'rect', { x, y: 328, width: w, height: 20, rx: 2, fill: b.fill, stroke: b.stroke, 'stroke-width': 1.1 });
    svgEl(footerG, 'text', { x: x + w / 2, y: 342, fill: b.ink, 'font-weight': 700, 'font-size': '10.5' }, b.lbl);
  });


  const CYCLE = 9.8;

  function render(t) {
    const activeStep = t < 3.0 ? 0 : t < 5.2 ? 1 : 2;
    stepBtns.forEach((b, idx) => b.setAttribute('aria-pressed', idx === activeStep ? 'true' : 'false'));

    // Highlight Proposer box while proposer is verifying (step 0) or building header (step 1)
    if (activeStep === 0) {
      propFrame.setAttribute('stroke', 'var(--blue)');
      propTitle.setAttribute('fill', 'var(--blue)');
      propAction.setAttribute('fill', 'var(--blue)');
      propAction.textContent = 'verifies full chain once (μ → r₀ → … → vk.root)';
    } else if (activeStep === 1) {
      propFrame.setAttribute('stroke', 'var(--blue)');
      propTitle.setAttribute('fill', 'var(--blue)');
      propAction.setAttribute('fill', 'var(--blue)');
      propAction.textContent = 'lifts intermediate roots r₀…r₆ into shared header σ̄';
    } else {
      propFrame.setAttribute('stroke', 'var(--border)');
      propTitle.setAttribute('fill', 'var(--ink)');
      propAction.setAttribute('fill', 'var(--muted)');
      propAction.textContent = 'ships each piece to 2f + 1 validators';
    }

    const walkProgress = clamp((t - 0.15) / 2.35);
    const walkIdx = walkProgress * 8;
    const liftT = ease(clamp((t - 3.2) / 1.35));
    const shipFade = clamp((t - 5.2) / 0.45);
    const pulseT = clamp((t - 5.35) / 1.35);
    const arriveFade = clamp((t - 6.4) / 0.5);
    const footerFade = clamp((t - 6.85) / 0.5);

    hdrBg.setAttribute('fill', liftT > 0.2 ? 'var(--tint)' : 'var(--panel)');
    hdrBg.setAttribute('stroke', liftT > 0.2 ? 'var(--blue)' : 'var(--border)');
    hdrBg.setAttribute('stroke-dasharray', liftT > 0.85 ? 'none' : '4 3');
    hdrLabel.setAttribute('fill', liftT > 0.2 ? 'var(--blue)' : 'var(--muted)');

    const muOn = t >= 0.1;
    muArrow.setAttribute('fill', muOn ? 'var(--blue)' : 'var(--muted)');
    muArrow.setAttribute('stroke', muOn ? 'var(--blue)' : 'var(--muted)');
    const vkOn = walkIdx >= 7.85;
    vkArrow.setAttribute('fill', vkOn ? 'var(--green)' : 'var(--muted)');
    vkArrow.setAttribute('stroke', vkOn ? 'var(--green)' : 'var(--muted)');
    vkText.setAttribute('fill', vkOn ? 'var(--green)' : 'var(--muted)');
    vkCheck.setAttribute('opacity', vkOn ? 1 : 0);

    const gap = 3.0 * liftT;
    pieceBoxes.forEach((p, i) => {
      let x = p.x0, w = p.w0;
      if (i === 0) w -= gap;
      else if (i === 1) { x += gap; w -= gap; }
      else if (i === 3) { w -= gap; }
      else if (i === 4) { x += gap; w -= gap; }
      p.rect.setAttribute('x', x.toFixed(1));
      p.rect.setAttribute('width', w.toFixed(1));
      pieceTexts[i].setAttribute('x', (x + w / 2).toFixed(1));

      if (liftT > 0.15) {
        const bc = bundleColors[p.b];
        p.rect.setAttribute('fill', bc.tint);
        p.rect.setAttribute('stroke', bc.stroke);
        p.rect.setAttribute('stroke-width', 1.3);
        pieceTexts[i].setAttribute('fill', bc.stroke);
      } else {
        const active = walkIdx >= i && walkIdx < i + 1;
        const done = walkIdx >= i + 1;
        p.rect.setAttribute('fill', active ? 'var(--blue)' : done ? 'var(--tint)' : 'var(--panel)');
        p.rect.setAttribute('stroke', active || done ? 'var(--blue)' : 'var(--border)');
        p.rect.setAttribute('stroke-width', active ? 1.5 : 1.2);
        pieceTexts[i].setAttribute('fill', active ? 'var(--bg)' : done ? 'var(--blue)' : 'var(--ink)');
      }
    });

    rootPills.forEach((rp, j) => {
      const appeared = walkIdx >= j + 0.9;
      const y = (barY + 18) + ((hdrY + 18) - (barY + 18)) * liftT;
      rp.g.setAttribute('transform', 'translate(' + rp.sx + ' ' + y.toFixed(1) + ')');
      rp.g.setAttribute('opacity', appeared || liftT > 0 ? 1 : 0);
      liftGuides[j].setAttribute('opacity', (0.65 * liftT).toFixed(2));
    });

    bracket1.setAttribute('opacity', shipFade.toFixed(2));
    bracket2.setAttribute('opacity', shipFade.toFixed(2));
    quorumSplit.setAttribute('opacity', (0.25 + 0.75 * shipFade).toFixed(2));

    buses.forEach(({ g, spec, pulses }) => {
      g.setAttribute('opacity', shipFade.toFixed(2));
      const showPulse = pulseT > 0 && pulseT < 1;
      pulses.forEach(({ dot, dx }) => {
        if (!showPulse) {
          dot.setAttribute('opacity', 0);
          return;
        }
        let px = spec.srcX, py = spec.srcY;
        if (pulseT < 0.3) {
          const u = pulseT / 0.3;
          py = spec.srcY + (spec.busY - spec.srcY) * u;
        } else if (pulseT < 0.65) {
          const u = (pulseT - 0.3) / 0.35;
          px = spec.srcX + (dx - spec.srcX) * u;
          py = spec.busY;
        } else {
          const u = (pulseT - 0.65) / 0.35;
          px = dx;
          py = spec.busY + (cardY - 4 - spec.busY) * u;
        }
        dot.setAttribute('cx', px.toFixed(1));
        dot.setAttribute('cy', py.toFixed(1));
        dot.setAttribute('opacity', 1);
      });
    });

    valCards.forEach(vc => {
      vc.g.setAttribute('opacity', (0.25 + 0.75 * shipFade).toFixed(2));
      vc.pktG.setAttribute('opacity', arriveFade.toFixed(2));
      vc.tag.setAttribute('opacity', arriveFade.toFixed(2));
    });
    footerG.setAttribute('opacity', footerFade.toFixed(2));

  }

  let paused = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let visible = false;
  let elapsed = paused ? stepSnapshots[2] : 0;
  let previous, frame;

  function tick(now) {
    if (previous !== undefined) elapsed = (elapsed + Math.min(100, now - previous) / 1000) % CYCLE;
    previous = now;
    render(elapsed);
    frame = requestAnimationFrame(tick);
  }
  function sync() {
    cancelAnimationFrame(frame);
    previous = undefined;
    stage.setAttribute('aria-label', (paused ? 'Play' : 'Pause') + ' SLH-DSA animation');
    if (visible && !paused) frame = requestAnimationFrame(tick);
  }

  stepBtns.forEach((b, idx) => {
    b.addEventListener('click', () => {
      elapsed = paused ? stepSnapshots[idx] : stepStarts[idx];
      render(elapsed);
      sync();
    });
  });
  stage.addEventListener('click', () => {
    paused = !paused;
    sync();
  });

  new IntersectionObserver(([entry]) => {
    visible = entry.intersectionRatio >= 0.25;
    sync();
  }, { threshold: 0.25 }).observe(root);

  render(elapsed);
  sync();
}
