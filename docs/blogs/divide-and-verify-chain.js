// One dependency chain on the left, three independent checks on the right.
// The animation shows ordering only. The proposer has already built the header.
const host = document.getElementById('verification-chain');
const ns = 'http://www.w3.org/2000/svg';
function add(parent, tag, attrs, text) {
  const el = document.createElementNS(ns, tag);
  for (const [name, value] of Object.entries(attrs)) el.setAttribute(name, value);
  if (text !== undefined) el.textContent = text;
  parent.append(el);
  return el;
}

const svg = add(host, 'svg', {
  xmlns: ns, viewBox: '0 0 760 340', width: '100%', role: 'img',
  'aria-labelledby': 'chain-title chain-description', 'font-family': 'monospace',
  'text-anchor': 'middle', fill: 'var(--ink)',
});
// Keep labels close to the article's 13px text as the viewBox scales down.
svg.style.fontSize = 'clamp(13px, 30px - 2.2vw, 17px)';
add(svg, 'title', { id: 'chain-title' }, 'SLH-DSA verification with two XMSS layers');
add(svg, 'desc', { id: 'chain-description' },
  'Standard verification recovers the FORS key r₀, then the first XMSS root r₁, then the public key root. The header supplies r₀ and r₁, allowing the three checks to run independently.');

function text(x, y, value, attrs = {}) {
  return add(svg, 'text', { x, y, ...attrs }, value);
}
function panel(x, w, title, input, shared) {
  const center = x + w / 2;
  text(center, 24, title, { 'font-weight': 700, 'font-size': '1.05em' });
  add(svg, 'rect', {
    x, y: 41, width: w, height: 36, rx: 3,
    fill: shared ? 'var(--tint)' : 'var(--panel)',
    stroke: shared ? 'var(--blue)' : 'var(--border)',
  });
  text(center, 64, input, { fill: shared ? 'var(--blue)' : 'var(--ink)' });
}

add(svg, 'path', { d: 'M248 5V331', stroke: 'var(--border)' });
panel(4, 228, 'Standard Verification', 'σ = (R, τ₀, τ₁, τ₂)', false);
panel(264, 492, 'Distributed Verification', 'Shared header (R, r₀, r₁)', true);

// Each arrow carries the input used by the next operation. The input
// labels remain visible even while the animation is paused.
function arrow(x, start, end, input) {
  const edge = add(svg, 'g', { fill: 'var(--muted)' });
  add(edge, 'rect', { x: x - 0.85, y: start, width: 1.7, height: end - start - 6 });
  add(edge, 'path', { d: 'M' + x + ' ' + end + 'l-4.5 -8h9Z' });
  if (input) add(edge, 'text', {
    x: x + 12, y: (start + end) / 2 + 5, 'text-anchor': 'start', 'font-weight': 700,
  }, input);
  const pulse = add(svg, 'circle', { cx: x, r: 4, fill: 'var(--blue)' });
  return progress => {
    edge.setAttribute('fill', progress > 0 ? 'var(--blue)' : 'var(--muted)');
    pulse.setAttribute('opacity', progress > 0 && progress < 1 ? 1 : 0);
    pulse.setAttribute('cy', start + progress * (end - start - 5));
  };
}

const stages = ['FORS', 'XMSS₁', 'XMSS₂'];
const pieces = ['τ₀', 'τ₁', 'τ₂'];
const inputs = ['μ', 'r₀', 'r₁'];
const targets = ['r₀', 'r₁', 'vk.root'];

function stage(i, x, y, start, parallel) {
  const enter = arrow(x, start, y - 19, inputs[i]);
  const op = add(svg, 'g', { transform: 'translate(' + x + ' ' + y + ')' });
  const frame = add(op, 'rect', { x: -64, y: -18, width: 128, height: 36, rx: 3, 'stroke-width': 1.4 });
  add(op, 'text', { x: -19, y: '0.35em', 'font-weight': 700 }, stages[i]);
  const divider = add(op, 'path', { d: 'M23 -18V18' });
  add(op, 'text', { x: 43, y: '0.35em' }, pieces[i]);

  // Intermediate results on the standard side feed the next arrow directly.
  let exit, mark;
  if (parallel || i === 2) {
    const bottom = parallel ? 230 : 305;
    exit = arrow(x, y + 19, bottom);
    text(x, bottom + 23, '= ' + targets[i]);
    mark = add(svg, 'path', {
      d: 'M' + x + ' ' + (bottom + 18) + 'l4 4 9 -11', fill: 'none',
      style: 'transform: translateX(' + (i === 2 ? 3.25 : 1.7) + 'em)',
      stroke: 'var(--green)', 'stroke-linecap': 'round', 'stroke-width': 2.4,
    });
  }
  return t => {
    const active = t >= 0.36 && t < 1.12;
    const done = t >= 1.12;
    enter(Math.min(1, Math.max(0, t / 0.36)));
    frame.setAttribute('fill', active ? 'var(--blue)' : done ? 'var(--tint)' : 'var(--bg)');
    frame.setAttribute('stroke', active || done ? 'var(--blue)' : 'var(--border)');
    divider.setAttribute('stroke', active ? 'var(--bg)' : done ? 'var(--blue)' : 'var(--border)');
    op.setAttribute('fill', active ? 'var(--bg)' : done ? 'var(--blue)' : 'var(--ink)');
    if (exit) {
      exit(Math.min(1, Math.max(0, (t - 1.12) / 0.36)));
      mark.setAttribute('opacity', t >= 1.48 ? 1 : 0);
    }
  };
}
const serial = stages.map((_, i) => stage(i, 118, 125 + i * 67, i ? 77 + i * 67 : 78, false));
const parallel = stages.map((_, i) => stage(i, 346 + i * 164, 161, 78, true));
text(510, 294, 'Each validator runs its assigned checks.', { fill: 'var(--muted)', 'font-size': '0.95em' });

function render(t) {
  serial.forEach((draw, i) => draw(t - i * 1.12));
  parallel.forEach(draw => draw(t));
}

let paused = matchMedia('(prefers-reduced-motion: reduce)').matches;
let visible = false, elapsed = paused ? 4 : 0, previous, frame;
function tick(now) {
  if (previous !== undefined) elapsed = (elapsed + Math.min(100, now - previous) / 1000) % 6.4;
  previous = now;
  render(elapsed - 0.35);
  frame = requestAnimationFrame(tick);
}
function sync() {
  cancelAnimationFrame(frame);
  previous = undefined;
  host.setAttribute('aria-label', (paused ? 'Play' : 'Pause') + ' verification animation');
  if (visible && !paused) frame = requestAnimationFrame(tick);
}
host.addEventListener('click', () => {
  paused = !paused;
  sync();
});
new IntersectionObserver(([entry]) => {
  visible = entry.intersectionRatio >= 0.35;
  sync();
}, { threshold: 0.35 }).observe(host);
render(paused ? 4 : 0);
sync();
