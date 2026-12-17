'use strict';

// The same time axis is used for the connection state, latency, and event markers.
window.drawWatchTimeline = function drawWatchTimeline(canvas, samples, changes, select) {
  const ordered = [...samples].sort((a, b) => a.ts - b.ts);
  const latest = ordered.at(-1);
  const first = Math.min(ordered[0].ts, latest.ts - 60000);
  const last = latest.ts;
  const peak = Math.max(10, ...ordered.map((sample) => sample.ms || 0));
  const topLatency = Math.ceil(peak / 10) * 10;
  const events = ordered.filter((point, i) => {
    const previous = ordered[i - 1];
    return point.event || !previous || previous.ip !== point.ip || previous.level !== point.level || previous.adapter !== point.adapter;
  });
  events.push(...changes.filter((point) => point.ts >= first && point.ts <= last));
  events.sort((a, b) => a.ts - b.ts);
  const context = canvas.getContext('2d');
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  const scale = window.devicePixelRatio || 1;
  canvas.width = width * scale;
  canvas.height = height * scale;
  context.scale(scale, scale);
  const tokens = getComputedStyle(canvas);
  const color = (key) => tokens.getPropertyValue('--' + key).trim();
  const x = (time) => 60 + (time - first) / (last - first) * (width - 78);
  const y = (ms) => 139 - ms / topLatency * 79;
  const begin = x(first);
  const end = x(last);
  context.font = '12px ' + color('font');
  context.fillStyle = color('muted');
  context.fillText('State', 6, 28);
  context.fillText(topLatency + ' ms', 6, 64);
  context.fillText('0 ms', 6, 143);
  context.strokeStyle = color('line-strong');
  for (const row of [60, 100, 139]) {
    context.beginPath();
    context.moveTo(begin, row);
    context.lineTo(end, row);
    context.stroke();
  }
  ordered.forEach((point, index) => {
    const start = x(point.ts);
    const next = ordered[index + 1];
    context.fillStyle = color(point.level === 'ok' ? 'ok' : point.level === 'fail' ? 'danger' : 'warn');
    context.fillRect(start, 17, Math.max(2, (next ? x(next.ts) : end) - start), 13);
  });
  context.strokeStyle = color('accent');
  context.fillStyle = color('accent');
  context.lineWidth = 2;
  let previous = null;
  for (const point of ordered) {
    if (point.ms === null || point.ms === undefined) { previous = null; continue; }
    if (previous) {
      context.beginPath();
      context.moveTo(x(previous.ts), y(previous.ms));
      context.lineTo(x(point.ts), y(point.ms));
      context.stroke();
    }
    context.beginPath();
    context.arc(x(point.ts), y(point.ms), 2, 0, 2 * Math.PI);
    context.fill();
    previous = point;
  }
  for (const point of events) {
    context.beginPath();
    context.fillStyle = color(point.summary ? 'accent' : 'text');
    context.arc(x(point.ts), 39, 3, 0, 2 * Math.PI);
    context.fill();
  }
  const time = (ms) => new Date(ms).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  context.fillStyle = color('muted');
  context.fillText(time(first), begin, 163);
  context.textAlign = 'right';
  context.fillText(time(last), end, 163);
  canvas.onclick = (event) => {
    if (event.offsetX < begin || event.offsetX > end + 10 || event.offsetY > 53) return;
    const at = first + ((event.offsetX - begin) / (end - begin)) * (last - first);
    const eventPoint = events.reduce((best, point) => Math.abs(point.ts - at) < Math.abs(best.ts - at) ? point : best);
    select(eventPoint);
  };
  return events;
};
