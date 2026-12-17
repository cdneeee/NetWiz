'use strict';

/* One network's diagram. The page lays the cards out; this draws the cable they hang
   from, marks what the pointed-at device can talk to, and runs the gesture that
   connects two devices (drag from one's link button to the other, or click the
   button and then the other device). */
window.TopologyBoard = (() => {
  const states = new WeakMap();
  const observed = new Set();
  const handled = new WeakSet();
  const svgNS = 'http://www.w3.org/2000/svg';
  const TRUNK = 12; // where the cable runs down the board's left edge
  const DROP = 14; // from a row's rail down to its cards
  const TAP = 20; // from a card's left edge to the line that drops onto it
  let gesture;
  let armedBoard;
  let frame;

  const boardOf = (node) => node?.closest('.topology-board');
  // Both diagram cards and devices in the list can receive a drop.
  const endpointOf = (node) => node?.closest('[data-port]') || node?.closest('.topology-device')?.querySelector('[data-port]');
  const portOf = (node) => endpointOf(node)?.dataset.port;
  function canPair(from, to) {
    if (!from || !to || from.dataset.port === to.dataset.port) return false;
    const vmTarget = (a, b) => a.dataset.connectionKind === 'vm' && ['device', 'internet', 'pc', 'vm'].includes(b.dataset.connectionKind);
    return vmTarget(from, to) || vmTarget(to, from) || Boolean(boardOf(from) && boardOf(from) === boardOf(to));
  }
  const getState = (board) => {
    if (!states.has(board)) states.set(board, { drawing: new Map() });
    return states.get(board);
  };

  function curve(a, b, horizontal) {
    const bend = horizontal ? (b.x - a.x) * .48 : (b.y - a.y) * .48;
    const start = horizontal ? { x: a.x + bend, y: a.y } : { x: a.x, y: a.y + bend };
    const end = horizontal ? { x: b.x - bend, y: b.y } : { x: b.x, y: b.y - bend };
    return `M${a.x},${a.y} C${start.x},${start.y} ${end.x},${end.y} ${b.x},${b.y}`;
  }

  /* Connect the selected card and its peers, keeping their positions on the board. */
  function drawCable(board, preview, state, cards, source, reach) {
    // Offsets, not client rectangles: a card that is still sliding in is measured where it will rest.
    const place = (node) => {
      let left = 0;
      let top = 0;
      for (let at = node; at && at !== board; at = at.offsetParent) { left += at.offsetLeft; top += at.offsetTop; }
      return { left, top, bottom: top + node.offsetHeight };
    };
    const paths = { on: '', alternate: '' };
    const connected = [source, ...reach].map((port) => cards.get(port)).filter(Boolean);
    const internet = connected.find((card) => card.dataset.port === 'internet');
    const local = connected.filter((card) => card !== internet);
    const viaOtherNetwork = (card) => card.hasAttribute('data-internet-via-other-network');
    const fromInternet = source === 'internet';
    if (connected.length > 1 && local.length) {
      const taps = local.map((card) => ({ ...place(card), alternate: fromInternet && viaOtherNetwork(card) }));
      const rows = Map.groupBy(taps, (tap) => tap.top);
      const rowTops = [...rows.keys()].sort((a, b) => a - b);
      const firstRail = rowTops[0] - DROP;
      for (const [y, row] of rows) {
        const columns = row.map((card) => card.left + TAP);
        const start = rows.size > 1 || internet ? TRUNK : Math.min(...columns);
        paths.on += `M${start},${y - DROP}H${Math.max(...columns)}`;
        for (const [i, card] of row.entries()) paths[card.alternate ? 'alternate' : 'on'] += `M${columns[i]},${y - DROP}V${y}`;
      }
      if (rows.size > 1) paths.on += `M${TRUNK},${firstRail}V${rowTops.at(-1) - DROP}`;
      if (internet) {
        const alternate = fromInternet ? taps.every((tap) => tap.alternate) : viaOtherNetwork(cards.get(source));
        paths[alternate ? 'alternate' : 'on'] += `M${TRUNK},${place(internet).bottom}V${firstRail}`;
      }
    }
    state.cable ||= {};
    for (const [name, d] of Object.entries(paths)) {
      if (!state.cable[name]) {
        state.cable[name] = document.createElementNS(svgNS, 'path');
        state.cable[name].setAttribute('class', 'wire-' + name);
        preview.prepend(state.cable[name]);
      }
      if (state.cable[name].getAttribute('d') !== d) state.cable[name].setAttribute('d', d);
    }
  }

  function paint(board) {
    const bounds = board.getBoundingClientRect();
    if (!bounds.width || !bounds.height) return;
    const state = getState(board);
    const preview = board.querySelector(':scope > .topology-preview');
    const cards = new Map();
    for (const card of board.querySelectorAll('.topology-node')) cards.set(card.dataset.port, card);
    if (state.armed && !cards.has(state.armed)) cancel();
    if (state.hover && !cards.has(state.hover)) state.hover = null;
    const active = document.activeElement;
    const keyboard = board.contains(active) && active.matches(':focus-visible') ? portOf(active) : null;
    const focus = state.armed || (gesture?.board === board ? gesture.from : null) || state.hover || keyboard || board.querySelector('.pc-node')?.dataset.port;
    const reach = new Set(JSON.parse(cards.get(focus)?.dataset.peers || '[]'));
    drawCable(board, preview, state, cards, focus, reach);
    board.classList.toggle('arming', Boolean(state.armed));
    for (const [port, card] of cards) {
      card.classList.toggle('traced', port === focus);
      card.classList.toggle('lit', reach.has(port));
      card.classList.toggle('drop-target', card === gesture?.target);
      const button = card.querySelector('.topology-port');
      button?.setAttribute('aria-pressed', String(port === state.armed));
    }
    const keep = new Set();
    if (gesture?.board === board && gesture.moved) {
      const localPoint = (x, y) => ({ x: Math.round(x - bounds.left), y: Math.round(y - bounds.top) });
      const a = gesture.button.getBoundingClientRect();
      const start = localPoint(a.left + a.width / 2, a.top + a.height / 2);
      const target = gesture.target?.getBoundingClientRect();
      const targetPort = gesture.target?.querySelector('.topology-port')?.getBoundingClientRect() || target;
      let end = localPoint(gesture.x, gesture.y);
      if (target && targetPort) {
        const x = a.left + a.width / 2;
        const y = a.top + a.height / 2;
        end = x < target.left || x > target.right
          ? localPoint(x < target.left ? target.left : target.right, targetPort.top + targetPort.height / 2)
          : localPoint(targetPort.left + targetPort.width / 2, y < target.top ? target.top : target.bottom);
      }
      let path = state.drawing.get('drag');
      if (!path) {
        path = document.createElementNS(svgNS, 'path');
        path.setAttribute('class', 'wire-drag');
        state.drawing.set('drag', path);
        preview.append(path);
      }
      path.setAttribute('d', curve(start, end, Math.abs(end.x - start.x) > Math.abs(end.y - start.y)));
      keep.add('drag');
    }
    for (const [id, path] of state.drawing) if (!keep.has(id)) { path.remove(); state.drawing.delete(id); }
  }

  /** Pointing at a device selects its connections until the pointer leaves. */
  function hover(event) {
    const board = boardOf(event.currentTarget);
    if (!board) return;
    const state = getState(board);
    const port = portOf(event.currentTarget);
    if (event.type === 'pointerenter') state.hover = port;
    else if (state.hover === port) state.hover = null;
    schedule();
  }

  function schedule() {
    if (frame) return;
    frame = requestAnimationFrame(() => {
      frame = 0;
      scrollDrag();
      const boards = new Set(document.querySelectorAll('.topology-board'));
      if (armedBoard && !boards.has(armedBoard)) cancel();
      for (const board of observed) if (!boards.has(board)) { resize.unobserve(board); observed.delete(board); }
      for (const board of boards) {
        if (!observed.has(board)) { resize.observe(board); observed.add(board); }
        paint(board);
      }
    });
  }
  const resize = new ResizeObserver(schedule);
  document.addEventListener('scroll', (event) => {
    if (event.target.matches?.('.map, .modal-body')) schedule();
  }, { capture: true, passive: true });

  function findTarget() {
    const hit = endpointOf(document.elementFromPoint(gesture.x, gesture.y));
    const target = canPair(gesture.source, hit) ? hit : null;
    if (gesture.target === target) return;
    gesture.target?.classList.remove('drop-target');
    gesture.target = target;
    target?.classList.add('drop-target');
  }

  function scrollDrag() {
    if (!gesture?.moved) return;
    const scroller = gesture.board.closest('.modal-body, .map');
    if (!scroller) return;
    const { top, bottom } = scroller.getBoundingClientRect();
    const speed = gesture.y < top + 32 ? -9 : gesture.y > bottom - 32 ? 9 : 0;
    if (!speed) return;
    const before = scroller.scrollTop;
    scroller.scrollTop += speed;
    if (scroller.scrollTop !== before) { findTarget(); schedule(); }
  }

  function stopGesture() {
    if (!gesture) return;
    const { button, pointer, target } = gesture;
    gesture = null;
    target?.classList.remove('drop-target');
    if (button.hasPointerCapture(pointer)) button.releasePointerCapture(pointer);
    schedule();
  }

  function cancel() {
    if (!armedBoard && !gesture) return false;
    if (armedBoard) getState(armedBoard).armed = null;
    armedBoard = null;
    stopGesture();
    schedule();
    return true;
  }

  function start(event) {
    if (event.button !== 0 || gesture) return;
    const button = event.currentTarget;
    const source = endpointOf(button);
    gesture = { button, board: boardOf(button), source, from: source.dataset.port, pointer: event.pointerId, startX: event.clientX, startY: event.clientY };
    button.setPointerCapture(event.pointerId);
  }

  function move(event) {
    if (gesture?.pointer !== event.pointerId || gesture.button !== event.currentTarget) return;
    const x = event.clientX;
    const y = event.clientY;
    if (!gesture.moved && Math.hypot(x - gesture.startX, y - gesture.startY) < 5) return;
    Object.assign(gesture, { x, y, moved: true });
    findTarget();
    schedule();
  }

  function finish(event, request) {
    if (gesture?.pointer !== event.pointerId || gesture.button !== event.currentTarget) return;
    if (gesture.moved) move(event);
    const { moved, from, target, button } = gesture;
    stopGesture();
    if (!moved) return;
    handled.add(button);
    setTimeout(() => handled.delete(button), 0);
    cancel();
    if (target?.isConnected) request(from, target.dataset.port, target);
  }

  /** The device a connection is being made from on this node's board, if any. */
  function armed(node) {
    if (!armedBoard) return null;
    const from = getState(armedBoard).armed;
    const source = [...armedBoard.querySelectorAll('.topology-node')].find((card) => card.dataset.port === from);
    const target = endpointOf(node);
    return source === target || canPair(source, target) ? from : null;
  }

  /** A click that takes part in connecting: on a link button it starts (or drops) a
      connection from that device; anywhere on another device it completes one. */
  function activate(event, request, arm = false) {
    const button = event.currentTarget;
    if (handled.has(button)) return;
    const board = boardOf(button);
    const current = portOf(button);
    const from = armed(button);
    cancel();
    if (from && from !== current) request(from, current, button);
    else if (arm && from !== current) { armedBoard = board; getState(board).armed = current; }
    schedule();
  }

  return { schedule, start, move, finish, activate, armed, cancel, stopGesture, hover, didDrag: (node) => handled.has(node) };
})();
