'use strict';

// Keep mounted cards and controls when a snapshot changes their contents.
window.LiveView = (() => {
  const callbacks = new WeakMap();
  const key = (node) => node.nodeType === 1 ? node.dataset.liveKey : undefined;
  const pending = new WeakSet();
  // Classes the topology board sets while painting; a re-render keeps them.
  const painted = new Set(['traced', 'drop-target', 'lit', 'arming']);

  function listen(node, type, callback) {
    if (!callbacks.has(node)) callbacks.set(node, new Map());
    callbacks.get(node).set(type, callback);
    node[`on${type}`] = callback;
  }

  function patch(current, next) {
    if (current === next) return;
    if (current.nodeType !== 1) {
      if (current.data !== next.data) current.data = next.data;
      return;
    }
    const previous = callbacks.get(current);
    const handlers = callbacks.get(next);
    for (const type of previous?.keys() || []) {
      if (!handlers?.has(type)) current[`on${type}`] = null;
    }
    for (const [type, callback] of handlers || []) current[`on${type}`] = callback;
    if (handlers) callbacks.set(current, handlers); else callbacks.delete(current);
    for (const name of current.getAttributeNames()) {
      const dynamic = (name === 'disabled' && pending.has(current)) || (name === 'aria-pressed' && current.matches('.topology-port'));
      if (name === 'style') { if (!next.hasAttribute(name)) current.style.cssText = ''; }
      else if (!next.hasAttribute(name) && !dynamic) current.removeAttribute(name);
    }
    for (const name of next.getAttributeNames()) {
      const value = next.getAttribute(name);
      // The page's CSP refuses a style attribute set as text, so styles are copied through the CSSOM.
      if (name === 'style') {
        if (current.style.cssText !== next.style.cssText) current.style.cssText = next.style.cssText;
      } else if (name === 'class' && next.matches('.topology-node, .topology-board')) {
        for (const token of [...current.classList]) if (!next.classList.contains(token) && !painted.has(token)) current.classList.remove(token);
        for (const token of next.classList) if (!current.classList.contains(token)) current.classList.add(token);
      } else if (current.getAttribute(name) !== value) current.setAttribute(name, value);
    }
    if (current.hasAttribute('data-live-static')) return;
    reconcile(current, Array.from(next.childNodes));
  }

  function reconcile(parent, next) {
    const old = Array.from(parent.childNodes);
    const keyed = new Map(old.filter((child) => key(child) !== undefined).map((child) => [key(child), child]));
    const unkeyed = old.filter((child) => key(child) === undefined);
    const retained = new Set();
    let position = 0;
    for (const child of next) {
      const id = key(child);
      const current = id === undefined ? unkeyed[position++] : keyed.get(id);
      const node = current?.nodeName === child.nodeName ? current : child;
      patch(node, child);
      retained.add(node);
    }
    for (const child of old) if (!retained.has(child)) child.remove();
    let cursor = parent.firstChild;
    for (const node of retained) {
      if (node === cursor) cursor = cursor.nextSibling;
      else if (node.parentNode === parent && parent.moveBefore && parent.isConnected) parent.moveBefore(node, cursor);
      else {
        const arrived = !node.isConnected && parent.isConnected && old.length && node.nodeType === 1;
        parent.insertBefore(node, cursor);
        if (arrived && node.matches('.topology-device, button.tile, button.device-list-row') && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
          node.animate([{ opacity: .5, transform: 'translateY(4px)' }, { opacity: 1, transform: 'translateY(0)' }],
            { duration: 180, easing: 'ease-out' });
        }
      }
    }
    return [...retained];
  }

  return { listen, reconcile, pending };
})();
