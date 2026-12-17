'use strict';
// Pure IPv4 / MAC helpers. No I/O in this file, so everything here is unit-testable.

const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

function isIPv4(s) {
  return typeof s === 'string' && IPV4_RE.test(s);
}

function ipToInt(ip) {
  const p = ip.split('.').map(Number);
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

function intToIp(n) {
  n >>>= 0;
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

function prefixToMaskInt(prefix) {
  if (prefix <= 0) return 0;
  if (prefix >= 32) return 0xffffffff;
  return (0xffffffff << (32 - prefix)) >>> 0;
}

function prefixToMask(prefix) {
  return intToIp(prefixToMaskInt(prefix));
}

function maskToPrefix(mask) {
  if (!isIPv4(mask)) return null;
  const m = ipToInt(mask);
  let prefix = 0;
  for (let bit = 31; bit >= 0; bit--) {
    if ((m >>> bit) & 1) prefix++;
    else break;
  }
  return prefixToMaskInt(prefix) === m ? prefix : null; // reject non-contiguous masks
}

function isValidPrefix(p) {
  return Number.isInteger(p) && p >= 1 && p <= 32;
}

function networkInt(ip, prefix) {
  return (ipToInt(ip) & prefixToMaskInt(prefix)) >>> 0;
}

/** "192.168.2.106", 24 -> "192.168.2.0/24" */
function cidrOf(ip, prefix) {
  return `${intToIp(networkInt(ip, prefix))}/${prefix}`;
}

function parseCidr(cidr) {
  const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(String(cidr).trim());
  if (!m || !isIPv4(m[1])) return null;
  const prefix = Number(m[2]);
  if (prefix < 0 || prefix > 32) return null;
  return { ip: m[1], prefix, network: intToIp(networkInt(m[1], prefix)) };
}

function inSubnet(ip, netIp, prefix) {
  return networkInt(ip, prefix) === networkInt(netIp, prefix);
}

function broadcastOf(ip, prefix) {
  return intToIp((networkInt(ip, prefix) | (~prefixToMaskInt(prefix) >>> 0)) >>> 0);
}

/** Do two subnets share any address? */
function subnetsOverlap(aIp, aPrefix, bIp, bPrefix) {
  const p = Math.min(aPrefix, bPrefix);
  return networkInt(aIp, p) === networkInt(bIp, p);
}

/**
 * Usable host addresses of a subnet, capped. For subnets wider than the cap we
 * return the block of `cap` addresses centred on `ip` so a sweep of a /16 still
 * covers the neighbourhood the adapter actually lives in.
 */
function hostsOf(ip, prefix, cap = 1024) {
  const net = networkInt(ip, prefix);
  const size = prefix >= 32 ? 1 : 2 ** (32 - prefix);
  if (prefix >= 31) {
    const out = [];
    for (let i = 0; i < size; i++) out.push(intToIp(net + i));
    return { hosts: out, truncated: false };
  }
  let first = net + 1;
  let last = net + size - 2;
  let truncated = false;
  if (last - first + 1 > cap) {
    truncated = true;
    const centre = ipToInt(ip) & 0xffffff00; // the /24 the address sits in
    const start = Math.max(first, (centre >>> 0) - Math.floor((cap - 256) / 2));
    first = start;
    last = Math.min(last, first + cap - 1);
  }
  const hosts = [];
  for (let n = first; n <= last; n++) hosts.push(intToIp(n));
  return { hosts, truncated };
}

/** Is this a normal unicast address a device could own? */
function isUnicastIPv4(ip) {
  if (!isIPv4(ip)) return false;
  const first = Number(ip.split('.')[0]);
  if (first === 0 || first === 127 || first >= 224) return false;
  return true;
}

function isLinkLocal(ip) {
  return isIPv4(ip) && ip.startsWith('169.254.');
}

/** Normalise any MAC spelling to "AA:BB:CC:DD:EE:FF", or null. */
function normMac(mac) {
  if (typeof mac !== 'string') return null;
  const hex = mac.replace(/[^0-9a-fA-F]/g, '');
  if (hex.length !== 12) return null;
  return hex.toUpperCase().match(/.{2}/g).join(':');
}

/** Broadcast / multicast / empty MACs never identify a device. */
function isDeviceMac(mac) {
  const m = normMac(mac);
  if (!m) return false;
  if (m === '00:00:00:00:00:00' || m === 'FF:FF:FF:FF:FF:FF') return false;
  const firstOctet = parseInt(m.slice(0, 2), 16);
  return (firstOctet & 1) === 0; // group bit clear = unicast
}

/** Locally-administered MACs are random/virtual, so a vendor lookup would lie. */
function isLocalMac(mac) {
  const m = normMac(mac);
  if (!m) return false;
  return (parseInt(m.slice(0, 2), 16) & 2) === 2;
}

/**
 * Pick an address for the host inside `cidr` that none of `usedIps` holds.
 * Searches downward from the top of the range, where devices and DHCP pools
 * rarely live. The caller must still check the wire before using it.
 */
function suggestHostIp(netIp, prefix, usedIps = []) {
  const used = new Set(usedIps);
  const net = networkInt(netIp, prefix);
  const size = 2 ** (32 - prefix);
  if (size < 4) return null;
  const top = net + size - 2; // last usable
  const bottom = net + 1;
  const start = Math.max(bottom, top - 4); // leave .254/.253 etc for routers
  for (let n = start; n >= bottom; n--) {
    const cand = intToIp(n);
    if (!used.has(cand)) return cand;
  }
  for (let n = top; n > start; n--) {
    const cand = intToIp(n);
    if (!used.has(cand)) return cand;
  }
  return null;
}

module.exports = {
  isIPv4, ipToInt, intToIp, prefixToMask, prefixToMaskInt, maskToPrefix, isValidPrefix,
  networkInt, cidrOf, parseCidr, inSubnet, broadcastOf, subnetsOverlap, hostsOf,
  isUnicastIPv4, isLinkLocal, normMac, isDeviceMac, isLocalMac, suggestHostIp,
};
