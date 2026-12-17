'use strict';

const nu = require('./net-util');

const ipAt = (buffer, offset) => [...buffer.subarray(offset, offset + 4)].join('.');
const macAt = (buffer, offset) => nu.normMac(buffer.subarray(offset, offset + 6).toString('hex'));
const ipBytes = (ip) => Buffer.from(ip.split('.').map(Number));
const macBytes = (mac) => Buffer.from(mac.replace(/:/g, ''), 'hex');
const deviceText = (data) => data.toString('utf8').replace(/[\u0000-\u001f\u007f-\u009f]/g, '').trim().slice(0, 160);

function parseBootRequest(buffer, mac) {
  if (buffer.length < 236 || buffer[0] !== 1 || buffer[1] !== 1 || buffer[2] !== 6 || macAt(buffer, 28) !== mac) return null;
  if (ipAt(buffer, 24) !== '0.0.0.0') return null;
  const options = new Map();
  if (buffer.length >= 240 && buffer.readUInt32BE(236) === 0x63825363) {
    for (let start = 240; start < buffer.length;) {
      const code = buffer[start++];
      if (code === 255) break;
      if (code === 0) continue;
      if (start >= buffer.length) return null;
      const length = buffer[start++];
      if (start + length > buffer.length) return null;
      if ([50, 53, 54].includes(code) && (options.has(code) || length !== (code === 53 ? 1 : 4))) return null;
      if (code === 53 && buffer[start] === 0) return null;
      options.set(code, buffer.subarray(start, start + length));
      start += length;
    }
  }
  const optionIP = (code) => options.get(code)?.length === 4 ? ipAt(options.get(code), 0) : null;
  return {
    xid: buffer.readUInt32BE(4), flags: buffer.readUInt16BE(10) & 0x8000, mac,
    type: options.get(53)?.[0] ?? 0, clientIp: ipAt(buffer, 12), server: optionIP(54), requested: optionIP(50),
    hostname: deviceText(options.get(12) || Buffer.alloc(0)),
  };
}

function parseProfinet(data) {
  if (data.length < 12 || data.readUInt16BE(0) !== 0xfeff || data[2] !== 5 || data[3] !== 1) return null;
  const end = 12 + data.readUInt16BE(10);
  if (end > data.length) return null;
  const result = { xid: data.readUInt32BE(4) };
  for (let start = 12; start + 4 <= end;) {
    const option = data[start];
    const suboption = data[start + 1];
    const length = data.readUInt16BE(start + 2);
    if (length < 2 || start + 4 + length > end) return null;
    const value = data.subarray(start + 6, start + 4 + length);
    if (option === 1 && suboption === 2 && value.length >= 12) {
      result.ip = ipAt(value, 0);
      result.prefix = nu.maskToPrefix(ipAt(value, 4));
      result.gateway = ipAt(value, 8);
    }
    if (option === 2 && suboption === 1) result.model = deviceText(value);
    if (option === 2 && suboption === 2) result.station = deviceText(value);
    if (option === 2 && suboption === 3 && value.length >= 4) {
      result.vendorId = value.readUInt16BE(0);
      result.deviceId = value.readUInt16BE(2);
    }
    start += 4 + length + length % 2;
  }
  return result;
}

function parseLldp(data) {
  const info = {};
  let required = 1;
  for (let offset = 0; offset + 2 <= data.length;) {
    const header = data.readUInt16BE(offset);
    const type = header >> 9;
    const length = header & 0x1ff;
    offset += 2;
    if (offset + length > data.length) return null;
    if (type === 0) return required === 4 && length === 0 ? info : null;
    if (required <= 3) {
      if (type !== required || (type === 3 ? length !== 2 : length < 2)) return null;
      required += 1;
    }
    const value = data.subarray(offset, offset + length);
    if (type === 5) info.name = deviceText(value);
    if (type === 6) info.description = deviceText(value);
    if (type === 8 && value.length >= 6 && value[0] === 5 && value[1] === 1) info.managementIp = ipAt(value, 2);
    offset += length;
  }
  return null;
}

function readFrame(frame) {
  if (frame.length < 14) return null;
  const mac = macAt(frame, 6);
  if (!nu.isDeviceMac(mac)) return null;
  let type = frame.readUInt16BE(12);
  let start = 14;
  while (type === 0x8100 || type === 0x88a8) {
    if (start + 4 > frame.length) return null;
    type = frame.readUInt16BE(start + 2);
    start += 4;
  }
  const payload = frame.subarray(start);
  if (type === 0x0806 && payload.length >= 28 && payload.readUInt16BE(0) === 1 && payload.readUInt16BE(2) === 0x0800 && payload[4] === 6 && payload[5] === 4) {
    if (macAt(payload, 8) !== mac) return null;
    const operation = payload.readUInt16BE(6);
    if (operation !== 1 && operation !== 2) return null;
    const ip = ipAt(payload, 14);
    // Ordinary replies can come from a proxy. A request's sender or a gratuitous ARP advertises its own binding.
    return { mac, ip, source: 'arp', claim: operation === 1 || ip === ipAt(payload, 24) };
  }
  if (type === 0x8892) {
    const info = parseProfinet(payload);
    return info ? { mac, ip: info.ip, source: 'profinet', info } : null;
  }
  if (type === 0x88cc) {
    const info = parseLldp(payload);
    return info ? { mac, ip: null, source: 'lldp', info } : null;
  }
  if (type === 0x86dd && payload.length >= 40 && payload[0] >> 4 === 6) {
    const source = payload.subarray(8, 24);
    if (source[0] !== 0xfe || (source[1] & 0xc0) !== 0x80) return null;
    const ip = Array.from({ length: 8 }, (_, i) => source.readUInt16BE(i * 2).toString(16)).join(':');
    return { mac, ip, v6: true, source: 'ipv6' };
  }
  if (type !== 0x0800 || payload.length < 20 || payload[0] >> 4 !== 4) return null;
  const observation = { mac, ip: ipAt(payload, 12), source: 'ipv4' };
  const ihl = (payload[0] & 15) * 4;
  if (ihl >= 20 && ihl + 20 <= payload.length && payload[9] === 6 && (payload.readUInt16BE(6) & 0x3fff) === 0 &&
      (payload[ihl + 13] & 0x07) === 0x02) {
    observation.handshake = { toMac: macAt(frame, 0), toIp: ipAt(payload, 16), fromPort: payload.readUInt16BE(ihl),
      toPort: payload.readUInt16BE(ihl + 2), sequence: payload.readUInt32BE(ihl + 4),
      acknowledgement: payload.readUInt32BE(ihl + 8), reply: Boolean(payload[ihl + 13] & 0x10) };
  }
  if (ihl < 20 || ihl + 8 > payload.length || payload[9] !== 17 || (payload.readUInt16BE(6) & 0x3fff) !== 0) return observation;
  if (payload.readUInt16BE(ihl) !== 68 || payload.readUInt16BE(ihl + 2) !== 67) return observation;
  const end = ihl + payload.readUInt16BE(ihl + 4);
  if (end > payload.length || end > payload.readUInt16BE(2) || end < ihl + 8) return observation;
  const request = parseBootRequest(payload.subarray(ihl + 8, end), mac);
  return request ? { ...observation, source: 'bootp', request, info: request.hostname ? { hostname: request.hostname } : null } : observation;
}

function identifyFrame(mac, xid) {
  const frame = Buffer.alloc(60);
  Buffer.from('010ecf000000', 'hex').copy(frame);
  macBytes(mac).copy(frame, 6);
  frame.writeUInt16BE(0x8892, 12);
  frame.writeUInt16BE(0xfefe, 14);
  frame[16] = 5;
  frame.writeUInt32BE(xid, 18);
  frame.writeUInt16BE(256, 22);
  frame.writeUInt16BE(4, 24);
  frame.writeUInt16BE(0xffff, 26);
  return frame;
}

/**
 * An ARP probe (RFC 5227): who has `ip`, asked with sender address 0.0.0.0. A host
 * answers it for its own address whatever its subnet, which an ordinary ARP request
 * from this PC's address does not get from Windows when the subnets differ.
 */
function arpProbeFrame(mac, ip) {
  const frame = Buffer.alloc(60);
  frame.fill(0xff, 0, 6);
  macBytes(mac).copy(frame, 6);
  frame.writeUInt16BE(0x0806, 12);
  Buffer.from('0001080006040001', 'hex').copy(frame, 14);
  macBytes(mac).copy(frame, 22);
  Buffer.from(ip.split('.').map(Number)).copy(frame, 38);
  return frame;
}

function checksum(bytes) {
  let sum = 0;
  for (let offset = 0; offset < bytes.length; offset += 2) sum += (bytes[offset] << 8) + (bytes[offset + 1] || 0);
  while (sum > 65535) sum = (sum & 65535) + (sum >>> 16);
  return (~sum) & 65535;
}

function bootReply(request, { mac, ip, sourceIp, prefix, noExpiry = false }) {
  const ethernet = 14;
  const ipLength = 20;
  const udp = ethernet + ipLength;
  const body = udp + 8;
  const frame = Buffer.alloc(body + 300);
  macBytes(request.mac).copy(frame);
  macBytes(mac).copy(frame, 6);
  frame.writeUInt16BE(0x0800, 12);
  frame[ethernet] = 0x45;
  frame.writeUInt16BE(frame.length - ethernet, ethernet + 2);
  frame[ethernet + 8] = 32;
  frame[ethernet + 9] = 17;
  ipBytes(sourceIp).copy(frame, ethernet + 12);
  frame.fill(255, ethernet + 16, ethernet + 20);
  frame.writeUInt16BE(checksum(frame.subarray(ethernet, udp)), ethernet + 10);
  frame.writeUInt16BE(67, udp);
  frame.writeUInt16BE(68, udp + 2);
  frame.writeUInt16BE(frame.length - udp, udp + 4);
  // Commissioning only supplies an address. Construct the reply from its
  // approved fields so request-provided boot filenames and servers stay out.
  frame[body] = 2;
  frame[body + 1] = 1;
  frame[body + 2] = 6;
  frame.writeUInt32BE(request.xid, body + 4);
  frame.writeUInt16BE(request.flags, body + 10);
  macBytes(request.mac).copy(frame, body + 28);
  ipBytes(ip).copy(frame, body + 16);
  frame.writeUInt32BE(0x63825363, body + 236);
  const options = [1, 4, ...ipBytes(nu.prefixToMask(prefix))];
  if (request.type) {
    const leaseTime = Buffer.alloc(4);
    leaseTime.writeUInt32BE(noExpiry ? 0xffffffff : 60 * 60);
    options.push(53, 1, request.type === 1 ? 2 : 5, 54, 4, ...ipBytes(sourceIp), 51, 4, ...leaseTime);
  }
  Buffer.from([...options, 255]).copy(frame, body + 240);
  return frame;
}

module.exports = { readFrame, identifyFrame, arpProbeFrame, bootReply };
