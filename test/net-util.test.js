'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const nu = require('../src/main/net-util');

test('isIPv4 accepts only dotted quads in range', () => {
  assert.ok(nu.isIPv4('192.168.1.10'));
  assert.ok(nu.isIPv4('0.0.0.0'));
  assert.ok(!nu.isIPv4('192.168.1.256'));
  assert.ok(!nu.isIPv4('192.168.1'));
  assert.ok(!nu.isIPv4('192.168.1.10; calc'));
  assert.ok(!nu.isIPv4(' 192.168.1.10'));
  assert.ok(!nu.isIPv4(undefined));
});

test('cidr maths', () => {
  assert.equal(nu.cidrOf('192.168.2.106', 24), '192.168.2.0/24');
  assert.equal(nu.cidrOf('10.20.30.40', 16), '10.20.0.0/16');
  assert.equal(nu.broadcastOf('192.168.2.106', 24), '192.168.2.255');
  assert.equal(nu.broadcastOf('200.1.2.3', 30), '200.1.2.3');
  assert.equal(nu.prefixToMask(24), '255.255.255.0');
  assert.equal(nu.prefixToMask(22), '255.255.252.0');
  assert.equal(nu.maskToPrefix('255.255.252.0'), 22);
  assert.equal(nu.maskToPrefix('255.0.255.0'), null, 'non-contiguous masks are rejected');
  assert.ok(nu.inSubnet('192.168.2.7', '192.168.2.106', 24));
  assert.ok(!nu.inSubnet('192.168.1.7', '192.168.2.106', 24));
  assert.ok(nu.inSubnet('240.1.1.1', '240.1.1.200', 24), 'high addresses must not go negative');
});

test('subnetsOverlap', () => {
  assert.ok(nu.subnetsOverlap('192.168.2.106', 24, '192.168.2.133', 24));
  assert.ok(nu.subnetsOverlap('10.0.5.1', 24, '10.0.0.1', 16));
  assert.ok(!nu.subnetsOverlap('192.168.2.1', 24, '192.168.3.1', 24));
});

test('hostsOf lists a /24 and caps wide subnets around the adapter', () => {
  const small = nu.hostsOf('192.168.2.106', 24);
  assert.equal(small.hosts.length, 254);
  assert.equal(small.hosts[0], '192.168.2.1');
  assert.equal(small.hosts[253], '192.168.2.254');
  assert.equal(small.truncated, false);

  const wide = nu.hostsOf('169.254.117.91', 16, 1024);
  assert.equal(wide.truncated, true);
  assert.equal(wide.hosts.length, 1024);
  assert.ok(wide.hosts.includes('169.254.117.1'));
  assert.ok(wide.hosts.includes('169.254.117.254'));
  assert.ok(wide.hosts.every((h) => h.startsWith('169.254.')));
});

test('unicast and MAC classification', () => {
  assert.ok(nu.isUnicastIPv4('192.168.1.10'));
  assert.ok(!nu.isUnicastIPv4('224.0.0.251'));
  assert.ok(!nu.isUnicastIPv4('255.255.255.255'));
  assert.ok(!nu.isUnicastIPv4('127.0.0.1'));
  assert.equal(nu.normMac('00-0c-29-33-d7-20'), '00:0C:29:33:D7:20');
  assert.equal(nu.normMac('000c2933d720'), '00:0C:29:33:D7:20');
  assert.equal(nu.normMac('nope'), null);
  assert.ok(nu.isDeviceMac('00:0C:29:33:D7:20'));
  assert.ok(!nu.isDeviceMac('FF-FF-FF-FF-FF-FF'));
  assert.ok(!nu.isDeviceMac('01:00:5E:00:00:FB'), 'multicast');
  assert.ok(!nu.isDeviceMac('00:00:00:00:00:00'));
  assert.ok(nu.isLocalMac('02:00:00:00:00:01'));
  assert.ok(!nu.isLocalMac('00:1D:9C:00:00:01'));
});

test('suggestHostIp avoids used addresses and stays inside the subnet', () => {
  assert.equal(nu.suggestHostIp('192.168.1.10', 24, []), '192.168.1.250');
  assert.equal(nu.suggestHostIp('192.168.1.10', 24, ['192.168.1.250', '192.168.1.249']), '192.168.1.248');
  const tiny = nu.suggestHostIp('10.0.0.1', 30, ['10.0.0.1']);
  assert.equal(tiny, '10.0.0.2');
  assert.equal(nu.suggestHostIp('10.0.0.1', 30, ['10.0.0.1', '10.0.0.2']), null);
});
