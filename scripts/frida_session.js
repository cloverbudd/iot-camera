/*
 * frida_session.js — M1: observe a full real P2P session going up.
 *
 * Logs every UDP datagram the app exchanges with the camera (LAN) and the
 * cloud relay servers, at the socket layer (sendto/recvfrom/send/recv) — this
 * is BELOW the encrypted HLP2P control channel, so it shows the raw PPPP
 * handshake: the 0x28/0x2c relay exchange, the 0x11 punch/token, acks, and
 * then the DRW frames. hl_p2p_write / e_init @WRITE are marked inline so we
 * can line the encrypted control commands up against the handshake.
 *
 * Goal: find what makes the camera ACCEPT a session (the unresolved blocker).
 *
 *   python scripts/run_hook.py --script scripts/frida_session.js --seconds 90 --out session.log
 * Then open the camera live view in the app (fresh full session) and tap a
 * control or two. Update CAM_PREFIX below if the camera's LAN /24 differs.
 */
'use strict';

// Peers we care about. CAM_PREFIX matches the camera's LAN subnet (DHCP, so
// match a prefix not an exact IP); RELAYS are the vendor cloud rendezvous.
var CAM_PREFIX = '192.168.4.';
var RELAYS = { '47.242.56.11': 1, '125.122.23.54': 1, '120.78.4.128': 1 };
var FULL_DUMP_MAX = 320;   // full hex for packets up to this size (handshake is small)
var BIG_PREVIEW = 48;      // bytes to preview for larger packets (video/data)
var MODNAME = 'libapTrans_jni.so';
var OFF = { e_init: 0x596b8, hl_p2p_write: 0x4f620 };
var writeDepth = 0, installed = false;
function t() { return Date.now(); }

function resolveGlobal(name) {
  try { if (Module.findGlobalExportByName) { var a = Module.findGlobalExportByName(name); if (a && !a.isNull()) return a; } } catch (e) {}
  try { if (Module.getGlobalExportByName)  { var b = Module.getGlobalExportByName(name);  if (b && !b.isNull()) return b; } } catch (e) {}
  try { if (Module.findExportByName) { var c = Module.findExportByName(null, name); if (c && !c.isNull()) return c; } } catch (e) {}
  return null;
}
function hex(p, n) { try { var u = new Uint8Array(Memory.readByteArray(p, n)); var h = ''; for (var i = 0; i < u.length; i++) h += ('0' + u[i].toString(16)).slice(-2); return h; } catch (e) { return '<unreadable>'; } }
function parseSockaddr(sa) {
  try {
    if (!sa || sa.isNull()) return null;
    var fam = sa.readU16() & 0xff;      // bionic AF_INET = 2 (little-endian low byte)
    if (fam !== 2) return null;         // IPv4 only
    var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();   // network order
    var a = sa.add(4);
    var ip = a.readU8() + '.' + a.add(1).readU8() + '.' + a.add(2).readU8() + '.' + a.add(3).readU8();
    return { ip: ip, port: port };
  } catch (e) { return null; }
}
function wanted(peer) { return peer && (peer.ip.indexOf(CAM_PREFIX) === 0 || RELAYS[peer.ip]); }
function tag(peer) { return RELAYS[peer.ip] ? 'RELAY' : (peer.ip.indexOf(CAM_PREFIX) === 0 ? 'CAM  ' : 'other'); }

function logpkt(dir, peer, buf, n, ctrl) {
  var line = '[' + dir + '] ' + tag(peer) + ' ' + peer.ip + ':' + peer.port + '  len=' + n + (ctrl ? '  (@WRITE ctrl in flight)' : '');
  if (n <= FULL_DUMP_MAX) line += '\n      ' + hex(buf, n);
  else line += '\n      ' + hex(buf, BIG_PREVIEW) + ' ...(+' + (n - BIG_PREVIEW) + ')';
  console.log(line);
}

// getpeername, for connected-socket send()/recv() that carry no address.
var _getpeername = null, _scratchSa = null, _scratchLen = null;
(function () {
  var a = resolveGlobal('getpeername');
  if (a) { try { _getpeername = new NativeFunction(a, 'int', ['int', 'pointer', 'pointer']); _scratchSa = Memory.alloc(32); _scratchLen = Memory.alloc(4); } catch (e) {} }
})();
function peerOfFd(fd) {
  if (!_getpeername) return null;
  try { _scratchLen.writeU32(32); if (_getpeername(fd, _scratchSa, _scratchLen) === 0) return parseSockaddr(_scratchSa); } catch (e) {}
  return null;
}

// ---- keepalive (defeat anti-frida self-exit) ----
['exit', '_exit', 'abort'].forEach(function (fn) { var a = resolveGlobal(fn); if (a) { try { Interceptor.replace(a, new NativeCallback(function () { return 0; }, 'int', fn === 'abort' ? [] : ['int'])); } catch (e) {} } });
function installJava() {
  Java.perform(function () {
    try { Java.use('java.lang.System').exit.implementation = function (c) {}; } catch (e) {}
    try { var Rt = Java.use('java.lang.Runtime'); Rt.exit.implementation = function (c) {}; Rt.halt.implementation = function (c) {}; } catch (e) {}
    try { Java.use('android.os.Process').killProcess.implementation = function (p) {}; } catch (e) {}
    console.log('[*] keepalive installed');
  });
}
try { installJava(); } catch (e) { setTimeout(installJava, 1500); }

// ---- socket hooks ----
function hookSockets() {
  var sendto = resolveGlobal('sendto'), recvfrom = resolveGlobal('recvfrom');
  var send = resolveGlobal('send'), recv = resolveGlobal('recv');

  if (sendto) Interceptor.attach(sendto, { onEnter: function (a) { var peer = parseSockaddr(a[4]); if (wanted(peer)) logpkt('TX', peer, a[1], a[2].toInt32(), writeDepth > 0); } });
  if (recvfrom) Interceptor.attach(recvfrom, {
    onEnter: function (a) { this.buf = a[1]; this.sa = a[4]; },
    onLeave: function (r) { var n = r.toInt32(); if (n <= 0) return; var peer = parseSockaddr(this.sa); if (wanted(peer)) logpkt('RX', peer, this.buf, n, false); },
  });
  if (send) Interceptor.attach(send, { onEnter: function (a) { this.fd = a[0].toInt32(); this.buf = a[1]; this.len = a[2].toInt32(); }, onLeave: function (r) { if (r.toInt32() <= 0) return; var peer = peerOfFd(this.fd); if (wanted(peer)) logpkt('TX', peer, this.buf, this.len, writeDepth > 0); } });
  if (recv) Interceptor.attach(recv, { onEnter: function (a) { this.fd = a[0].toInt32(); this.buf = a[1]; }, onLeave: function (r) { var n = r.toInt32(); if (n <= 0) return; var peer = peerOfFd(this.fd); if (wanted(peer)) logpkt('RX', peer, this.buf, n, false); } });
  console.log('[*] socket hooks: sendto=' + sendto + ' recvfrom=' + recvfrom + ' send=' + send + ' recv=' + recv);
}

// ---- control-channel markers (correlation only) ----
function hookCtrl() {
  if (installed) return; var mod = Process.findModuleByName(MODNAME); if (!mod) return; installed = true;
  var w = mod.base.add(OFF.hl_p2p_write), ei = mod.base.add(OFF.e_init);
  Interceptor.attach(w, { onEnter: function () { writeDepth++; console.log('\n>>> hl_p2p_write ENTER t=' + t()); }, onLeave: function () { if (writeDepth > 0) writeDepth--; } });
  Interceptor.attach(ei, { onEnter: function (a) { if (writeDepth > 0) console.log('    e_init @WRITE key=' + hex(a[1], 16)); } });
  console.log('[*] control-channel markers installed');
}

hookSockets();
hookCtrl();
if (!installed) { var poll = setInterval(function () { hookCtrl(); if (installed) clearInterval(poll); }, 150); }
console.log('[*] session capture ready — open live view now (watch CAM ' + CAM_PREFIX + '* and the relays).');
