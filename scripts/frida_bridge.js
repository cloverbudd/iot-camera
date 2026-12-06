/*
 * frida_bridge.js — phone-tethered NAS bridge, device side.
 *
 * The vendor app establishes the session (relay + handshake + auth + key +
 * stream). This script taps the inbound video DRW packets (cleartext MJPEG)
 * and forwards them to the Python host (scripts/bridge_record.py), which
 * reassembles JPEG frames and writes/muxes them for the NAS.
 *
 * Video DRW packet (from frida_vidprobe.js analysis):
 *   byte0 = 0x0d (DRW), byte3 = 0x01 (video channel). ~13-byte DRW header,
 *   then JPEG payload. We forward the raw packet; the host strips 13 bytes and
 *   carves ffd8..ffd9 (header/metadata junk falls between frames, ignored).
 *
 * Launched by bridge_record.py (spawn + keepalive so the app survives frida).
 */
'use strict';

function resolveGlobal(name) {
  try { if (Module.findGlobalExportByName) { var a = Module.findGlobalExportByName(name); if (a) return a; } } catch (e) {}
  try { if (Module.findExportByName) { var c = Module.findExportByName(null, name); if (c) return c; } } catch (e) {}
  return null;
}
function parseSA(sa) {
  try { if (!sa || sa.isNull() || (sa.readU16() & 0xff) !== 2) return null;
    var a = sa.add(4); return a.readU8() + '.' + a.add(1).readU8() + '.' + a.add(2).readU8() + '.' + a.add(3).readU8(); }
  catch (e) { return null; }
}

var CAM_PREFIX = '192.168.4.';

// keepalive — defeat the app's anti-frida self-exit
['exit', '_exit', 'abort'].forEach(function (fn) { var a = resolveGlobal(fn); if (a) { try { Interceptor.replace(a, new NativeCallback(function () { return 0; }, 'int', fn === 'abort' ? [] : ['int'])); } catch (e) {} } });
function installJava() { Java.perform(function () {
  try { Java.use('java.lang.System').exit.implementation = function () {}; } catch (e) {}
  try { var Rt = Java.use('java.lang.Runtime'); Rt.exit.implementation = function () {}; Rt.halt.implementation = function () {}; } catch (e) {}
  try { Java.use('android.os.Process').killProcess.implementation = function () {}; } catch (e) {}
  console.log('[*] keepalive installed');
}); }
try { installJava(); } catch (e) { setTimeout(installJava, 1500); }

// Battery tap. The camera reports battery as an encrypted control-channel push
// (cmd 715, {"pro":"notify_bat","batstatus":..,"batvalue":..}). We can't read it
// off the wire (control cipher unsolved), but the app decrypts it and hands the
// plaintext JSON to DeviceRepository.handleBatteryReply(did, json). Hook that and
// forward the parsed percent to the host, which shows it on the live page.
// The class loads after app start, so retry until present.
function installBattery() { Java.perform(function () {
  try {
    var DR = Java.use('com.shix.remotedevice.DeviceRepository');
    DR.handleBatteryReply.overloads.forEach(function (ov) {
      ov.implementation = function (did, jsonStr) {
        try {
          var s = '' + jsonStr;
          var v = /"batvalue"\s*:\s*(-?\d+)/.exec(s);
          var st = /"batstatus"\s*:\s*(-?\d+)/.exec(s);
          send({ t: 'bat',
                 value: v ? parseInt(v[1], 10) : null,
                 status: st ? parseInt(st[1], 10) : null });
        } catch (e) {}
        return ov.apply(this, arguments);
      };
    });
    console.log('[*] battery tap installed');
  } catch (e) { setTimeout(installBattery, 2000); }
}); }
try { installBattery(); } catch (e) { setTimeout(installBattery, 2000); }

// The DRW header carries a 2-byte sequence number (bytes 1..2, big-endian) that
// is shared across the control channel (0) and the video channel (1) — a single
// monotonic counter per inbound stream. (The ack channel 8 has its own separate
// counter and is ignored.) The camera's UDP delivery REORDERS ~8% of packets and
// loses <1%; the app reorders by this seq before decoding. We forward the seq so
// the host can do the same: buffer, reorder, and drop only frames that span a
// genuine loss. Video packets carry their payload; control packets forward just
// the seq (a continuity marker) so a legit control packet isn't mistaken for a
// lost video packet.
var rf = resolveGlobal('recvfrom');
Interceptor.attach(rf, {
  onEnter: function (a) { this.buf = a[1]; this.sa = a[4]; },
  onLeave: function (r) {
    var n = r.toInt32(); if (n <= 4) return;
    try {
      if (Memory.readU8(this.buf) !== 0x0d) return;          // DRW only
      var chan = Memory.readU8(this.buf.add(3));
      if (chan !== 0 && chan !== 1) return;                  // control + video share the seq counter
      var ip = parseSA(this.sa); if (!ip || ip.indexOf(CAM_PREFIX) !== 0) return;
      var seq = (Memory.readU8(this.buf.add(1)) << 8) | Memory.readU8(this.buf.add(2));
      if (chan === 1) send({ t: 'v', seq: seq }, Memory.readByteArray(this.buf, n));
      else send({ t: 'c', seq: seq });                       // control: seq marker only, no payload
    } catch (e) {}
  },
});
console.log('[*] bridge video tap installed (seq-ordered) — open live view.');
