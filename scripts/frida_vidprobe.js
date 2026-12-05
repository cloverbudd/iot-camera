/*
 * frida_vidprobe.js — dump the full structure of camera video DRW packets so
 * we can design the MJPEG de-framer for the bridge. Hooks recvfrom, full-dumps
 * the first N packets from the camera, tagging the 0x0d channel/seq header.
 *   python scripts/run_hook.py --script scripts/frida_vidprobe.js --seconds 40 --out vidprobe.log
 */
'use strict';
var CAM_PREFIX = '192.168.4.';
var MAX = 30, seen = 0, DUMP = 180;

function resolveGlobal(name) {
  try { if (Module.findGlobalExportByName) { var a = Module.findGlobalExportByName(name); if (a) return a; } } catch (e) {}
  try { if (Module.findExportByName) { var c = Module.findExportByName(null, name); if (c) return c; } } catch (e) {}
  return null;
}
function hex(p, n) { try { var u = new Uint8Array(Memory.readByteArray(p, n)); var h = ''; for (var i = 0; i < u.length; i++) h += ('0' + u[i].toString(16)).slice(-2); return h; } catch (e) { return '?'; } }
function parseSA(sa) { try { if (!sa || sa.isNull() || (sa.readU16() & 0xff) !== 2) return null; var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8(); var a = sa.add(4); return { ip: a.readU8() + '.' + a.add(1).readU8() + '.' + a.add(2).readU8() + '.' + a.add(3).readU8(), port: port }; } catch (e) { return null; } }

['exit', '_exit', 'abort'].forEach(function (fn) { var a = resolveGlobal(fn); if (a) { try { Interceptor.replace(a, new NativeCallback(function () { return 0; }, 'int', fn === 'abort' ? [] : ['int'])); } catch (e) {} } });
try { Java.perform(function () { try { Java.use('java.lang.System').exit.implementation = function () {}; } catch (e) {} try { Java.use('android.os.Process').killProcess.implementation = function () {}; } catch (e) {} }); } catch (e) {}

var rf = resolveGlobal('recvfrom');
Interceptor.attach(rf, {
  onEnter: function (a) { this.buf = a[1]; this.sa = a[4]; },
  onLeave: function (r) {
    var n = r.toInt32(); if (n <= 0 || seen >= MAX) return;
    var peer = parseSA(this.sa); if (!peer || peer.ip.indexOf(CAM_PREFIX) !== 0) return;
    var b0 = Memory.readU8(this.buf);
    if (b0 !== 0x0d) return;                         // only DRW
    var chan = Memory.readU8(this.buf.add(3));
    seen++;
    console.log('\n#' + seen + ' len=' + n + ' chan=' + chan + '\n  ' + hex(this.buf, Math.min(n, DUMP)));
  },
});
console.log('[*] vidprobe ready — open live view.');
