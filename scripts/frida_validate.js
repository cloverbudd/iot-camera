/*
 * frida_validate.js — prove the captured @WRITE key is the operative cipher key
 * by dumping e_c_e_b's real input (plaintext command) and output (ciphertext)
 * during live hl_p2p_write calls, alongside the key e_init just received.
 *
 * Unlike frida_capture.js this does NOT rely on the 0x58-frame magic (which
 * changed in v5.0.0) — it dumps every pointer arg of e_c_e_b on entry and exit
 * so we can see which is plaintext-in and which is ciphertext-out, and confirm
 * the transform uses the session key.
 *
 *   python scripts/run_hook.py --script scripts/frida_validate.js --seconds 90 --out validate.log
 */
'use strict';

var MODNAME = 'libapTrans_jni.so';
var OFF = { e_init: 0x596b8, e_c_e_b: 0x597d4, hl_p2p_write: 0x4f620, hl_encrypt: 0x509b0 };
var installed = false;
var writeDepth = 0;
var lastWriteKey = null, lastWriteTable = null;
var dumped = 0, MAXDUMP = 12;
function t() { return Date.now(); }

function resolveGlobal(name) {
  try { if (Module.findGlobalExportByName) { var a = Module.findGlobalExportByName(name); if (a && !a.isNull()) return a; } } catch (e) {}
  try { if (Module.getGlobalExportByName)  { var b = Module.getGlobalExportByName(name);  if (b && !b.isNull()) return b; } } catch (e) {}
  try { if (Module.findExportByName) { var c = Module.findExportByName(null, name); if (c && !c.isNull()) return c; } } catch (e) {}
  return null;
}
function resolve(mod, name) {
  try { if (mod.findExportByName) { var a = mod.findExportByName(name); if (a && !a.isNull()) return a; } } catch (e) {}
  try { if (Module.findExportByName) { var b = Module.findExportByName(mod.name, name); if (b && !b.isNull()) return b; } } catch (e) {}
  if (OFF[name] !== undefined) return mod.base.add(OFF[name]);
  return null;
}
function hexN(p, n) { try { var u = new Uint8Array(Memory.readByteArray(p, n)); var h = ''; for (var i = 0; i < u.length; i++) h += ('0' + u[i].toString(16)).slice(-2); return h; } catch (e) { return null; } }
function ascN(p, n) { try { var u = new Uint8Array(Memory.readByteArray(p, n)); var s = ''; for (var i = 0; i < u.length; i++) s += (u[i] >= 32 && u[i] < 127) ? String.fromCharCode(u[i]) : '.'; return s; } catch (e) { return ''; } }
function isPtr(v) { try { return v && !v.isNull() && v.compare(ptr('0x1000')) > 0 && v.compare(ptr('0x8000000000')) < 0; } catch (e) { return false; } }

// ---- keepalive ----
['exit', '_exit', 'abort'].forEach(function (fn) {
  var a = resolveGlobal(fn); if (!a) return;
  try { Interceptor.replace(a, new NativeCallback(function () { return 0; }, 'int', fn === 'abort' ? [] : ['int'])); } catch (e) {}
});
function installJava() {
  Java.perform(function () {
    try { Java.use('java.lang.System').exit.implementation = function (c) { console.log('[blocked System.exit(' + c + ')]'); }; } catch (e) {}
    try { var Rt = Java.use('java.lang.Runtime'); Rt.exit.implementation = function (c) {}; Rt.halt.implementation = function (c) {}; } catch (e) {}
    try { Java.use('android.os.Process').killProcess.implementation = function (p) {}; } catch (e) {}
    console.log('[*] keepalive (Java) installed');
  });
}
try { installJava(); } catch (e) { setTimeout(installJava, 1500); }

function install() {
  if (installed) return;
  var mod = Process.findModuleByName(MODNAME);
  if (mod === null) return;
  installed = true;
  var a_e_init = resolve(mod, 'e_init');
  var a_e_c_e_b = resolve(mod, 'e_c_e_b');
  var a_write = resolve(mod, 'hl_p2p_write');
  console.log('\n[*] hooks: e_init=' + a_e_init + ' e_c_e_b=' + a_e_c_e_b + ' hl_p2p_write=' + a_write);

  Interceptor.attach(a_write, {
    onEnter: function () { writeDepth++; },
    onLeave: function () { if (writeDepth > 0) writeDepth--; },
  });

  Interceptor.attach(a_e_init, {
    onEnter: function (args) {
      if (writeDepth > 0) {
        lastWriteKey = hexN(args[1], 16);
        lastWriteTable = hexN(args[2], 16);
      }
    },
  });

  Interceptor.attach(a_e_c_e_b, {
    onEnter: function (args) {
      this.inWrite = writeDepth > 0;
      if (!this.inWrite || dumped >= MAXDUMP) return;
      this.ptrs = [];
      console.log('\n===== e_c_e_b @WRITE  t=' + t() + '  key=' + lastWriteKey + '  table=' + lastWriteTable + ' =====');
      for (var i = 0; i < 5; i++) {
        var v = args[i];
        var line = '  x' + i + ' = ' + v;
        if (isPtr(v)) {
          var h = hexN(v, 64);
          if (h) { this.ptrs.push({ i: i, p: v }); line += '\n     IN  hex=' + h + '\n     IN  asc="' + ascN(v, 64) + '"'; }
        }
        console.log(line);
      }
    },
    onLeave: function () {
      if (!this.inWrite || dumped >= MAXDUMP) return;
      if (this.ptrs) {
        for (var k = 0; k < this.ptrs.length; k++) {
          var e = this.ptrs[k];
          console.log('  x' + e.i + ' OUT hex=' + hexN(e.p, 64));
          console.log('  x' + e.i + ' OUT asc="' + ascN(e.p, 64) + '"');
        }
      }
      dumped++;
      console.log('===== (e_c_e_b dump ' + dumped + '/' + MAXDUMP + ') =====');
    },
  });

  console.log('[*] validate hooks installed — open live view and send a command.');
}

install();
if (!installed) {
  var poll = setInterval(function () { install(); if (installed) clearInterval(poll); }, 150);
  ['android_dlopen_ext', 'dlopen'].forEach(function (fn) { var a = resolveGlobal(fn); if (a) { try { Interceptor.attach(a, { onLeave: function () { if (!installed) install(); } }); } catch (e) {} } });
}
console.log('[*] validate script ready.');
