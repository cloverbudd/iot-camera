/*
 * frida_capture.js — the full live key capture for the HK365 app (v5.0.0).
 *
 * Combines two things that must happen together on this hardened build:
 *   1. KEEPALIVE: the app is Pangle-armor packed and calls System.exit(0)
 *      (and native exit/_exit/abort) when it detects instrumentation. We
 *      neutralize those so the app survives under frida.
 *   2. HOOK: once libapTrans_jni.so loads (System.loadLibrary("apTrans_jni")),
 *      hook e_init(ctx,key16,table16) and the real cipher e_c_e_b during a
 *      live hl_p2p_write — that key16/table16 is the STATUS.md blocker.
 *
 * Run (spawn, gated so keepalive is in place before the guard fires):
 *   python scripts/run_hook.py --script scripts/frida_capture.js --seconds 90 --out capture.log
 * Then open the camera live view in the app and send a command.
 */
'use strict';

var MODNAME = 'libapTrans_jni.so';
var OFF = { e_init: 0x596b8, e_c_e_b: 0x597d4, hl_p2p_write: 0x4f620, hl_encrypt: 0x509b0, hl_p2p_init: 0x4a934 };
var installed = false;
var writeDepth = 0;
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
function hexN(p, n) {
  try { var u = new Uint8Array(Memory.readByteArray(p, n)); var h = ''; for (var i = 0; i < u.length; i++) h += ('0' + u[i].toString(16)).slice(-2); return h; }
  catch (e) { return '<unreadable ' + p + '>'; }
}
function ascN(p, n) {
  try { var u = new Uint8Array(Memory.readByteArray(p, n)); var s = ''; for (var i = 0; i < u.length; i++) s += (u[i] >= 32 && u[i] < 127) ? String.fromCharCode(u[i]) : '.'; return s; }
  catch (e) { return ''; }
}
function looksLikeFrame(p) {
  try { var b = new Uint8Array(Memory.readByteArray(p, 5)); return b[0] === 0x58 && b[1] === 0x06 && b[2] === 0x0a && b[3] === 0xa0 && b[4] === 0x80; }
  catch (e) { return false; }
}

// ---------- 1. KEEPALIVE ----------
['exit', '_exit', 'abort'].forEach(function (fn) {
  var a = resolveGlobal(fn);
  if (!a) return;
  try {
    Interceptor.replace(a, new NativeCallback(function () { return 0; }, 'int', fn === 'abort' ? [] : ['int']));
    console.log('[*] native ' + fn + ' neutralized');
  } catch (e) {}
});
function installJava() {
  Java.perform(function () {
    try { var Sys = Java.use('java.lang.System'); Sys.exit.implementation = function (c) { console.log('[blocked System.exit(' + c + ')]'); }; } catch (e) {}
    try { var Rt = Java.use('java.lang.Runtime'); Rt.exit.implementation = function (c) { console.log('[blocked Runtime.exit(' + c + ')]'); }; Rt.halt.implementation = function (c) { console.log('[blocked Runtime.halt(' + c + ')]'); }; } catch (e) {}
    try { var P = Java.use('android.os.Process'); P.killProcess.implementation = function (pid) { console.log('[blocked Process.killProcess(' + pid + ')]'); }; } catch (e) {}
    console.log('[*] Java exit/kill hooks installed');
  });
}
try { installJava(); } catch (e) { setTimeout(installJava, 1500); }

// ---------- 2. HOOK libapTrans_jni.so ----------
function install() {
  if (installed) return;
  var mod = Process.findModuleByName(MODNAME);
  if (mod === null) return;
  installed = true;

  var a_e_init = resolve(mod, 'e_init');
  var a_e_c_e_b = resolve(mod, 'e_c_e_b');
  var a_write = resolve(mod, 'hl_p2p_write');
  var a_hlenc = resolve(mod, 'hl_encrypt');
  console.log('\n[*] ' + MODNAME + ' base=' + mod.base + ' size=' + mod.size);
  console.log('[*] e_init=' + a_e_init + ' e_c_e_b=' + a_e_c_e_b + ' hl_p2p_write=' + a_write + ' hl_encrypt=' + a_hlenc);

  if (a_write) {
    Interceptor.attach(a_write, {
      onEnter: function () { writeDepth++; console.log('\n[>] hl_p2p_write ENTER t=' + t() + ' depth=' + writeDepth); },
      onLeave: function () { if (writeDepth > 0) writeDepth--; },
    });
  }
  if (a_e_init) {
    Interceptor.attach(a_e_init, {
      onEnter: function (args) {
        var tag = writeDepth > 0 ? '@WRITE' : '@init';
        console.log('\n[e_init ' + tag + '] t=' + t());
        console.log('  key16   = ' + hexN(args[1], 16) + '  "' + ascN(args[1], 16) + '"');
        console.log('  table16 = ' + hexN(args[2], 16) + '  "' + ascN(args[2], 16) + '"');
      },
    });
  }
  if (a_e_c_e_b) {
    Interceptor.attach(a_e_c_e_b, {
      onEnter: function (args) {
        this.tag = writeDepth > 0 ? '@WRITE' : '@other';
        this.a = [args[0], args[1], args[2], args[3], args[4]];
        this.plain = null;
        for (var i = 0; i < this.a.length; i++) { if (looksLikeFrame(this.a[i])) { this.plain = this.a[i]; } }
        if (this.plain) {
          console.log('\n[e_c_e_b ' + this.tag + '] t=' + t() + ' PLAINTEXT frame:');
          console.log('  in  = ' + hexN(this.plain, 96));
        }
      },
      onLeave: function () {
        if (this.plain) console.log('  out = ' + hexN(this.plain, 96) + '   (' + this.tag + ')');
      },
    });
  }
  console.log('[*] libapTrans hooks installed — open live view / send a command now.');
}

install();
if (!installed) {
  console.log('[*] waiting for ' + MODNAME + ' to load...');
  var poll = setInterval(function () { install(); if (installed) clearInterval(poll); }, 150);
  ['android_dlopen_ext', 'dlopen'].forEach(function (fn) {
    var a = resolveGlobal(fn);
    if (a) { try { Interceptor.attach(a, { onLeave: function () { if (!installed) install(); } }); } catch (e) {} }
  });
}
console.log('[*] capture script ready.');
