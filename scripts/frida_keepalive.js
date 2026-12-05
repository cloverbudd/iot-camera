/*
 * frida_keepalive.js — neutralize the HK365 app's anti-instrumentation
 * self-exit so we can observe/hook it, and log what native libs load.
 *
 * The app (v5.0.0, Pangle-armor packed) calls System.exit(0) ~2s after launch
 * when it detects instrumentation. We hook the Java + native exit paths early
 * (install on spawn, before the app's guard runs), then log library loads and
 * the NativeCaller JNI path so we can find the P2P transport/cipher.
 *
 * Run (spawn, gated so hooks are in place first):
 *   python scripts/run_hook.py --script scripts/frida_keepalive.js --seconds 60 --out keep.log
 */
'use strict';

var KEYWORDS = /apTrans|HLP2P|hl_p2p|hl_enc|e_c_e_b|AnPan|PPPP|PPCS|SHIX|shix|P2P|NativeCaller/i;

function resolveGlobal(name) {
  try { if (Module.findGlobalExportByName) { var a = Module.findGlobalExportByName(name); if (a && !a.isNull()) return a; } } catch (e) {}
  try { if (Module.getGlobalExportByName)  { var b = Module.getGlobalExportByName(name);  if (b && !b.isNull()) return b; } } catch (e) {}
  try { if (Module.findExportByName) { var c = Module.findExportByName(null, name); if (c && !c.isNull()) return c; } } catch (e) {}
  return null;
}

// ---- native exit/abort neutralization --------------------------------
['exit', '_exit', 'abort'].forEach(function (fn) {
  var a = resolveGlobal(fn);
  if (!a) return;
  try {
    Interceptor.replace(a, new NativeCallback(function () {
      console.log('[blocked native ' + fn + '()] — ignoring');
      return 0;  // do not terminate
    }, 'int', fn === 'abort' ? [] : ['int']));
    console.log('[*] native ' + fn + ' neutralized @ ' + a);
  } catch (e) { console.log('[!] could not replace ' + fn + ': ' + e); }
});

// ---- native lib load logging -----------------------------------------
['android_dlopen_ext', 'dlopen'].forEach(function (fn) {
  var a = resolveGlobal(fn);
  if (!a) return;
  Interceptor.attach(a, {
    onEnter: function (args) { try { this.p = args[0].readUtf8String(); } catch (e) { this.p = null; } },
    onLeave: function () { if (this.p) console.log('  dlopen("' + this.p + '")'); },
  });
});

// ---- Java-side neutralization + logging ------------------------------
function installJava() {
  Java.perform(function () {
    try {
      var Sys = Java.use('java.lang.System');
      Sys.exit.implementation = function (code) {
        console.log('[blocked System.exit(' + code + ')]');
        console.log(Java.use('android.util.Log').getStackTraceString(Java.use('java.lang.Exception').$new()));
      };
    } catch (e) { console.log('[!] System.exit hook: ' + e); }
    try {
      var Rt = Java.use('java.lang.Runtime');
      Rt.exit.implementation = function (c) { console.log('[blocked Runtime.exit(' + c + ')]'); };
      Rt.halt.implementation = function (c) { console.log('[blocked Runtime.halt(' + c + ')]'); };
    } catch (e) {}
    try {
      var P = Java.use('android.os.Process');
      P.killProcess.implementation = function (pid) { console.log('[blocked Process.killProcess(' + pid + ')]'); };
    } catch (e) {}
    try {
      var S = Java.use('java.lang.System');
      S.loadLibrary.implementation = function (n) { console.log('  System.loadLibrary("' + n + '")'); return this.loadLibrary(n); };
      S.load.implementation = function (n) { console.log('  System.load("' + n + '")'); return this.load(n); };
    } catch (e) {}
    console.log('[*] Java exit/kill hooks installed');
  });
}
try { installJava(); } catch (e) { setTimeout(installJava, 2000); }

// ---- periodic module recon -------------------------------------------
function scan(tag) {
  var mods = Process.enumerateModules();
  var hits = [];
  mods.forEach(function (m) {
    if (KEYWORDS.test(m.name) || !/^\/(system|apex|vendor|odm|product|system_ext)\//.test(m.path)) {
      hits.push(m.name + ' @' + m.base + ' (' + m.path + ')');
    }
  });
  console.log('\n[' + tag + '] non-system modules (' + hits.length + ' of ' + mods.length + '):');
  hits.forEach(function (h) { console.log('   ' + h); });
  var symHits = [];
  mods.forEach(function (m) {
    try {
      m.enumerateExports().forEach(function (e) {
        if (KEYWORDS.test(e.name)) symHits.push('[' + m.name + '] ' + e.name + ' @' + e.address);
      });
    } catch (e) {}
  });
  if (symHits.length) { console.log('[' + tag + '] keyword exports:'); symHits.forEach(function (s) { console.log('   ' + s); }); }
}
[6000, 15000, 30000].forEach(function (ms) { setTimeout(function () { scan('t+' + (ms / 1000) + 's'); }, ms); });

console.log('[*] keepalive installed. Open the camera live view on the phone.');
