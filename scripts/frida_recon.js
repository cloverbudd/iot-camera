/*
 * frida_recon.js — find out what the (possibly packed) HK365 app actually
 * loaded, and whether the HLP2P cipher symbols exist anywhere in memory.
 *
 * Attach to the running app:  python scripts/run_hook.py --attach --script scripts/frida_recon.js --seconds 20
 */
'use strict';

var TARGETS = ['e_init', 'e_c_e_b', 'hl_p2p_write', 'hl_p2p_init', 'hl_encrypt',
               'HLP2P_Write', 'HLP2P_Connect', 'm_init', 'm_u', 'm_f'];
var KEYWORDS = /apTrans|HLP2P|hl_p2p|hl_enc|e_c_e_b|AnPan|PPPP|PPCS|SHIX|shix|p2p/i;

function isSystemPath(p) {
  if (!p) return false;
  return /^\/(system|apex|vendor|odm|product|system_ext)\//.test(p);
}

function scanModules(tag) {
  console.log('\n===== [' + tag + '] MODULES (non-system / interesting) =====');
  var mods = Process.enumerateModules();
  var appMods = [];
  mods.forEach(function (m) {
    if (!isSystemPath(m.path) || KEYWORDS.test(m.name)) {
      appMods.push(m);
      console.log('  ' + m.name + '  base=' + m.base + ' size=' + m.size + '  path=' + m.path);
    }
  });
  console.log('  (total modules: ' + mods.length + ', non-system/interesting: ' + appMods.length + ')');

  console.log('----- [' + tag + '] target/keyword exports across ALL modules -----');
  var foundAny = false;
  mods.forEach(function (m) {
    var exps;
    try { exps = m.enumerateExports(); } catch (e) { return; }
    exps.forEach(function (e) {
      if (TARGETS.indexOf(e.name) !== -1 || KEYWORDS.test(e.name)) {
        foundAny = true;
        console.log('  [' + m.name + '] ' + e.type + ' ' + e.name + ' @ ' + e.address);
      }
    });
  });
  if (!foundAny) console.log('  (no target/keyword exports found)');
}

scanModules('t0');
setTimeout(function () { scanModules('t+12s'); }, 12000);

console.log('\n===== LARGE ANONYMOUS r-x RANGES (sign of in-memory/packed code) =====');
var ranges = Process.enumerateRanges('r-x');
var anon = 0;
ranges.forEach(function (r) {
  if (!r.file) {
    anon++;
    if (r.size >= 0x20000) console.log('  anon rx ' + r.base + ' size=0x' + r.size.toString(16));
  }
});
console.log('  (anonymous r-x ranges: ' + anon + ' of ' + ranges.length + ' total r-x)');

console.log('\n===== WATCH FUTURE NATIVE LIB LOADS (dlopen) =====');
['android_dlopen_ext', 'dlopen'].forEach(function (fn) {
  var a = null;
  try { if (Module.findGlobalExportByName) a = Module.findGlobalExportByName(fn); } catch (e) {}
  try { if (!a && Module.getGlobalExportByName) a = Module.getGlobalExportByName(fn); } catch (e) {}
  if (!a) return;
  Interceptor.attach(a, {
    onEnter: function (args) { try { this.p = args[0].readUtf8String(); } catch (e) { this.p = '?'; } },
    onLeave: function () { if (this.p) console.log('  dlopen("' + this.p + '")'); },
  });
});

// Watch Java-side System.loadLibrary / load too (catches names even when packed).
try {
  Java.perform(function () {
    var S = Java.use('java.lang.System');
    S.loadLibrary.implementation = function (n) { console.log('  System.loadLibrary("' + n + '")'); return this.loadLibrary(n); };
    S.load.implementation = function (n) { console.log('  System.load("' + n + '")'); return this.load(n); };
    var R = Java.use('java.lang.Runtime');
    R.loadLibrary0.overload('java.lang.Class', 'java.lang.String').implementation = function (c, n) { console.log('  Runtime.loadLibrary0("' + n + '")'); return this.loadLibrary0(c, n); };
  });
  console.log('  [Java loadLibrary hooks installed]');
} catch (e) { console.log('  [Java hook failed: ' + e + ']'); }

console.log('\n[*] recon installed. Now reconnect / reopen live view in the app to see loads.');
