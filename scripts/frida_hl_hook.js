/*
 * frida_hl_hook.js — capture the HLP2P control-channel session key live.
 *
 * Project: iot-camera (HK365/SHIX). See STATUS.md — the one remaining blocker
 * is the key/table that `e_init` receives during a REAL `hl_p2p_write()` call
 * in a live camera session (the key captured at hl_p2p_init() time is already
 * proven wrong).
 *
 * Target lib: libapTrans_jni.so (arm64-v8a). All functions below are exported
 * GLOBAL symbols in .dynsym, so they resolve by name; file offsets are kept as
 * a fallback.
 *
 * What it does:
 *   - Marks when execution is inside hl_p2p_write (the live-write window).
 *   - On e_init(ctx, key16, table16): dumps x1 (key, 16B) and x2 (table, 16B),
 *     plus whether it happened inside a live write, plus a short backtrace so
 *     you can confirm the caller (hl_p2p_write vs hl_p2p_init).
 *   - On e_c_e_b(...): the real cipher call. Dumps the pointer args and the
 *     buffers they reference on entry (plaintext frame starts with
 *     58 06 0a a0 80) and on return (ciphertext), so you get a full
 *     plaintext <-> key <-> ciphertext triple from one live call.
 *   - hl_encrypt / hl_p2p_init hooked for call-ordering context.
 *
 * Usage (frida-server running as root on the phone):
 *   # attach to a running session (lib already loaded):
 *   frida -U -n com.shix.hk365 -l scripts/frida_hl_hook.js
 *   # or spawn and follow from cold start:
 *   frida -U -f com.shix.hk365 -l scripts/frida_hl_hook.js
 *
 * Then, in the app, open live view / send a command to the camera and watch
 * for a [e_init @WRITE] block — that key16/table16 is the answer.
 */

'use strict';

var MODNAME = 'libapTrans_jni.so';

// name -> file offset (fallback only; resolution by export name is preferred)
var OFF = {
  e_init: 0x596b8,
  e_c_e_b: 0x597d4,
  hl_p2p_write: 0x4f620,
  hl_encrypt: 0x509b0,
  hl_p2p_init: 0x4a934,
};

var installed = false;
// depth counter per intent so nested/interleaved calls still mark the window
var writeDepth = 0;

function t() { return Date.now(); }

function resolve(mod, name) {
  // frida 17: prefer instance methods; fall back to legacy static, then base+offset
  try { if (mod.findExportByName) { var a = mod.findExportByName(name); if (a && !a.isNull()) return a; } } catch (e) {}
  try { if (mod.getExportByName)  { var b = mod.getExportByName(name);  if (b && !b.isNull()) return b; } } catch (e) {}
  try { if (Module.getExportByName) { var c = Module.getExportByName(mod.name, name); if (c && !c.isNull()) return c; } } catch (e) {}
  if (OFF[name] !== undefined) return mod.base.add(OFF[name]);
  return null;
}

// Resolve a symbol exported by ANY loaded module (e.g. libc's dlopen).
function resolveGlobal(name) {
  try { if (Module.findGlobalExportByName) { var a = Module.findGlobalExportByName(name); if (a && !a.isNull()) return a; } } catch (e) {}
  try { if (Module.getGlobalExportByName)  { var b = Module.getGlobalExportByName(name);  if (b && !b.isNull()) return b; } } catch (e) {}
  try { if (Module.findExportByName) { var c = Module.findExportByName(null, name); if (c && !c.isNull()) return c; } } catch (e) {}
  return null;
}

function hexdump16(p) {
  try {
    var bytes = Memory.readByteArray(p, 16);
    var u = new Uint8Array(bytes);
    var hex = '', asc = '';
    for (var i = 0; i < u.length; i++) {
      hex += ('0' + u[i].toString(16)).slice(-2);
      asc += (u[i] >= 32 && u[i] < 127) ? String.fromCharCode(u[i]) : '.';
    }
    return hex + '  "' + asc + '"';
  } catch (e) { return '<unreadable ' + p + '>'; }
}

function dumpN(p, n) {
  try {
    if (p === null || p.isNull()) return '<null>';
    return '\n' + hexdump(p, { length: n, ansi: false, header: false });
  } catch (e) { return '<unreadable ' + p + '>'; }
}

// Does the memory at p look like the pre-encryption HLP2P frame?
// Frame: 0x58 | 06 0a a0 80 | u32LE(json_len) | json
function looksLikeFrame(p) {
  try {
    var b = new Uint8Array(Memory.readByteArray(p, 5));
    return b[0] === 0x58 && b[1] === 0x06 && b[2] === 0x0a && b[3] === 0xa0 && b[4] === 0x80;
  } catch (e) { return false; }
}

function shortBacktrace(ctx) {
  try {
    return Thread.backtrace(ctx, Backtracer.FUZZY)
      .slice(0, 6)
      .map(DebugSymbol.fromAddress)
      .map(function (s) { return '    ' + s; })
      .join('\n');
  } catch (e) { return '    <no backtrace>'; }
}

function install() {
  if (installed) return;
  var mod = Process.findModuleByName(MODNAME);
  if (mod === null) return;
  installed = true;

  var a_e_init = resolve(mod, 'e_init');
  var a_e_c_e_b = resolve(mod, 'e_c_e_b');
  var a_write = resolve(mod, 'hl_p2p_write');
  var a_hlenc = resolve(mod, 'hl_encrypt');
  var a_init = resolve(mod, 'hl_p2p_init');

  console.log('[*] ' + MODNAME + ' base=' + mod.base + ' size=' + mod.size);
  console.log('[*] e_init=' + a_e_init + ' e_c_e_b=' + a_e_c_e_b +
              ' hl_p2p_write=' + a_write + ' hl_encrypt=' + a_hlenc +
              ' hl_p2p_init=' + a_init);

  // --- mark the live-write window --------------------------------------
  if (a_write) {
    Interceptor.attach(a_write, {
      onEnter: function () { writeDepth++; console.log('\n[>] hl_p2p_write ENTER  t=' + t() + '  depth=' + writeDepth); },
      onLeave: function () { if (writeDepth > 0) writeDepth--; console.log('[<] hl_p2p_write LEAVE  t=' + t()); },
    });
  }

  // --- the key/table we are hunting ------------------------------------
  if (a_e_init) {
    Interceptor.attach(a_e_init, {
      onEnter: function (args) {
        var tag = writeDepth > 0 ? '@WRITE' : '@init';
        console.log('\n[e_init ' + tag + '] t=' + t());
        console.log('  key16   (x1) = ' + hexdump16(args[1]));
        console.log('  table16 (x2) = ' + hexdump16(args[2]));
        console.log('  ctx     (x0) = ' + args[0]);
        console.log(shortBacktrace(this.context));
      },
    });
  }

  // --- the real cipher call: plaintext <-> ciphertext ------------------
  if (a_e_c_e_b) {
    Interceptor.attach(a_e_c_e_b, {
      onEnter: function (args) {
        this.tag = writeDepth > 0 ? '@WRITE' : '@other';
        this.a = [args[0], args[1], args[2], args[3], args[4]];
        console.log('\n[e_c_e_b ' + this.tag + '] ENTER t=' + t());
        for (var i = 0; i < this.a.length; i++) {
          var p = this.a[i];
          var mark = looksLikeFrame(p) ? '  <-- PLAINTEXT FRAME' : '';
          console.log('  x' + i + ' = ' + p + mark);
          if (looksLikeFrame(p)) console.log('  plaintext in:' + dumpN(p, 96));
        }
      },
      onLeave: function () {
        // re-dump the arg buffers after the call to catch in-place ciphertext
        for (var i = 0; i < this.a.length; i++) {
          var p = this.a[i];
          try {
            if (p && !p.isNull() && p.compare(ptr('0x10000')) > 0) {
              console.log('  x' + i + ' out:' + dumpN(p, 96));
            }
          } catch (e) {}
        }
        console.log('[e_c_e_b ' + this.tag + '] LEAVE t=' + t());
      },
    });
  }

  if (a_hlenc) {
    Interceptor.attach(a_hlenc, {
      onEnter: function () { console.log('\n[hl_encrypt] ENTER t=' + t() + ' writeDepth=' + writeDepth); },
    });
  }
  if (a_init) {
    Interceptor.attach(a_init, {
      onEnter: function () { console.log('\n[hl_p2p_init] ENTER t=' + t()); },
    });
  }

  console.log('[*] hooks installed. Trigger a real command in the app now.');
}

// The lib may not be loaded yet (it loads when the P2P session starts).
// Try now; if absent, poll for it (version-independent) and also watch
// dlopen as a bonus fast path.
install();
if (!installed) {
  console.log('[*] ' + MODNAME + ' not loaded yet — waiting for it to load...');
  var poll = setInterval(function () {
    install();
    if (installed) clearInterval(poll);
  }, 200);
  ['android_dlopen_ext', 'dlopen'].forEach(function (fn) {
    var a = resolveGlobal(fn);
    if (a) {
      try {
        Interceptor.attach(a, { onLeave: function () { if (!installed) install(); } });
      } catch (e) {}
    }
  });
}
