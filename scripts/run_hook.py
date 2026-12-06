#!/usr/bin/env python3
"""
run_hook.py — drive frida_hl_hook.js against the HK365 app over USB.

Requires frida-server running as root on the phone (see scripts/README.md).

Examples:
  # spawn the app from cold start, run 30s, tee output to a log:
  python scripts/run_hook.py --seconds 30 --out capture.log
  # attach to the already-running app and stay until Ctrl-C:
  python scripts/run_hook.py --attach
"""
import argparse
import sys
import time

import frida  # type: ignore


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pkg", default="com.shix.hk365")
    ap.add_argument("--script", default="scripts/frida_hl_hook.js")
    ap.add_argument("--attach", action="store_true",
                    help="attach to a running process instead of spawning")
    ap.add_argument("--seconds", type=float, default=0,
                    help="run this long then exit (0 = until Ctrl-C)")
    ap.add_argument("--out", default=None, help="also append all output to this file")
    args = ap.parse_args()

    out = open(args.out, "a", encoding="utf-8") if args.out else None

    def emit(s):
        print(s, flush=True)
        if out:
            out.write(s + "\n")
            out.flush()

    def on_message(msg, data):
        t = msg.get("type")
        if t == "log":
            emit(msg["payload"])
        elif t == "send":
            emit("[send] " + repr(msg["payload"]))
        elif t == "error":
            emit("[error] " + msg.get("stack", repr(msg)))
        else:
            emit(repr(msg))

    dev = frida.get_usb_device(timeout=10)
    code = open(args.script, "r", encoding="utf-8").read()

    pid = None
    if args.attach:
        session = dev.attach(args.pkg)
    else:
        pid = dev.spawn([args.pkg])
        session = dev.attach(pid)

    script = session.create_script(code)
    script.on("message", on_message)
    # console.log() is delivered via the log handler (esp. on frida 16),
    # not always via on('message') — capture it explicitly.
    script.set_log_handler(lambda level, text: emit(text))
    script.load()
    if pid is not None:
        dev.resume(pid)

    emit("[*] script loaded (%s %s). Trigger a real camera command now."
         % ("attached to" if args.attach else "spawned", args.pkg))
    try:
        if args.seconds > 0:
            time.sleep(args.seconds)
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        emit("[*] detaching")
        try:
            session.detach()
        except Exception:
            pass
        if out:
            out.close()


if __name__ == "__main__":
    main()
