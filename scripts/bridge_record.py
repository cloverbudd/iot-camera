#!/usr/bin/env python3
"""
bridge_record.py — phone-tethered NAS bridge, host side.

Spawns the vendor app under frida with scripts/frida_bridge.js, receives the
inbound video DRW packets, reassembles cleartext MJPEG frames, and writes them
out. The app does all the hard P2P work (relay, handshake, key, stream); we
just collect the video it receives.

De-framer (from the frida_vidprobe.js packet analysis):
  each video packet = ~13-byte DRW header + payload. Strip 13 bytes from every
  forwarded packet, concatenate, and carve ffd8..ffd9 (JPEG SOI..EOI). All DRW
  headers / 55aa15a8 frame-metadata / stray bytes fall BETWEEN frames and are
  ignored by the marker carver — so we never need to parse the header exactly.

Usage (phone on USB, frida-server running, screen unlocked):
  python scripts/bridge_record.py --frames 20 --out-dir out_frames
Then drive the app into live view (the caller taps "Enter App").

With --mp4 PATH it pipes the JPEGs into ffmpeg to produce an MP4 instead of
writing individual files (needs ffmpeg on PATH).
"""
import argparse, os, subprocess, sys, time

try:
    import frida
except ImportError:
    sys.exit("frida not installed on host (pip install frida==16.7.19)")

PKG = "com.shix.hk365"
HEADER = 13            # DRW header bytes to strip per video packet
SOI = b"\xff\xd8"
EOI = b"\xff\xd9"


class Reassembler:
    def __init__(self):
        self.buf = bytearray()
        self.frames = 0

    def feed(self, payload: bytes):
        """Append a stripped video payload; yield any complete JPEG frames."""
        self.buf += payload
        out = []
        while True:
            soi = self.buf.find(SOI)
            if soi < 0:
                # keep only a little tail (a partial SOI marker)
                if len(self.buf) > 4:
                    del self.buf[:-1]
                break
            eoi = self.buf.find(EOI, soi + 2)
            if eoi < 0:
                # incomplete frame; drop junk before SOI, wait for more
                if soi > 0:
                    del self.buf[:soi]
                # guard against unbounded growth on a desync
                if len(self.buf) > 4_000_000:
                    del self.buf[: len(self.buf) - 1_000_000]
                break
            out.append(bytes(self.buf[soi:eoi + 2]))
            del self.buf[:eoi + 2]
        return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--frames", type=int, default=20, help="stop after N complete JPEG frames (0 = until --seconds)")
    ap.add_argument("--seconds", type=float, default=120.0)
    ap.add_argument("--out-dir", default="out_frames")
    ap.add_argument("--mp4", default=None, help="write an MP4 here via ffmpeg instead of individual JPEGs")
    ap.add_argument("--fps", type=int, default=10, help="assumed MJPEG input fps for the MP4")
    args = ap.parse_args()

    asm = Reassembler()
    state = {"pkts": 0, "bytes": 0, "frames": 0, "done": False}

    ff = None
    if args.mp4:
        ff = subprocess.Popen(
            ["ffmpeg", "-loglevel", "error", "-y", "-f", "image2pipe", "-framerate", str(args.fps),
             "-i", "-", "-c:v", "libx264", "-pix_fmt", "yuv420p", args.mp4],
            stdin=subprocess.PIPE)
        print(f"[*] piping MJPEG -> ffmpeg -> {args.mp4}")
    else:
        os.makedirs(args.out_dir, exist_ok=True)
        print(f"[*] writing JPEG frames to {args.out_dir}/")

    def on_message(message, data):
        if message.get("type") == "send" and data and message["payload"].get("t") == "v":
            state["pkts"] += 1
            state["bytes"] += len(data)
            for jpeg in asm.feed(data[HEADER:]):
                state["frames"] += 1
                if ff:
                    ff.stdin.write(jpeg)
                else:
                    p = os.path.join(args.out_dir, f"frame_{state['frames']:05d}.jpg")
                    with open(p, "wb") as f:
                        f.write(jpeg)
                if state["frames"] <= 5 or state["frames"] % 25 == 0:
                    print(f"[frame {state['frames']}] {len(jpeg)} bytes")
                if args.frames and state["frames"] >= args.frames:
                    state["done"] = True
        elif message.get("type") == "error":
            print("[script error]", message.get("stack") or message.get("description"))

    device = frida.get_usb_device(timeout=10)
    print(f"[*] spawning {PKG} ...")
    pid = device.spawn([PKG])
    session = device.attach(pid)
    with open(os.path.join(os.path.dirname(__file__), "frida_bridge.js"), "r", encoding="utf-8") as f:
        js = f.read()
    script = session.create_script(js)
    script.on("message", on_message)
    script.set_log_handler(lambda level, text: print(text))
    script.load()
    device.resume(pid)
    print("[*] app resumed — drive it into live view now.")

    t0 = time.time()
    while time.time() - t0 < args.seconds and not state["done"]:
        time.sleep(0.2)

    print(f"\n=== DONE ===  video pkts={state['pkts']}  bytes={state['bytes']}  JPEG frames={state['frames']}")
    try:
        if ff:
            ff.stdin.close(); ff.wait(timeout=15)
            print(f"[*] wrote {args.mp4}")
        session.detach()
    except Exception:
        pass
    sys.exit(0 if state["frames"] > 0 else 1)


if __name__ == "__main__":
    main()
