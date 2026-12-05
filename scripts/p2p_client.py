#!/usr/bin/env python3
"""
p2p_client.py — M2: standalone PC-side PPPP session client.

Replays the camera-initiated handshake decoded live in docs/protocol.md
("Session establishment — SOLVED"):

  1. ANNOUNCE  : broadcast 0x02 (blob+cliTok) + 0x22 probe on the LAN, and
                 (optionally) query the cloud relays with 0x28.
  2. LISTEN    : wait for the camera's 0x11 punch  (camera initiates!).
  3. ECHO      : reply 11 <flag> <camTok> <cliTok> 22ff3401.
  4. ACK       : 0b/0c exchange -> session open.

Goal for M2: prove a PC (no app, no root) can get the camera to accept a
session. Sending the encrypted 0x0d control commands (check_user/stream) to
actually start video needs the per-session HLP2P key (see M5 in
docs/nas-bridge-plan.md) and is out of scope here.

Run on a host on the camera's LAN, with the vendor app NOT connected
(force-stop it first so the camera is free):

  python scripts/p2p_client.py --bcast 192.168.4.255
"""
import argparse, os, socket, struct, sys, time

CLIENT_ID = bytes.fromhex("22ff3401")   # client device constant (from capture)
CAM_ID    = bytes.fromhex("f5fd3401")   # camera device constant (for recognising punches)
RELAYS    = ["47.242.56.11", "125.122.23.54", "120.78.4.128"]
RELAY_PORT = 65200
BCAST_P2_PORTS = [65530, 65531]
BCAST_22_PORTS = [8600, 8700]


def hx(b): return b.hex()


def local_ip(bcast):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((bcast.rsplit(".", 1)[0] + ".1", 1)); return s.getsockname()[0]
    except Exception:
        return "0.0.0.0"
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bcast", default="192.168.4.255", help="LAN broadcast address (app used the /24 .255)")
    ap.add_argument("--seconds", type=float, default=25.0)
    ap.add_argument("--relay", action="store_true", help="also send the 0x28 relay query")
    ap.add_argument("--port", type=int, default=0, help="fixed local UDP port (0 = ephemeral)")
    args = ap.parse_args()

    blob = os.urandom(16)
    cli_tok = os.urandom(4)
    myip = local_ip(args.bcast)
    print(f"[*] local ip={myip}  blob={hx(blob)}  cliTok={hx(cli_tok)}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.bind(("0.0.0.0", args.port))
    print(f"[*] bound local port {sock.getsockname()[1]}")

    def announce():
        pkt02 = b"\x02" + blob + cli_tok                         # 21 bytes
        for p in BCAST_P2_PORTS:
            sock.sendto(pkt02, (args.bcast, p))
        for p in BCAST_22_PORTS:
            sock.sendto(b"\x22\x11\x01\x01", (args.bcast, p))
        if args.relay:
            try:
                ipb = socket.inet_aton(myip)
            except OSError:
                ipb = b"\x00\x00\x00\x00"
            for i, r in enumerate(RELAYS):
                # 28 | blob16 | seq | 22ff3401 | 18ac | cliIP4 | cliTok4 | 00 | nonce4
                pkt28 = (b"\x28" + blob + bytes([0x05 | (i << 4)]) + CLIENT_ID +
                         b"\x18\xac" + ipb + cli_tok + b"\x00" + os.urandom(4))
                sock.sendto(pkt28, (r, RELAY_PORT))
        print(f"[TX] announce sent (0x02 x2, 0x22 x2{', 0x28 x3' if args.relay else ''})")

    state = {"punched": False, "acked_out": False, "acked_in": False, "cam": None}

    def handle(data, peer):
        b0 = data[0]
        tag = f"{peer[0]}:{peer[1]}"
        if b0 == 0x11 and len(data) >= 14 and data.endswith(CAM_ID):
            # camera punch: 11 camTok[4] cliTok[4] flag 00 f5fd3401
            cam_tok = data[1:5]; echoed_cli = data[5:9]; flag = data[9]
            print(f"[RX] 0x11 PUNCH from {tag}  camTok={hx(cam_tok)} cliTok={hx(echoed_cli)} flag={flag:02x}")
            echo = b"\x11" + bytes([flag]) + cam_tok + echoed_cli + CLIENT_ID
            for _ in range(2):
                sock.sendto(echo, peer)
            print(f"[TX] 0x11 ECHO -> {tag}  {hx(echo)}")
            state["punched"] = True; state["cam"] = peer
        elif b0 == 0x0b:
            print(f"[RX] 0x0b from {tag} {hx(data)} -> replying 0c")
            sock.sendto(b"\x0c", peer); state["acked_in"] = True
        elif b0 == 0x0c:
            print(f"[RX] 0x0c ACK from {tag}  (camera accepted our echo)")
            state["acked_out"] = True
        elif b0 == 0x28:
            print(f"[RX] 0x28 relay reply from {tag} len={len(data)} {hx(data)}")
        else:
            print(f"[RX] 0x{b0:02x} from {tag} len={len(data)} {hx(data[:32])}")

    sock.settimeout(0.5)
    t0 = time.time(); last_announce = 0.0
    # send a couple of acks toward the camera once punched, to complete the open
    while time.time() - t0 < args.seconds:
        if time.time() - last_announce > 2.0 and not state["punched"]:
            announce(); last_announce = time.time()
        try:
            data, peer = sock.recvfrom(4096)
        except socket.timeout:
            continue
        if data:
            handle(data, peer)
        if state["punched"] and state["cam"] and not state["acked_out"]:
            sock.sendto(b"\x0b\x00\x00", state["cam"])   # our 0b ack

    print("\n=== RESULT ===")
    print(f"  camera punched us : {state['punched']}")
    print(f"  camera acked echo : {state['acked_out']}")
    print(f"  we acked camera   : {state['acked_in']}")
    ok = state["punched"] and (state["acked_out"] or state["acked_in"])
    print("  SESSION ESTABLISHED (transport layer) [OK]" if ok else "  session not established [FAIL]")
    sock.close()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
