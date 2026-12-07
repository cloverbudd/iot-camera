# Guest-shareable camera link

Expose the live view to someone **without** a Home Assistant account — view-only,
no telemetry leaked — by reverse-proxying just the recorder's stream endpoints.

## What the viewer gets

The recorder serves a stream-only page at `/view` (added in
[`../scripts/bridge_record.py`](../scripts/bridge_record.py)): a full-bleed
`<img src="/stream">` and nothing else. Unlike the `/` dashboard, it does **not**
fetch `/status`, so the battery/charging telemetry is never sent to a guest.

## Setup

1. Make sure the recorder is running and `/view` responds:
   `curl http://ROCK_IP:8088/view`
2. Add [`traefik-hk365-cam.yml`](traefik-hk365-cam.yml) to your Traefik file
   provider's rules directory and fill in the `<...>` placeholders (hostname,
   `ROCK_IP`, bcrypt credential).
3. Point a DNS record / tunnel ingress at Traefik for the chosen hostname.
4. Share the `https://cam.example.com/view` URL plus the `camguest` password.

The route only publishes `/view` and `/stream`; `/status`, `/snapshot`, and the
full dashboard stay on the LAN. See the comments in the YAML for the HTTP 421
(SNI) and MJPEG-through-CDN gotchas.
