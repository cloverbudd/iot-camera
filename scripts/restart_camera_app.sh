#!/bin/sh
# Close and (re)launch the HK365 camera app, driving it all the way to live
# view. Use this to recover a wedged app (black/frozen stream, stuck on a
# dialog) without rebooting the redroid container.
#
# Thin wrapper: runs stop_camera_app.sh then start_camera_app.sh. Those manage
# the hk365-keepalive service (the app only survives under its frida shim) and
# hold the drive-to-live-view state machine. All ADB/XY/TIMEOUT env vars are
# passed straight through — see those scripts for the knobs and the sudo note.
#
# Interaction with the recorder: the recorder runs with --attach, so its frida
# session dies when the app is restarted. That's fine — its resilience loop
# re-attaches on its own within a few seconds. You do NOT need to stop
# hk365-recorder first.
#
# Usage:
#   ./restart_camera_app.sh                 # defaults
#   ADB_SERIAL=192.168.4.200:5555 ./restart_camera_app.sh
#   ./restart_camera_app.sh --no-drive      # restart the service, no taps
set -u

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

"$DIR/stop_camera_app.sh"
sleep 1
exec "$DIR/start_camera_app.sh" "$@"
