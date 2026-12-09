#!/bin/sh
# Close and (re)launch the HK365 camera app, driving it all the way to live
# view. Use this to recover a wedged app (black/frozen stream, stuck on a
# dialog) without rebooting the redroid container.
#
# Runs on the Rock 5A, against the redroid container over networked adb.
# Mirrors the recorder's own drive_live_view() state machine (scripts/
# bridge_record.py): it does NOT blind-tap on a timer — it polls the focused
# activity and takes the one correct action, because the screens come up on
# their own timeline and an early tap navigates the app back out to the
# launcher (then no video).
#
# Interaction with the recorder: the recorder runs with --attach, so its frida
# session dies when we force-stop the app. That's fine — its resilience loop
# re-attaches on its own within a few seconds. You do NOT need to stop
# hk365-recorder first. (If you'd rather it not fight you for the taps while
# this runs, `sudo systemctl stop hk365-recorder` first and start it after.)
#
# Usage:
#   ./restart_camera_app.sh                 # defaults below
#   ADB_SERIAL=192.168.4.200:5555 ./restart_camera_app.sh
#   ./restart_camera_app.sh --no-drive      # just force-stop + launch, no taps
#
# NOTE: deliberately not `set -e`. adb's `monkey`/`force-stop` can exit
# non-zero even when they do the right thing, and the drive loop is
# self-correcting (it re-foregrounds the app if a tap misfired), so an early
# abort would be wrong. We check the final state and exit 0/1 explicitly.
set -u

ADB="${ADB:-/usr/bin/adb}"
ADB_SERIAL="${ADB_SERIAL:-192.168.4.200:5555}"
ENTER_XY="${ENTER_XY:-360 1064}"   # "Enter App" permission gate
PLAY_XY="${PLAY_XY:-360 668}"      # play button on the device list
TIMEOUT="${TIMEOUT:-30}"           # seconds to reach live view
DRIVE=1
[ "${1:-}" = "--no-drive" ] && DRIVE=0

PKG="com.shix.hk365"
PERM_ACT="PermissionCheckActivity"   # permission gate (fresh launch)
LIST_ACT="NUIMainActivity"           # device list (tap play here)
LIVE_ACT="CameraLiveActivity"        # live view (video flowing) — the goal

adb_sh() { "$ADB" -s "$ADB_SERIAL" shell "$@"; }
focus()  { adb_sh dumpsys window 2>/dev/null | grep mCurrentFocus || true; }
tap()    { adb_sh input tap "$1" "$2"; }

echo "==> Connecting adb ($ADB_SERIAL)"
"$ADB" connect "$ADB_SERIAL" >/dev/null 2>&1 || true

echo "==> Force-stopping $PKG"
adb_sh am force-stop "$PKG"
sleep 1

echo "==> Launching $PKG"
adb_sh monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1

if [ "$DRIVE" -eq 0 ]; then
    echo "==> Launched (no-drive); skipping taps."
    exit 0
fi

echo "==> Driving to live view (up to ${TIMEOUT}s)"
deadline=$(( $(date +%s) + TIMEOUT ))
last_tap=0
while [ "$(date +%s)" -lt "$deadline" ]; do
    foc=$(focus)
    case "$foc" in
        *"$LIVE_ACT"*) echo "==> Live view is up."; exit 0 ;;
    esac
    now=$(date +%s)
    if [ $(( now - last_tap )) -lt 3 ]; then
        sleep 1; continue          # let the screen settle after a tap
    fi
    case "$foc" in
        *"$PKG"*"$PERM_ACT"*|*"$PERM_ACT"*)
            echo "   permission gate -> Enter App"; tap $ENTER_XY; last_tap=$(date +%s) ;;
        *"$LIST_ACT"*)
            echo "   device list -> play"; tap $PLAY_XY; last_tap=$(date +%s) ;;
        *"$PKG"*)
            : ;;                   # in-app, unknown screen (splash/dialog): wait
        *)
            echo "   app not in front -> re-foreground"
            adb_sh monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
            last_tap=$(date +%s) ;;
    esac
    sleep 1
done

case "$(focus)" in
    *"$LIVE_ACT"*) echo "==> Live view is up."; exit 0 ;;
    *) echo "!! Did not reach live view within ${TIMEOUT}s (last focus: $(focus))"; exit 1 ;;
esac
