#!/bin/sh
# End-to-end check: a program you never approved raises a real dialog, and the running
# watcher must log it with NOT AN APPROVED BUILD. Its window shows the highlight meanwhile,
# and must close with the dialog.
# usage: run.sh UNAPPROVED_PROGRAM WATCHER_LOG [TIMEOUT_SECONDS]
set -eu
fake=$1
log=$2
timeout=${3:-20}

if [ ! -f "$log" ]; then
    echo "FAIL: no watcher log at $log. Run 'make install' first, or set WATCHER_LOG to a running watcher's output." >&2
    exit 1
fi
start=$(wc -c < "$log")

echo "A Touch ID dialog from '$(basename "$fake")' will appear and close by itself after $timeout s."
echo "Touching the sensor or cancelling is harmless: the program does nothing with the answer."
"$fake" --timeout "$timeout" &
pid=$!
wait "$pid" || true
sleep 1

record=$(tail -c "+$((start + 1))" "$log" | awk -v want="dialog for pid $pid ====" '
    index($0, "==== ") == 1 { inside = index($0, want) > 0 }
    inside')
if [ -z "$record" ]; then
    echo "FAIL: the watcher logged no dialog for pid $pid. Is it running? (make status)" >&2
    exit 1
fi
printf '\n%s\n\n' "$record"
if printf '%s\n' "$record" | grep -q '^⚠ NOT AN APPROVED BUILD'; then
    echo "PASS: the watcher flagged pid $pid with NOT AN APPROVED BUILD"
else
    echo "FAIL: the watcher logged pid $pid without NOT AN APPROVED BUILD" >&2
    exit 1
fi

waited=0
until tail -c "+$((start + 1))" "$log" | grep -qF "dialog for pid $pid closed (" || [ "$waited" -ge 5 ]; do
    sleep 1
    waited=$((waited + 1))
done
if tail -c "+$((start + 1))" "$log" | grep -qF "dialog for pid $pid closed ("; then
    echo "PASS: the watcher saw the dialog of pid $pid close, and closed its window"
else
    echo "FAIL: the watcher didn't see the dialog of pid $pid close, so its window stayed open" >&2
    exit 1
fi
