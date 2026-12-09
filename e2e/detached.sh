#!/bin/sh
# End-to-end check: a program you never approved is detached with nohup by a shell that
# exits at once, so launchd adopts it, then it raises a real dialog. The running watcher
# must log a chain that goes on past launchd, with that shell marked (exited), and the
# PARENT EXITED warning.
# usage: detached.sh UNAPPROVED_PROGRAM WATCHER_LOG [TIMEOUT_SECONDS]
set -eu
fake=$1
log=$2
timeout=${3:-10}

if [ ! -f "$log" ]; then
    echo "FAIL: no watcher log at $log. Run 'make install' first, or set WATCHER_LOG to a running watcher's output." >&2
    exit 1
fi
start=$(wc -c < "$log")

echo "A Touch ID dialog from '$(basename "$fake")', detached with nohup, will appear and close by itself after $timeout s."
pid=$(sh -c 'nohup "$1" --timeout "$2" </dev/null >/dev/null 2>&1 & echo $!' sh "$fake" "$timeout")
while kill -0 "$pid" 2>/dev/null; do sleep 1; done
sleep 1

record=$(tail -c "+$((start + 1))" "$log" | awk -v want="dialog for pid $pid ====" '
    index($0, "==== ") == 1 { inside = index($0, want) > 0 }
    inside')
if [ -z "$record" ]; then
    echo "FAIL: the watcher logged no dialog for pid $pid. Is it running? (make status)" >&2
    exit 1
fi
printf '\n%s\n\n' "$record"
if printf '%s\n' "$record" | grep -qF '(exited)'; then
    echo "PASS: the chain of pid $pid shows the shell that started it, which has exited"
else
    echo "FAIL: the chain of pid $pid stops at launchd. Is the installed watcher older than this checkout?" >&2
    exit 1
fi
if printf '%s\n' "$record" | grep -q '^⚠ PARENT EXITED'; then
    echo "PASS: the watcher warned that a parent of pid $pid exited"
else
    echo "FAIL: the watcher logged pid $pid without PARENT EXITED" >&2
    exit 1
fi
