#!/bin/sh
# End-to-end check for authorization dialogs: /usr/bin/security asks authd for the right to
# act as an administrator, and the running watcher must log an authorization dialog for its
# pid, not for SecurityAgent, which draws the dialog, and see it close once you answer.
# Click Cancel. Approving is harmless too: security only asks for the right, and discards it
# when it exits.
# usage: authorization.sh WATCHER_LOG [TIMEOUT_SECONDS]
set -eu
log=$1
timeout=${2:-60}

if [ ! -f "$log" ]; then
    echo "FAIL: no watcher log at $log. Run 'make install' first, or set WATCHER_LOG to a running watcher's output." >&2
    exit 1
fi

start=$(wc -c < "$log")
echo "An authorization dialog will say that 'security' wants to make changes. Click Cancel."
echo "Approving is harmless too: security only asks for the right, and discards it when it exits."
security authorize -u system.privilege.admin > /dev/null 2>&1 &
pid=$!

waited=0
while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt "$timeout" ]; do
    sleep 1
    waited=$((waited + 1))
done
answered=yes
if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    answered=no
    echo "No answer after $timeout s. If the dialog is still on screen, click Cancel."
fi
wait "$pid" 2>/dev/null || true
sleep 1

new=$(tail -c "+$((start + 1))" "$log")
record=$(printf '%s\n' "$new" | awk -v want="Authorization dialog for pid $pid ====" '
    index($0, "==== ") == 1 { inside = index($0, want) > 0 }
    inside')
if [ -z "$record" ]; then
    echo "FAIL: the watcher logged no authorization dialog for pid $pid. Is it running? (make status)" >&2
    exit 1
fi
printf '\n%s\n\n' "$record"
if ! printf '%s\n' "$record" | grep -qF 'Rights asked:    "system.privilege.admin"'; then
    echo "FAIL: the watcher's record for pid $pid doesn't name the right security asked for" >&2
    exit 1
fi
echo "PASS: the watcher logged the authorization dialog of pid $pid, with the right it asked for"

if printf '%s\n' "$new" | grep -qF "TOUCH ID FOR ANOTHER PROGRAM"; then
    echo "FAIL: SecurityAgent's Touch ID got a window that couldn't say which program it was for" >&2
    exit 1
fi
if printf '%s\n' "$new" | grep -qF "asks for Touch ID for the authorization dialog for pid $pid "; then
    echo "PASS: SecurityAgent's Touch ID was tied to the dialog of pid $pid, with no window of its own"
else
    echo "Not checked: SecurityAgent's Touch ID, since it didn't offer Touch ID this time."
fi

if [ "$answered" = no ]; then
    echo "Not checked: whether its window closes with it, since the dialog wasn't answered."
    exit 0
fi
waited=0
until tail -c "+$((start + 1))" "$log" | grep -qF "dialog for pid $pid closed (" || [ "$waited" -ge 5 ]; do
    sleep 1
    waited=$((waited + 1))
done
if tail -c "+$((start + 1))" "$log" | grep -qF "dialog for pid $pid closed ("; then
    echo "PASS: the watcher saw the authorization dialog of pid $pid close, and closed its window"
else
    echo "FAIL: the watcher didn't see the authorization dialog of pid $pid close, so its window stayed open" >&2
    exit 1
fi
