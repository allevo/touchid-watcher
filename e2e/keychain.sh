#!/bin/sh
# End-to-end check for keychain dialogs: /usr/bin/security asks to read an item that trusts
# no program, in a throwaway keychain kept out of your search list, and the running watcher
# must log a keychain dialog for its pid, and see it close once you answer. securityd keeps
# the dialog open until you answer it, even after the program exits: click Deny.
# usage: keychain.sh WATCHER_LOG [TIMEOUT_SECONDS]
set -eu
log=$1
timeout=${2:-60}

if [ ! -f "$log" ]; then
    echo "FAIL: no watcher log at $log. Run 'make install' first, or set WATCHER_LOG to a running watcher's output." >&2
    exit 1
fi

folder=$(mktemp -d "${TMPDIR:-/tmp}/touchid-watcher-e2e.XXXXXX")
keychain=$folder/e2e.keychain-db
cleanup() {
    security delete-keychain "$keychain" 2>/dev/null || true
    rm -rf "$folder"
}
trap cleanup EXIT
security create-keychain -p touchid-watcher-e2e "$keychain"
security unlock-keychain -p touchid-watcher-e2e "$keychain"
security add-generic-password -a e2e -s touchid-watcher-e2e -w "not a secret" -T "" "$keychain"

start=$(wc -c < "$log")
echo "A keychain dialog will ask whether 'security' may use \"touchid-watcher-e2e\". Click Deny."
echo "The item is a throwaway one, in a keychain deleted at the end, so Allow is harmless too."
security find-generic-password -s touchid-watcher-e2e -w "$keychain" > /dev/null 2>&1 &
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
    echo "No answer after $timeout s. The dialog stays on screen until you click Deny."
fi
wait "$pid" 2>/dev/null || true
sleep 1

record=$(tail -c "+$((start + 1))" "$log" | awk -v want="Keychain access dialog for pid $pid ====" '
    index($0, "==== ") == 1 { inside = index($0, want) > 0 }
    inside')
if [ -z "$record" ]; then
    echo "FAIL: the watcher logged no keychain dialog for pid $pid. Is it running? (make status)" >&2
    exit 1
fi
printf '\n%s\n\n' "$record"
echo "PASS: the watcher logged the keychain dialog of pid $pid"

if [ "$answered" = no ]; then
    echo "Not checked: whether its window closes with it, since the dialog is still open."
    exit 0
fi
waited=0
until tail -c "+$((start + 1))" "$log" | grep -qF "dialog for pid $pid closed (" || [ "$waited" -ge 5 ]; do
    sleep 1
    waited=$((waited + 1))
done
if tail -c "+$((start + 1))" "$log" | grep -qF "dialog for pid $pid closed ("; then
    echo "PASS: the watcher saw the keychain dialog of pid $pid close, and closed its window"
else
    echo "FAIL: the watcher didn't see the keychain dialog of pid $pid close, so its window stayed open" >&2
    exit 1
fi
