#!/bin/sh
# End-to-end check for passwords asked or checked without a macOS dialog. Nothing to answer,
# and nothing is unlocked: each check uses a wrong password for the nobody account.
#   1. sudo, reading the password from a pipe that stays empty for 3 s, then ends: no password
#      is checked. The watcher must log a password prompt for its pid, and see the prompt end
#      when sudo exits. If sudo uses Touch ID (pam_tid in /etc/pam.d/sudo_local), cancel it.
#   2. dscl checks a password itself: the watcher must log opendirectoryd's check for its pid.
#   3. osascript hands authd a password itself: the watcher must log authd's check for
#      osascript's pid, rejected.
# usage: password.sh WATCHER_LOG
set -eu
log=$1

if [ ! -f "$log" ]; then
    echo "FAIL: no watcher log at $log. Run 'make install' first, or set WATCHER_LOG to a running watcher's output." >&2
    exit 1
fi

# The record whose title ends with $1, in the log after $start.
record() {
    tail -c "+$((start + 1))" "$log" | awk -v want="$1 ====" '
        index($0, "==== ") == 1 { inside = index($0, want) > 0 }
        inside'
}

# Waits up to $2 s, 5 by default, for a record whose title ends with $1.
await() {
    waited=0
    until [ -n "$(record "$1")" ] || [ "$waited" -ge "${2:-5}" ]; do
        sleep 1
        waited=$((waited + 1))
    done
    record "$1"
}

failed=0
fail() {
    echo "FAIL: $1" >&2
    failed=1
}

# 1. sudo -S reads the password from its input, and -k makes it ask even after a recent sudo
# in this terminal. The pipe ends with no password, so sudo checks none and exits.
start=$(wc -c < "$log")
sleep 3 | sudo -S -k true > /dev/null 2>&1 &
pid=$!
found=$(await "Terminal password prompt for pid $pid")
if [ -z "$found" ]; then
    fail "the watcher logged no password prompt for sudo, pid $pid. Is it running? (make status)"
else
    printf '\n%s\n\n' "$found"
    echo "PASS: the watcher logged sudo's password prompt, pid $pid"
    if printf '%s\n' "$found" | grep -qF 'Part of macOS:   yes'; then
        echo "PASS: the watcher found sudo's code"
    else
        fail "the watcher didn't find sudo's code while it waited at its prompt"
    fi
fi
wait "$pid" 2>/dev/null || true
waited=0
until tail -c "+$((start + 1))" "$log" | grep -qF "Terminal password prompt for pid $pid closed (" || [ "$waited" -ge 5 ]; do
    sleep 1
    waited=$((waited + 1))
done
if tail -c "+$((start + 1))" "$log" | grep -qF "Terminal password prompt for pid $pid closed ("; then
    echo "PASS: the watcher saw the prompt of pid $pid end when sudo exited, and closed its window"
else
    fail "the watcher didn't see the prompt of pid $pid end, so its window stayed open"
fi

# 2. dscl checks the password itself, with opendirectoryd.
start=$(wc -c < "$log")
dscl . -authonly nobody not-a-password > /dev/null 2>&1 &
pid=$!
wait "$pid" 2>/dev/null || true
found=$(await "Password check by opendirectoryd for pid $pid")
if [ -z "$found" ]; then
    fail "the watcher logged no password check for dscl, pid $pid"
else
    printf '\n%s\n\n' "$found"
    if printf '%s\n' "$found" | grep -qF 'Process name:    "dscl"'; then
        echo "PASS: the watcher logged opendirectoryd's password check for dscl, pid $pid"
    else
        fail "the watcher's record for pid $pid doesn't name dscl"
    fi
    # dscl lives a few milliseconds: the watcher reads it as it exits, or from its history.
    if printf '%s\n' "$found" | grep -qF 'Part of macOS:   yes'; then
        echo "PASS: the watcher found dscl's code"
    else
        fail "the watcher didn't find dscl's code: its history may have missed it"
    fi
    if printf '%s\n' "$found" | grep -qF "dscl . -authonly nobody not-a-password"; then
        echo "PASS: the watcher found dscl's command line"
    else
        echo "Not checked: dscl's command line, since dscl exited before the watcher could read it."
    fi
fi

# 3. osascript gives authd a user name and password itself: no dialog.
start=$(wc -c < "$log")
osascript -e 'do shell script "true" user name "nobody" password "not-a-password" with administrator privileges' > /dev/null 2>&1 &
pid=$!
wait "$pid" 2>/dev/null || true
found=$(await "Password check by authd for pid $pid")
if [ -z "$found" ]; then
    fail "the watcher logged no password given to authd by osascript, pid $pid"
else
    printf '\n%s\n\n' "$found"
    if printf '%s\n' "$found" | grep -qF 'Password of:     "nobody"' \
        && printf '%s\n' "$found" | grep -qF 'Result:          authd rejected it' \
        && printf '%s\n' "$found" | grep -qF '⚠ PASSWORD WITHOUT A DIALOG'; then
        echo "PASS: the watcher logged the password osascript, pid $pid, gave authd, rejected"
    else
        fail "the watcher's record for pid $pid doesn't name the account, the result or the warning"
    fi
fi
# authd, then authorizationhost, check that password with opendirectoryd: macOS's own checks
# get a line in the log, not a window.
sleep 3
new=$(tail -c "+$((start + 1))" "$log")
printf '%s\n' "$new" | grep -F 'part of macOS, had opendirectoryd check a password' || true
for checker in authd authorizationhost; do
    if printf '%s\n' "$new" | grep -qF "Process name:    \"$checker\""; then
        fail "$checker's own password check got a window: the watcher didn't find it was part of macOS"
    fi
done

exit "$failed"
