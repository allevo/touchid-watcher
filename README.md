# touchid-watcher

touchid-watcher shows which process asked macOS for a Touch ID, password or keychain
prompt.

The name and the reason in the prompt come from the program that asks, so they can say
anything. If a coding agent runs under your macOS user, the prompt doesn't tell you
whether the agent made the request. For each prompt, touchid-watcher opens a window in the
top right corner of the screen with the process that asked and its parent processes, up
to launchd. A parent that has exited, for example after `nohup my-tool &`, still appears
in red, marked `(exited)`, under a PARENT EXITED warning, if the watcher saw it run.

If a prompt appears and no window opens, deny the prompt. Unlocking the screen with Touch
ID is the one case that never opens a window.

## Install

You need macOS 26 (tested on Darwin 25.6), Swift from Xcode or the Command Line Tools, and
an administrator password.

```sh
make test      # unit tests, no prompts
make install   # builds, then copies the files with sudo
make e2e       # opens four real prompts; deny or cancel them
```

The watcher starts at login and writes to `~/Library/Logs/touchid-watcher.log`. Run
`make e2e` again after each macOS update.

The window shows a red warning for programs you haven't approved. Programs that are part
of macOS, come from the Mac App Store or are signed with a Developer ID never get it. For
other programs, like a tool you compile yourself, approve each build:

```sh
make approve FILE=path/to/program
```

Each rebuild needs a new approval.

The window also shows a red warning when the chain can't show who started a program that
isn't part of macOS or signed with a Developer ID or Mac App Store certificate: launchd
started it, or one of its parents exited before the watcher saw it run. Approving the
build doesn't remove this warning.

`make status` shows if the watcher is running. `make uninstall` removes it and keeps the
log and the list of approved builds.

## Limits

- The watcher reads log messages that Apple doesn't document, and a macOS update can
  change them.
  Example: after an update, a Touch ID prompt opens with no window.
- Any program running as your user can kill the watcher or open a fake window that looks
  like its own.
  Example: an agent runs `pkill touchid-watcher` and then asks for Touch ID.
- The watcher only sees Touch ID, keychain and administrator password prompts from macOS.
  Example: `sudo` asking for your password in the terminal gets no window.
- Programs signed with a Developer ID never get the red warning, and anyone can buy a
  Developer ID.
  Example: an agent runs its own script with the signed Python from python.org.
- The watcher doesn't check if a certificate was revoked.
  Example: a Developer ID that Apple revoked still appears in `Signed by`.
- Approving a build doesn't limit who can run it.
  Example: an agent runs your approved `my-tool` and gets no red warning.
- Without the hardened runtime, other code can be loaded into an approved build.
  Example: `DYLD_INSERT_LIBRARIES=evil.dylib ./my-tool` runs with the approved hash.
- `make install` installs the code in this folder as it is when you run it.
  Example: if an agent edited `touchid-watcher.swift`, you install the edited version.
- The watcher shows a parent that exited only if it saw that parent run.
  Example: `nohup my-tool &` run before the watcher started or restarted shows a chain that
  stops at launchd.
- The chain can't show who asked launchd to start a program.
  Example: an agent runs `open MyApp.app`, and launchd is the only parent shown.
- When the chain can't show who started a program that is part of macOS or signed, the
  window shows only a note.
  Example: an agent runs `open` on an app signed with a Developer ID, and the window shows
  no warning.
- A program can ask another program to run a command for it.
  Example: an agent uses AppleScript to make Terminal run a command, and the chain looks
  like you typed it.
- The orange agent highlight only recognizes Claude Code installed in
  `~/.local/share/claude/versions/`.
  Example: an agent started with `node` is not highlighted.
- Some programs draw their own Touch ID prompt, and the watcher can't see what it says.
  Example: for System Settings, the window shows the texts sent to macOS, which may differ
  from the ones on screen.
- Universal programs running under Rosetta get the red warning even when they are signed.
  Example: a signed app opened with "Open using Rosetta" shows `Signed by: unknown`.
- The chain is read one process at a time, so it can be wrong if a process exits during
  the read.
  Example: a parent exits and another program reuses its PID.
- The log file is never rotated.
  Example: it grows by about 1 KB per prompt.
