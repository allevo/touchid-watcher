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

`make status` shows if the watcher is running. `make uninstall` removes it and keeps the
log and the list of approved builds.

## Approve a build

The window shows a red NOT AN APPROVED BUILD warning when the program that asked isn't
part of macOS, doesn't come from the Mac App Store and isn't signed with a Developer ID.
A tool you compile yourself gets it. To approve one build:

```sh
make approve FILE=path/to/program                          # uses sudo
make approved                                              # lists the approved builds
sudo /usr/local/bin/touchid-watcher remove path/to/program # withdraws an approval
```

An approval records the code hash of the file, not its path, so each rebuild needs a new
approval. Approving a new build replaces the approval of the old build at the same path.
Root owns the list, `/Library/Application Support/touchid-watcher/approved.json`, so a
program running as you can't approve itself.

Sign the build with the hardened runtime. Without the hardened
runtime, a program running as you can run its own code inside your approved build with
`DYLD_INSERT_LIBRARIES`, and that code's prompts get no red warning:

```sh
codesign --force --sign - --options runtime path/to/program
```

Approving doesn't remove the red warning for a chain that can't show who started the
program.

## Limits

- The watcher only sees Touch ID, keychain and administrator password prompts from macOS.
  Example: `sudo` asking for your password in the terminal gets no window.
- Programs signed with a Developer ID never get the red warning, even if Apple revoked the
  certificate, and anyone can buy a Developer ID.
  Example: an agent runs its own script with the signed Python from python.org.
- The chain shows who started a program, not who asked it to.
  Example: an agent uses AppleScript to make Terminal run a command, and the chain looks
  like you typed it.
