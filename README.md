# touchid-watcher

touchid-watcher shows which process asked macOS for a Touch ID, password or keychain
prompt, and which process had macOS check your password without one.

The name and the reason in the prompt come from the program that asks, so they can say
anything. If a coding agent runs under your macOS user, the prompt doesn't tell you
whether the agent made the request. For each prompt, touchid-watcher opens a window in the
top right corner of the screen with the process that asked and its parent processes, up
to launchd. A parent that has exited, for example after `nohup my-tool &`, still appears
in red, marked `(exited)`, under a PARENT EXITED warning, if the watcher saw it run.

If a prompt appears and no window opens, deny the prompt. Unlocking the screen with Touch
ID is the one case that never opens a window.

A password can also reach macOS without a macOS dialog, and each way opens a window too:

- `sudo` asks for it in the terminal. The window opens with the prompt and closes when
  sudo checks the password or exits.
- A program reads it itself, in a terminal or a window of its own, and has macOS check it.
  Example: `dscl . -authonly user password`, or `su`.
- A program gives it to macOS with its request for administrator rights. Example:
  `do shell script … user name … password … with administrator privileges` in AppleScript.
  This window always has a red PASSWORD WITHOUT A DIALOG warning: the program knew the
  password.

macOS's own programs check your password too, unasked, several times a day, such as
`appleaccountd` and `cdpd` for your Apple Account and iCloud Keychain. Their checks get a
line in the log and no window.

## Install

You need macOS 26 (tested on Darwin 25.6), Swift from Xcode or the Command Line Tools, and
an administrator password.

```sh
make test      # unit tests, no prompts
make install   # builds, then copies the files with sudo
make e2e       # opens four real prompts; deny or cancel them. Then checks a wrong
               # password for the nobody account three ways, with no prompt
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

- The watcher sees a password a program reads itself only when the program has macOS
  check it.
  Example: a fake dialog that sends your password elsewhere gets no window.
- The watcher sees sudo's prompt through a line that `pam_smartcard` logs before it. With a
  smart card paired, or without `pam_smartcard` in `/etc/pam.d/sudo`, sudo gets a window
  only once it checks the password typed. Other terminal prompts, such as `su` or `ssh`,
  always work this way.
- Unlocking a keychain with a password a program gives gets no window: macOS doesn't log
  which program did it.
  Example: `security unlock-keychain -p password`.
- Programs signed with a Developer ID never get the red warning, even if Apple revoked the
  certificate, and anyone can buy a Developer ID.
  Example: an agent runs its own script with the signed Python from python.org.
- The chain shows who started a program, not who asked it to.
  Example: an agent uses AppleScript to make Terminal run a command, and the chain looks
  like you typed it.
