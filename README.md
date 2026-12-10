# touchid-watcher

touchid-watcher shows which process asked macOS for a Touch ID, password or keychain
prompt, or had macOS check a password.

The name and the reason in the prompt come from the program that asks, so they can say
anything. If a coding agent runs under your macOS user, the prompt doesn't tell you
whether the agent made the request. For each prompt, touchid-watcher opens a window in the
top right corner of the screen with the process that asked and its parent processes, up
to launchd. A parent that has exited, for example after `nohup my-tool &`, still appears
in red, marked `(exited)`, under a PARENT EXITED warning, if the watcher saw it run.

![The window for a Touch ID prompt raised by a program that Claude Code started](docs/screenshot.png)

The window above is for a Touch ID prompt from a program built locally and never approved.
Claude Code started it through a shell that then exited, so the window shows all three
warnings.

If a prompt appears and no window opens, deny the prompt. Unlocking the screen with Touch
ID is the one case that never opens a window.

## Passwords without a prompt

A password can also reach macOS without a prompt. Each of these ways opens a window too:

- `sudo` asks for it in the terminal. The window opens with the prompt and closes when
  sudo checks the password or exits.
- A program reads it itself, in a terminal or a window of its own, and has macOS check it.
  Example: `su`, or `dscl . -authonly user password`.
- A program gives it to macOS with its request for administrator rights. The window
  always has a red PASSWORD WITHOUT A DIALOG warning: the program knew the password.
  Example: `do shell script` in AppleScript, with a `user name` and a `password`.

## Install

You need macOS 26 (tested on Darwin 25.6), Swift from Xcode or the Command Line Tools, and
an administrator password.

```sh
git clone --branch v1.0.0 https://github.com/allevo/touchid-watcher.git
cd touchid-watcher
make test      # unit tests, no prompts
make install   # builds, then copies the files with sudo
make e2e       # opens four real prompts; deny or cancel them
```

After the prompts, `make e2e` checks a wrong password for the `nobody` account three ways,
with no prompt to answer.

The watcher starts at login and writes to `~/Library/Logs/touchid-watcher.log`. Run
`make e2e` again after each macOS update. Root owns the watcher and its folder,
`/Library/Application Support/touchid-watcher`, so a program running as you can't replace
it.

To update, check out the tag of the new release and install again:

```sh
git fetch --tags
git checkout v1.0.0   # the new release's tag
make install
```

`make status` shows if the watcher is running and which version is installed.
`make uninstall` removes it and keeps the log and the list of approved builds.

## Approve a build

The window shows a red NOT AN APPROVED BUILD warning when the program that asked isn't
part of macOS, doesn't come from the Mac App Store and isn't signed with a Developer ID.
A tool you compile yourself gets it. To approve one build:

```sh
make approve FILE=path/to/program  # uses sudo
make approved                      # lists the approved builds
make remove FILE=path/to/program   # uses sudo; withdraws an approval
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

- Terminal prompts other than sudo's get a window only after you type the password. sudo's
  prompt works this way too when a smart card is paired, or when `/etc/pam.d/sudo` doesn't
  list `pam_smartcard`.
  Example: an agent runs `su`, and no window opens until you type a password.
- A program that unlocks a keychain with a password it already knows gets no window:
  macOS doesn't log which program did it.
  Example: an agent runs `security unlock-keychain -p password`.
- Programs signed with a Developer ID never get the red warning, even if Apple revoked the
  certificate, and anyone can buy a Developer ID.
  Example: an agent runs its own script with the signed Python from python.org.
- The chain shows who started a program, not who asked it to.
  Example: an agent uses AppleScript to make Terminal run a command, and the chain looks
  like you typed it.
