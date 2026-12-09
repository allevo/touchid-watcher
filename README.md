# touchid-watcher

Each time macOS shows a Touch ID or password dialog, a keychain dialog asking whether a
program may use one of your items, or an authorization dialog asking for an administrator's
password so that a program can make changes, touchid-watcher opens a window at the top
right of the screen. The window shows which process asked for the dialog and the chain of processes that
started it, up to launchd (PID 1), so you can judge whether to approve.
It only shows evidence: it never approves or denies anything.

It is meant for a Mac where coding agents run as your own macOS user. The dialog alone
can't tell you who asked. The calling program writes the reason text. The name in the
dialog is just the executable's file name. And a command-line tool you built yourself is
usually not signed by anyone.

**The rule: if a dialog appears and no window comes with it, deny it.** A window is
evidence, not proof (see [Known limits](#known-limits)). The one exception is the lock
screen: unlocking with Touch ID is logged but opens no window.

## What it trusts

Any program running as you can edit your files, so the watcher trusts only:

- facts the kernel reports about a process: its parent, owner, executable path, code hash
  and whether its code is part of macOS;
- files that root owns, in folders only root can write: its own binary
  (`/usr/local/bin/touchid-watcher`), its LaunchAgent
  (`/Library/LaunchAgents/local.touchid-watcher.plist`) and the list of builds you approved
  (`/Library/Application Support/touchid-watcher/approved.json`);
- Apple's root certificate, built into macOS, to tell who signed a program outside macOS
  with a Developer ID or Mac App Store certificate. The check never consults trust
  settings you can edit, and it counts only when the signature covers the code hash the
  kernel reports.

It checks this every time it reads the approved list, and checks its own binary at
startup. When a program running as you could change one of these files, it says so in a
window.

There is no settings file. The known agents are built into the binary; to change them,
edit `builtInAgents` in `touchid-watcher.swift` and install again.

## Install

Needs macOS 26 (tested on Darwin 25.6) and Swift (Xcode or the Command Line Tools).

```sh
make test        # tests that need no dialog
make install     # asks for your password: root owns what it installs
make approve FILE=path/to/program   # for each unsigned program you trust, after each build
make e2e         # real dialogs: Touch ID from a program you never approved, a keychain one (click Deny), an authorization one (click Cancel)
```

`make install` builds as you and copies with `sudo`. It installs whatever this checkout
holds at that moment, so read the changes before you install them.

The LaunchAgent starts at login and logs to `~/Library/Logs/touchid-watcher.log`.

- `make status` shows whether it is running.
- `make uninstall` removes it but keeps the approved list and the log.

## Approving programs

Every dialog gets a window. Whether the window also shows the red **NOT AN APPROVED BUILD**
depends on the program that asked:

- **Part of macOS** (sudo, System Settings): no warning. The kernel's platform-binary flag
  says its code is Apple's own.
- **Signed with a Developer ID or Mac App Store certificate** (Chrome, most apps you
  download or buy): no warning, and nothing to approve, through every update. The window
  says who signed it. This tells you who made the program, not that it is safe: see
  [Known limits](#known-limits).
- **Anything else**, such as a tool you build yourself: the warning, until you approve its
  exact build. Neither its file name nor its reason proves anything, and an agent can
  rebuild a tool you build yourself from any code.

To approve a build:

```sh
sudo /usr/local/bin/touchid-watcher approve path/to/program
```

or `make approve FILE=…`, which runs the same command. Approving records the program's
**code hash**: the hash of its code directory, which the kernel checks the process's code
pages against while it runs. For a universal binary it is the hash of the architecture
your Mac runs. At each dialog the watcher asks the kernel for the hash of the code the
asking process runs; the hash stays that of the code running, even if the file is replaced
on disk after launch. A program running as you can't add a hash to the list, since the
list belongs to root.

- **Approve again after every rebuild or update.** Each new build has a new hash, so until
  you approve it, its dialogs show NOT AN APPROVED BUILD. Approving a path again replaces
  its earlier approval.
- **An app keeps running its old code until you restart it.** If an app updated itself on
  disk while running, approving the new version doesn't match the old one still running.
  Restart the app.
- `touchid-watcher approved` lists the approved builds.
- `sudo /usr/local/bin/touchid-watcher remove PATH|HASH` withdraws an approval.

Always run it with `sudo` by its full path. A bare `sudo touchid-watcher` may search your
PATH, and a program could put its own `touchid-watcher` earlier in it to run as root.

Your `sudo` asks for your password in the terminal, so the watcher doesn't see approvals.
If you set up Touch ID for sudo, the approval's own dialog gets a window with its chain.

## Reading the window

An approved build of a command-line tool, started from Terminal:

```
==== 11:21:09  Touch ID / password dialog for pid 55989 ====
Name in dialog:  "example-tool"  (the executable's file name)
Reason:          "store TOKEN for example-app"  (written by the program that asked)
Code hash:       9f3c…  (from the kernel: the code that runs)
Part of macOS:   no  (from the kernel)
Signed by:       no Developer ID or Mac App Store certificate

Approved build: approved 2026-12-03 12:30 as /Users/you/src/example-tool/target/debug/example-tool

Process chain (the program that asked first, then who started it):
  55989  target/debug/example-tool set example-app TOKEN
         executable: /Users/you/src/example-tool/target/debug/example-tool
  70160  -zsh
         executable: /bin/zsh
  70157  login -pfl you /bin/bash -c exec -la zsh /bin/zsh  [root]
         executable: /usr/bin/login
    965  /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal
      1  /sbin/launchd  [root]
```

Chrome filling in a password, with no warning because Google signed it:

```
==== 17:49:36  Touch ID / password dialog for pid 91311 ====
Name in dialog:  "Google Chrome.app"  (the executable's file name)
Reason:          "inserire la tua password su example.com"  (written by the program that asked)
Code hash:       4b6c…  (from the kernel: the code that runs)
Part of macOS:   no  (from the kernel)
Signed by:       Developer ID Application: Google LLC (EQHXZ8M8AV), com.google.Chrome  (Apple-issued certificate, for the code that runs)

Process chain (the program that asked first, then who started it):
  91311  /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --restart
         executable: /private/var/folders/…/com.google.Chrome.code_sign_clone/…/Google Chrome
      1  /sbin/launchd  [root]
```

When Claude Code ran the command, `claude` appears between the program and the login
shell, highlighted in orange:

```
⚠ KNOWN AGENT IN CHAIN: Claude Code, pid 59264
...
  59264  claude  ◀ Claude Code
         executable: /Users/you/.local/share/claude/versions/2.1.334
```

A keychain dialog ("security wants to use your confidential information stored in "Chrome
Safe Storage" in your keychain"), for a command Claude Code ran:

```
==== 10:45:51  Keychain access dialog for pid 71751 ====
Program path:    "/usr/bin/security"  (from securityd; the dialog names the program after it)
Code hash:       efd1…  (from the kernel: the code that runs)
Part of macOS:   yes  (from the kernel)

⚠ KNOWN AGENT IN CHAIN: Claude Code, pid 59264

Process chain (the program that asked first, then who started it):
  71751  security find-generic-password -w -s Chrome Safe Storage
         executable: /usr/bin/security
  71706  /bin/zsh -c …
  59264  claude  ◀ Claude Code
...
```

`security` is part of macOS, so it gets no red warning. Any program can run it, so here the
chain is the evidence. Keychain dialogs get the same verdict as Touch ID dialogs, from the
same facts.

An authorization dialog ("security wants to make changes"), for a command Claude Code ran:

```
==== 11:53:31  Authorization dialog for pid 93061 ====
Program path:    "/usr/bin/security"  (from authd; the dialog names the program after it)
Rights asked:    "system.privilege.admin"  (named by the program that asked)
Code hash:       efd1…  (from the kernel: the code that runs)
Part of macOS:   yes  (from the kernel)

⚠ KNOWN AGENT IN CHAIN: Claude Code, pid 59264

Process chain (the program that asked first, then who started it):
  93061  security authorize -u system.privilege.admin
         executable: /usr/bin/security
  93025  /bin/zsh -c …
  59264  claude  ◀ Claude Code
...
```

`osascript -e 'do shell script "…" with administrator privileges'`, the usual way to get
root from a script, asks the same way, and so do installers, app updaters and privileged
helpers. The rights are names the program chose: `system.privilege.admin` lets it run
anything as root. These dialogs get the same verdict too. SecurityAgent draws them, and when it offers Touch ID it
asks coreauthd for it on its own behalf: that request gets a line in the log, not a window
of its own, since the dialog's window already names who asked.

What each part shows, and who controls it:

| Part | Where it comes from | Can the program fake it? |
|---|---|---|
| Name in dialog | coreauthd: the executable's file name | Yes: a file can have any name |
| Reason | the program that asked | Yes |
| Program path (keychain and authorization dialogs) | securityd or authd: the path of the code that asked | No, but the program chose where it lives and what it is called |
| Rights asked (authorization dialogs) | the program that asked | Yes |
| Code hash | the kernel | No, for the code it runs (but see injection under [Known limits](#known-limits)) |
| Part of macOS | the kernel's platform-binary flag | No |
| Signed by | the signature of the file at `executable:`, counted only if it covers the kernel's code hash | No: Apple issues the certificate. But anyone can buy a Developer ID |
| `executable:` | the kernel (`proc_pidpath`) | No, but any program running as you can replace the file at that path |
| command line | `ps` | Yes: a process can rewrite its own command line |
| `[root]` | the process's owner, shown when it isn't you | No |

The executable path is shown on its own line whenever the command line doesn't start with
it. Some apps run from a copy of themselves: Chrome runs from a clone under
`/private/var/folders/…/com.google.Chrome.code_sign_clone/`, not from `/Applications`. The
code hash is what identifies the build. A program running as you can write that folder,
but it can't make a file there that is signed by Google and matches different code.

Highlights:

- **⚠ NOT AN APPROVED BUILD** (red): the program that asked is not part of macOS, not
  signed with a Developer ID or Mac App Store certificate, and not running a build you
  approved. It also appears when the kernel no longer considers the program's code valid
  or couldn't report on it, and when `Signed by` is `unknown`: for example, when the file
  at the program's path is no longer the code that runs.
- **⚠ TOUCH ID FOR ANOTHER PROGRAM** (red): SecurityAgent asked for Touch ID while no
  authorization dialog the watcher saw was on screen, so it can't say which program the
  dialog is for. Deny or cancel it, unless another window names who asked.
- **⚠ KNOWN AGENT IN CHAIN** (orange): a process in the chain runs a known agent's
  executable (Claude Code: anything under `~/.local/share/claude/versions/`). It shows that
  an agent is in the chain. The absence of the highlight doesn't prove that none is: an
  agent run from another place, or through `node`, isn't recognized.

### Dialogs a program draws itself

Some programs draw the Touch ID dialog themselves and only ask macOS to run the sensor:
System Settings does, and so does the lock screen. For these, macOS never sees what the
dialog says. The window shows the texts the program sent with its request, which it may or
may not display:

```
==== 14:50:31  Touch ID / password dialog for pid 4811 ====
Drawn by:        the program itself, so what the dialog says is up to it
Texts sent:      1021 = "Elementi login"
                 1029 = "Usa Touch ID per modificare le impostazioni del sistema."
Code hash:       …  (from the kernel: the code that runs)
Part of macOS:   yes  (from the kernel)
```

When such a program would get NOT AN APPROVED BUILD, a red **⚠ OWN DIALOG FROM A PROGRAM
OUTSIDE MACOS** adds that whatever the dialog shows, the program wrote it.

The lock screen is recognized by kernel facts only: the program is
`/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow` and its code is
valid and part of macOS. It gets a record in the log but no window.

Notes at the end of the chain point out evidence that may be broken:

- *parent is launchd*: whoever started the program has exited or detached it, so the
  chain can't show who.
- *pid probably reused*: a parent started after its child.
- *pid has exited*: the chain stops at that process.

A dialog's window closes by itself when the dialog closes: once you approve, deny or
cancel it, or the program that asked withdraws it. The log file records when. Warnings stay
until you close them, and so does the window of a dialog the program draws itself, since
the watcher doesn't follow when that one closes. Press Esc or click the close button to
close a window sooner. A window never takes focus from the dialog. At most 8 windows stay
open; the oldest closes first. Every report also goes to the log file.

## When it stops understanding macOS

The watcher reads coreauthd's, securityd's and authd's log messages, which Apple doesn't
document. It says so in a window when they stop making sense:

- **Unknown message format.** Each log entry carries its format string. A format the
  watcher doesn't know is reported once per format.
- **Unreadable dialog line.** A `showing UI`, `displaying keychain prompt` or
  `running mechanism` line the watcher can't read gets a window every time, telling you to
  deny.
- **An authorization dialog for a request the watcher didn't see.** authd names the
  process that asked in a line of its own, before the dialog. When that line is missing or
  unreadable, the dialog gets a window telling you to deny or cancel it.
- **A dialog from securityd that isn't a keychain prompt it knows.** securityd logs each
  dialog it has SecurityAgent show. One that no keychain prompt explains, such as a request
  to unlock a keychain, gets a window: the watcher can't tell which process asked, so deny
  or cancel the dialog unless another window names who asked.
- **Request with a text, but no dialog.** If coreauthd receives a request with a reason or
  other text and logs no dialog within 3 s, a window says: if a dialog is on screen, deny
  it.
- **`log stream` stopped.** A red **NOT WATCHING** window appears. The watcher retries
  every 10 s, and a window says when it is watching again and which time span it missed.

After each macOS update, run `make e2e`.

## How it works

It runs:

```
log stream --style ndjson --level info --predicate '(process == "coreauthd" AND subsystem == "com.apple.LocalAuthentication" AND (eventMessage BEGINSWITH "showing UI:" OR eventMessage BEGINSWITH "evaluateACL:" OR eventMessage BEGINSWITH "evaluatePolicy:" OR eventMessage BEGINSWITH "Determined name" OR eventMessage BEGINSWITH "RemoteUI completed rid:")) OR (process == "securityd" AND subsystem == "com.apple.securityd" AND (eventMessage BEGINSWITH "displaying keychain prompt for " OR eventMessage BEGINSWITH "new SecurityAgentXPCQuery(" OR (eventMessage BEGINSWITH "SecurityAgentXPCQuery(" AND eventMessage ENDSWITH ") dying"))) OR (process == "authd" AND subsystem == "com.apple.Authorization" AND (eventMessage BEGINSWITH "Process " OR (eventMessage BEGINSWITH "engine " AND eventMessage CONTAINS ": running mechanism ") OR eventMessage BEGINSWITH "Succeeded authorizing right " OR eventMessage BEGINSWITH "Failed to authorize right " OR eventMessage BEGINSWITH "Evaluate cancelled or failed "))'
```

`--level info` is for authd, which names the process that asked only at the info level.
macOS streams those messages but doesn't keep them on disk.

coreauthd shows a dialog in one of two ways, and the watcher follows both.

**coreauthd draws the dialog** (`uiDelegate:0`): Chrome, command-line tools, most
programs. For one prompt, coreauthd logs, in this order:

1. `evaluateACL:… options:{ 1096 = 1; 2 = "store TOKEN for app"; } … on ContextProxy[55989:…] rid:102172`.
   Option `2` is the reason text; option `1000 = 1` marks checks that never show a dialog.
2. `Determined name example-tool and bundle ID (null) for pid 55989`, the name the dialog shows.
3. `showing UI: <LACRemoteUIParams ID:102172-95498-0, … pid: 55989, …>`. This is the
   trigger: it appears only when a dialog is on screen. Its ID starts with the request's
   `rid`, which ties the dialog to its reason text.
4. `RemoteUI completed rid: 102172`: the dialog has closed, whether you approved, denied or
   cancelled it or the program withdrew it. The window for that `rid` closes.

**The program draws the dialog itself** (`uiDelegate:1`): System Settings, the lock screen.
coreauthd logs the request and runs the sensor, but never logs `showing UI`. An
interactive request (without `1000 = 1`) with `uiDelegate:1` is itself the trigger:

```
evaluatePolicy:1008 options:{ 1029 = "Usa Touch\U00a0ID per…"; 1043 = 1; 1021 = "Elementi login"; 1023 = 3; }, uiDelegate:1 on ContextProxy[4811:…] rid:105076
```

The lock screen's requests come from a second coreauthd, which runs as root; the log
predicate matches both.

**securityd has SecurityAgent ask about a keychain item**: a program reads an item in a
keychain kept in a file, such as the login keychain, and the item's access list doesn't
name it. securityd, which runs as root, logs on the thread that handles the request:

1. `displaying keychain prompt for /usr/bin/security(63264); ACL: <AclValidationContext(…)…>`.
   This is the trigger. The pid is the process that sent securityd the request, as the
   kernel identifies it. The path and the access list can hold any text, so the watcher
   takes the pid only when `(pid); ACL: ` occurs once in the line. Otherwise it opens a
   window telling you to deny.
2. `new SecurityAgentXPCQuery(0x…)`: securityd contacts SecurityAgent, which draws the
   dialog. securityd logs this for every dialog it has SecurityAgent show. One without a
   keychain prompt on the same thread just before it gets its own window (see
   [When it stops understanding macOS](#when-it-stops-understanding-macos)).
3. `SecurityAgentXPCQuery(0x…) dying`: the dialog has closed. When it comes on the same
   thread, with the same address, as the query that showed a keychain prompt, that
   prompt's window closes. The thread waits for the answer, so it handles no other request
   meanwhile.

The dialog stays open until you answer it, even after the program exits. Apple's logging
profile for `com.apple.securityd`, on the sealed system volume
(`/System/Library/Preferences/Logging/Subsystems/com.apple.securityd.plist`), makes its
messages public, so the path isn't redacted.

**authd has SecurityAgent ask for an administrator's password**: a program asks for rights
with Authorization Services (`AuthorizationCopyRights`), and the rule for one of them needs
you to authenticate. authd, which runs as root, numbers each request's evaluation (its
`engine`) and logs:

1. `Process /usr/bin/security (PID 89715) evaluates 1 rights with flags 00000003 (engine 2585244, token …): ("system.privilege.admin")`,
   at the info level. The pid is the process that sent the request, as the kernel
   identifies it to authd. The path and the rights can hold any text, so the watcher takes
   the pid and engine only when the part between them occurs once in the line.
2. `engine 2585244: running mechanism builtin:authenticate (1 of 3)`. This is the trigger: a
   mechanism not marked `,privileged` runs in SecurityAgent, which shows the dialog.
   Privileged ones run as root in authorizationhost and show nothing, such as the lock
   screen's password check.
3. `Evaluate cancelled or failed -60006 (engine 2585244)`, or `Succeeded authorizing right …`
   or `Failed to authorize right …`, both ending with `(engine 2585244)`: the dialog has
   closed, and its window closes.

When SecurityAgent offers Touch ID, it asks coreauthd for it in a request of its own
(`uiDelegate:1`, from SecurityAgent's pid). The watcher recognizes SecurityAgent by kernel
facts only: the program is
`/System/Library/Frameworks/Security.framework/Versions/A/MachServices/SecurityAgent.bundle/Contents/MacOS/SecurityAgent`
and its code is valid and part of macOS. If an authorization dialog is on screen, or closed
in the 3 s before (messages from different processes can arrive out of order), the request
gets a line in the log, not a window. Otherwise it gets a window with **⚠ TOUCH ID FOR
ANOTHER PROGRAM**.

The program that asked is still waiting while the dialog is open. So at the trigger, the
watcher reads the chain:

- parent, owner and start time come from the kernel (`sysctl`);
- the executable path comes from `proc_pidpath`;
- the code hash, validity and platform flag of the program that asked come from the
  kernel (`csops`);
- for a program outside macOS, the watcher reads the signature of the file at its
  executable path. It verifies the signature over the code directory and checks it against
  two requirements: Developer ID (`anchor apple generic` and Apple's Developer ID marks on
  the certificates) and Mac App Store. It counts only if the file's code hash equals the
  kernel's. The file's pages aren't hashed again, because the kernel checks the running
  pages against that code directory. Free Apple Development certificates match neither
  requirement;
- command lines come from one `ps -ww` call. `ps` is setuid root, so it can also read the
  arguments of root's processes.

`ContextProxy` lines can also carry the PID of `ctkd`, which performs Secure Enclave
operations for the caller. The watcher takes the caller from `showing UI`, never from
`ContextProxy`.

## Tests

- `make test` runs tests that need no dialog:
  - the parser on recorded macOS 26 logs, with names replaced:
    `tests/fixtures/coreauthd-macos26.ndjson` has five real dialogs from a command-line
    tool guarding a Secure Enclave key, plus test runs and background checks that showed
    none; `tests/fixtures/coreauthd-own-dialogs.ndjson` has two lock-screen unlocks,
    System Settings' Login Items and a Chrome dialog;
    `tests/fixtures/securityd-keychain-prompts.ndjson` has five keychain dialogs from
    `security`, each with its SecurityAgent query and the end of that query when you
    denied it; `tests/fixtures/coreauthd-closed-dialogs.ndjson` has two Touch ID dialogs
    that closed, one cancelled by the user and one withdrawn by the program;
    `tests/fixtures/authd-authorization-dialogs.ndjson` has two authorization dialogs from
    `security`, recorded with `--level info`, each cancelled, where SecurityAgent didn't
    offer Touch ID;
  - made-up edge cases (bare and escaped reasons, forged text inside reasons and names,
    unknown formats, requests without a dialog, keychain prompts whose path or access list
    imitates the pid, SecurityAgent queries that no keychain prompt explains, ends of
    dialogs that belong to another dialog or to none, authorization requests whose path or
    rights imitate the pid and engine, rights whose names imitate the engine, dialogs for
    requests the watcher didn't see, SecurityAgent's Touch ID with an authorization dialog
    on screen, just closed, or none);
  - the log predicate: it selects authd's lines, and coreauthd's requests but not the
    results that `--level info` adds;
  - chain walking on fake process tables (exited parent, loop, reused PID, launchd
    parent), and the highlights;
  - the approved list: the ownership checks on the file and every folder above it, and
    saving and reading it back;
  - escaping of hostile text;
  - signatures: a file's signature counts only when it covers the kernel's code hash and
    the code is valid; signed programs get no warning and say who signed them;
  - live: the test's own chain up to launchd, the kernel's code hash of the running test
    equal to the hash computed from its file, launchd reported as part of macOS, the test
    (signed by the linker only) without an Apple-issued certificate, and, if Chrome is
    installed, Chrome's file signed with Google's Developer ID.
- `make e2e` builds `touchid-watcher-e2e`, a program you never approved that asks the way
  a command-line tool guarding a Secure Enclave key does (`evaluateAccessControl`,
  `.useKeyKeyExchange`). It raises a real dialog that closes by itself after 20 s, then
  checks that the installed watcher logged it with NOT AN APPROVED BUILD, and saw it close.
  Touching the sensor or cancelling is harmless. Then `e2e/keychain.sh` creates a throwaway keychain,
  kept out of your search list and deleted at the end, holding an item that trusts no
  program, and has `/usr/bin/security` read it. Click Deny in the keychain dialog. It checks
  that the watcher logged a keychain dialog for that pid and, once you answered, saw it
  close. Last, `e2e/authorization.sh` has `/usr/bin/security` ask authd for
  `system.privilege.admin`. Click Cancel; approving is harmless too, since `security`
  discards the right. It checks that the watcher logged an authorization dialog for that
  pid with that right, that SecurityAgent's Touch ID, if offered, got no window of its own,
  and that the dialog's window closed. To check a watcher started with `make run`, set
  `WATCHER_LOG` to the file its output goes to.
- `make demo` shows a sample window for your shell's own chain, with no dialog.
- `touchid-watcher --replay FILE` reads recorded ndjson, for example from
  `log show --style ndjson --start '2026-12-03 11:00' --end '2026-12-03 11:30' --predicate '…'`
  with the predicate above. It doesn't look up processes, since their PIDs may belong to
  other programs by now. `log show` has no info-level messages from authd, so a replayed
  authorization dialog can't name the process that asked; record with `log stream --level
  info` for that.

## Known limits

- **macOS can change the log at any time.** The messages are undocumented; this was
  verified on macOS 26 (Darwin 25.6). The watcher reports what it doesn't recognize (see
  above), but a change it can't see is possible. Run `make e2e` after updates.
- **The watcher runs as you, to draw on your screen.** Any program running as you can stop
  it (`kill`, `launchctl bootout`), close its windows, write fake lines into its log file,
  or open a lookalike window. Root owning its files stops a program from changing the watcher, not from
  imitating it. Hence the rule: no window, deny.
- **Code can be injected into an approved build without the hardened runtime.** A program
  running as you can make such a build run its code, for example with
  `DYLD_INSERT_LIBRARIES`, or by attaching like a debugger. The code hash still matches,
  so the build could show a truthful-looking reason and do something else. Signing your
  own tools with the hardened runtime (`codesign -s - -o runtime` after the build) closes
  this. Notarized apps must already use it.
- **A signature says who made a program, not that it is safe.** Anyone can buy a Developer
  ID, so no warning is not a verdict. An agent can download any signed program, or run a
  signed one that executes code of its choosing (python.org's Python, an Electron app in
  Node mode, an app without the hardened runtime), and its dialog shows no red. The
  `Signed by` line and the chain are the evidence.
- **Revoked certificates still count.** Checking for revocation would need the network at
  every dialog.
- **Programs under Rosetta.** For a universal binary, the watcher reads the signature of
  your Mac's own architecture. If the program runs its Intel code under Rosetta, the hashes
  differ, so it shows `Signed by: unknown` and the red warning.
- **An approved build can be run by anyone.** Approval says the code is the one you
  trust, not that you started it: an agent can run an approved program. That's what the
  chain is for.
- **Installing is a moment of trust.** `make install` copies whatever this checkout holds,
  and an agent could have edited it. The same goes for every build you approve.
- **Detached processes hide their starter.** When a parent exits, launchd becomes the
  child's parent. A program started with `nohup … &`, `launchctl submit` or `open` shows a
  chain that stops at launchd. The window adds a note when that happens.
- **A program can have another program run a command for it.** For example, it could
  tell Terminal through AppleScript to run a command (`do script`), or type into your
  terminal. The chain then looks like one you started. Whether macOS's Automation
  permission blocks this from inside Terminal hasn't been checked.
- **It sees the dialogs that go through coreauthd, from any program** (sudo with Touch ID,
  password managers, System Settings), **securityd's keychain access prompts and authd's
  authorization dialogs**. It knows two ways coreauthd shows them (see
  [How it works](#how-it-works)). The second was found when a System Settings dialog got no
  window, so there may be others. Other dialogs securityd has SecurityAgent show, such as
  unlocking a keychain, get a window that can't say who asked. Dialogs that use none of
  them aren't seen, such as sudo asking for your password in a terminal. An authorization
  dialog with Touch ID was seen in macOS's own log only, never through the watcher: it
  offered Touch ID for an app, not for `security`.
- **A program that draws its own dialog decides what it says.** The watcher shows the texts
  it sent and whether it is part of macOS, not what is on screen.
- **The chain is read in steps.** A process exiting, and its PID being reused, between
  those steps could mix two processes. Reused PIDs are detected by start time, but only
  for parent and child.
- **The log file is never rotated.** It grows by about 1 KB per dialog.

## Files

- `touchid-watcher.swift`: the whole tool, including the `approve`, `remove` and
  `approved` commands.
- `tests/`: tests and the recorded logs.
- `e2e/`: the unapproved test program and the end-to-end scripts.
- `launchd.plist.in`: the LaunchAgent template that `make install` fills in.
