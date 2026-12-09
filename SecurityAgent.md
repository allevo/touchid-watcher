# SecurityAgent gap — future prompt

Extend touchid-watcher so it also opens a window for SecurityAgent keychain
"allow access" prompts (the legacy keychain ACL dialog, e.g. "Chrome Safe
Storage"). These go through securityd/SecurityAgent, not coreauthd, so the
watcher is currently blind to them.

Prompt to give me:

> The watcher only sees coreauthd Touch ID / password dialogs. Add coverage for
> the SecurityAgent keychain "allow access" prompt (legacy keychain ACL, e.g.
> Chrome Safe Storage). Find the unified-log signature that marks that dialog
> being shown and the requesting pid, then open a window for it reusing the
> existing walkChain / dialogReport machinery. Keep the trust verdict generic
> and anchored only in kernel facts and root-owned files — no item names, no
> reason formats, no per-app special cases.
