LABEL   := local.touchid-watcher
DATA    := /Library/Application Support/touchid-watcher
# Next to the approved list, as installedPath in touchid-watcher.swift says, and not in
# /usr/local/bin, which belongs to you on a Mac where Homebrew for Intel was installed.
BIN     := $(DATA)/touchid-watcher
PLIST   := /Library/LaunchAgents/$(LABEL).plist
LOG     := $(HOME)/Library/Logs/touchid-watcher.log
DOMAIN   = gui/$(shell id -u)

.PHONY: build test e2e demo run install approve remove approved uninstall status clean

build: build/touchid-watcher

build/touchid-watcher: touchid-watcher.swift
	@mkdir -p build
	swiftc -O -parse-as-library touchid-watcher.swift -o $@

build/tests: touchid-watcher.swift tests/tests.swift
	@mkdir -p build
	swiftc -parse-as-library -D TESTING touchid-watcher.swift tests/tests.swift -o $@

build/e2e/touchid-watcher-e2e: e2e/unapproved-program.swift
	@mkdir -p build/e2e
	swiftc -O e2e/unapproved-program.swift -o $@

# Tests that need no dialog.
test: build/tests
	build/tests

# Raises a real Touch ID dialog from a program you never approved and checks that the
# installed watcher flagged it, then the same from a copy detached with nohup and checks
# that its chain goes on past launchd, then a keychain dialog (click Deny) and an
# authorization dialog (click Cancel) and checks that they were logged, then sudo, dscl and
# osascript checking a wrong password for nobody with no dialog. Set WATCHER_LOG to check a
# watcher that writes elsewhere, E2E_TIMEOUT to close the Touch ID dialog sooner or later
# than after 20 s.
e2e: build/e2e/touchid-watcher-e2e
	sh e2e/run.sh build/e2e/touchid-watcher-e2e "$(or $(WATCHER_LOG),$(LOG))" $(or $(E2E_TIMEOUT),20)
	sh e2e/detached.sh build/e2e/touchid-watcher-e2e "$(or $(WATCHER_LOG),$(LOG))" 10
	sh e2e/keychain.sh "$(or $(WATCHER_LOG),$(LOG))"
	sh e2e/authorization.sh "$(or $(WATCHER_LOG),$(LOG))"
	sh e2e/password.sh "$(or $(WATCHER_LOG),$(LOG))"

# A sample window for this shell's own chain, without any dialog.
demo: build/touchid-watcher
	build/touchid-watcher --demo

# The watcher in this terminal, for trying changes without installing them.
run: build/touchid-watcher
	build/touchid-watcher

# Builds as you, then copies with sudo: root owns the LaunchAgent and the folder of the
# approved list, which holds the binary too. What gets installed is whatever this checkout
# holds now.
install: build/touchid-watcher
	@mkdir -p build "$(dir $(LOG))"
	sed -e 's|@LABEL@|$(LABEL)|' -e 's|@BIN@|$(BIN)|' -e 's|@LOG@|$(LOG)|' launchd.plist.in > build/$(LABEL).plist
	-launchctl bootout $(DOMAIN)/$(LABEL) 2>/dev/null
	sudo install -d -o root -g wheel -m 755 "$(DATA)"
	sudo install -o root -g wheel -m 755 build/touchid-watcher "$(BIN)"
	sudo install -o root -g wheel -m 644 build/$(LABEL).plist $(PLIST)
	launchctl bootstrap $(DOMAIN) $(PLIST) || { sleep 2; launchctl bootstrap $(DOMAIN) $(PLIST); } \
		|| sudo launchctl bootstrap $(DOMAIN) $(PLIST)
	@echo "installed; it logs to $(LOG)"
	@echo "approve each unsigned program you trust with: make approve FILE=path/to/program"

# Approves the build at FILE: run it again after the program is rebuilt or updated.
approve:
	@test -n "$(FILE)" || { echo "usage: make approve FILE=path/to/program" >&2; exit 2; }
	sudo "$(BIN)" approve "$(FILE)"

# Withdraws the approval of the build at FILE, or of the build with the code hash FILE.
remove:
	@test -n "$(FILE)" || { echo "usage: make remove FILE=path/to/program" >&2; exit 2; }
	sudo "$(BIN)" remove "$(FILE)"

approved:
	@"$(BIN)" approved

uninstall:
	-launchctl bootout $(DOMAIN)/$(LABEL)
	sudo rm -f $(PLIST) "$(BIN)"
	@echo "removed; kept $(DATA)/approved.json and $(LOG)"

status:
	@launchctl print $(DOMAIN)/$(LABEL) | grep -E '^\s*(state|pid|last exit code) =' || echo "not loaded"
	@"$(BIN)" --version 2>/dev/null || echo "not installed"

clean:
	rm -rf build
