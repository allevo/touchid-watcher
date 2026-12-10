// Tests that need no real dialog. Built together with the tool's source:
//   swiftc -parse-as-library -D TESTING touchid-watcher.swift tests/tests.swift

import Foundation

var failures = 0
var currentTest = ""

func check(_ condition: Bool, _ message: @autoclosure () -> String = "", line: Int = #line) {
    if !condition {
        failures += 1
        print("    line \(line): \(message())")
    }
}

func checkEqual<T: Equatable>(_ actual: T, _ expected: T, line: Int = #line) {
    check(actual == expected, "got \(actual)\n      expected \(expected)", line: line)
}

func test(_ name: String, _ body: () throws -> Void) {
    currentTest = name
    let before = failures
    do { try body() } catch {
        failures += 1
        print("    threw \(error)")
    }
    print(failures == before ? "ok    \(name)" : "FAIL  \(name)")
}

let fixtures = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("fixtures")

/// A log entry as coreauthd writes it, with the format string that matches its message.
func event(_ message: String, at timestamp: String = "2026-12-03 11:21:09.000000+0100", format: String?? = nil,
           thread: UInt64? = nil, pid: Int32? = nil) -> LogEvent {
    let guessed = knownFormats.first { known in
        let head = known.prefix { $0 != "%" && $0 != " " && $0 != ":" }
        return message.hasPrefix(head)
    }
    return LogEvent(timestamp: timestamp, format: format ?? guessed, message: message, thread: thread, pid: pid)
}

/// securityd's line for a keychain "allow access" prompt, with a shortened ACL.
func keychainPrompt(_ path: String, pid: Int32, acl: String = "<AclValidationContext(action:24)SUBJECT[<KeychainPromptAclSubject(flags: 0x0, desc:item)>]>") -> String {
    "displaying keychain prompt for \(path)(\(pid)); ACL: \(acl)"
}

let agentQuery = "new SecurityAgentXPCQuery(0x16ba9a3a0)"
let agentQueryEnd = "SecurityAgentXPCQuery(0x16ba9a3a0) dying"

/// authd's info line for a request for rights, as macOS 26 logs it.
func authorizationRequest(_ path: String, pid: Int32, engine: UInt64, rights: String = "(\n    \"system.privilege.admin\"\n)") -> String {
    "Process \(path) (PID \(pid)) evaluates 1 rights with flags 00000003 (engine \(engine), token 2579827): \(rights)"
}

func mechanism(_ name: String, engine: UInt64) -> String { "engine \(engine): running mechanism \(name) (1 of 3)" }

func authorizationFailed(_ right: String, engine: UInt64) -> String {
    "Failed to authorize right '\(right)' by client '/usr/bin/security' [7] for authorization created by '/usr/bin/security' [7] (3,0) (-60006) (engine \(engine))"
}

func authorized(_ right: String, engine: UInt64) -> String {
    "Succeeded authorizing right '\(right)' by client '/a' [7] for authorization created by '/a' [7] (3,0) (engine \(engine))"
}

/// opendirectoryd's info line for a request from a process, as macOS 26 logs it.
func directoryRequest(pid: Int32, process: String, request: String = "ODRecordVerifyPassword",
                      rest: String = "RecordType: dsRecTypeStandard:Users, Record: <private>") -> String {
    "UID: 501, EUID: 501, GID: 20, EGID: 20, PID: \(pid), PROC: \(process) \(request) request, NodeID: C72AB0CC-0E02-4651-B943-D7F63696F057, \(rest)"
}

func checkpwFailed(user: String, engine: UInt64) -> String {
    "engine \(engine): checkpw() returned -2; failed to authenticate user \(user) (uid 4294967294)."
}

func checkpwSucceeded(user: String, engine: UInt64) -> String {
    "checkpw() succeeded, creating credential for user \(user) (engine \(engine))"
}

func sudoPrompt(user: String = "example-user") -> String {
    "in pam_sm_authenticate(): SmartCard - User \(user) is not paired with any smartcard."
}

/// SecurityAgent asking coreauthd for Touch ID for a dialog it draws, as on macOS 26.
func securityAgentTouchID(rid: UInt64 = 803) -> String {
    "evaluatePolicy:1008 options:{\n    1023 = 2;\n    1043 = 1;\n}, uiDelegate:1 on ContextProxy[80561:0:186:7312] rid:\(rid)"
}

func closed(_ findings: [Finding]) -> [Dialog] {
    findings.compactMap { if case .closed(let dialog, _) = $0 { dialog } else { nil } }
}

func problems(_ findings: [Finding]) -> [String] {
    findings.compactMap { if case .problem(_, let text) = $0 { text } else { nil } }
}

func request(_ rid: UInt64, pid: Int32, options: String) -> String {
    "evaluateACL:c0512a8 operation:5 options:{\n\(options)}, uiDelegate:0 on ContextProxy[\(pid):1:95342:3632] rid:\(rid)"
}

func showing(_ rid: UInt64, pid: Int32) -> String {
    "showing UI: <LACRemoteUIParams ID:\(rid)-95498-0, SU: 0, Siri: 0, uid: 501, pid: \(pid), lsai: 0>"
}

let t0 = Date(timeIntervalSince1970: 1_800_000_000)

struct FakeProcess {
    var ppid: Int32
    var uid: uid_t = getuid()
    var started: Double = 0
    var executable: String?
    var command: String?
    var code: CodeIdentity?
    var signature: Result<FileSignature, Error>?
    /// The process's version; its pid if not given.
    var version: Int32?
    /// The version of the process that forked it; its parent's if not given, as when the
    /// parent still runs.
    var parentVersion: Int32?
    var uniqueID: UInt64?
    /// The kernel gives no versions for it.
    var hidesIdentity = false
}

struct FakeProcesses: ProcessSource {
    var table: [Int32: FakeProcess]
    /// What the history recorded, by version.
    var history: [Int32: RecordedProcess] = [:]
    func version(of pid: Int32) -> Int32 { table[pid]?.version ?? pid }
    func facts(_ pid: Int32) -> ProcessFacts? {
        table[pid].map { process in
            ProcessFacts(ppid: process.ppid, uid: process.uid, started: process.started, identity: process.hidesIdentity ? nil : KernelIdentity(
                uniqueID: process.uniqueID ?? UInt64(pid), version: version(of: pid),
                parentVersion: process.parentVersion ?? version(of: process.ppid), parentUniqueID: UInt64(process.ppid)))
        }
    }
    func recorded(version: Int32) -> RecordedProcess? { history[version] }
    func recorded(pid: Int32) -> RecordedProcess? { history.values.filter { $0.pid == pid }.max { $0.started < $1.started } }
    func executable(_ pid: Int32) -> String? { table[pid]?.executable }
    func commandLines(_ pids: [Int32]) -> [Int32: String] {
        var result: [Int32: String] = [:]
        for pid in pids { result[pid] = table[pid]?.command }
        return result
    }
    func code(_ pid: Int32) -> CodeIdentity? { table[pid]?.code }
    func signature(_ executable: String) -> Result<FileSignature, Error> {
        table.values.first { $0.executable == executable }?.signature ?? .failure(WatcherError("no signature in the fake"))
    }
}

let home = NSHomeDirectory()
let claude = "\(home)/.local/share/claude/versions/2.1.335"
let approvedTool = "\(home)/src/example-tool/target/debug/example-tool"
let approvedBuild = CodeIdentity(cdhash: String(repeating: "ab", count: 20), valid: true)
let otherBuild = CodeIdentity(cdhash: String(repeating: "cd", count: 20), valid: true)
let approvedList = ApprovedList(approvals: [Approval(cdhash: approvedBuild.cdhash, path: approvedTool, approved: "2026-12-03 12:30")])
let agents = [KnownAgent(name: "Claude Code", executablePrefix: "\(home)/.local/share/claude/versions/")]
let google = Signer(kind: .developerID, certificate: "Developer ID Application: Google LLC (EQHXZ8M8AV)",
                    team: "EQHXZ8M8AV", identifier: "com.google.Chrome")
let chromeBuild = CodeIdentity(cdhash: String(repeating: "4b", count: 20), valid: true)
/// Chrome runs from a copy of itself, in a folder you can write.
let chromeClone = "/private/var/folders/tp/qd8y/X/com.google.Chrome.code_sign_clone/code_sign_clone.MKq1yU/Google Chrome.app.bundle/Contents/MacOS/Google Chrome"

/// example-tool run by Claude Code inside a Terminal login shell.
let claudeChain = FakeProcesses(table: [
    700: FakeProcess(ppid: 650, started: 70, executable: approvedTool, command: "target/debug/example-tool read TOKEN", code: approvedBuild),
    650: FakeProcess(ppid: 600, started: 65, executable: "/bin/zsh", command: "/bin/zsh -c example-tool read TOKEN"),
    600: FakeProcess(ppid: 500, started: 60, executable: claude, command: "claude"),
    500: FakeProcess(ppid: 400, started: 50, executable: "/bin/zsh", command: "-zsh"),
    400: FakeProcess(ppid: 965, uid: 0, started: 40, executable: "/usr/bin/login", command: "login -pfl user /bin/bash -c exec -la zsh /bin/zsh"),
    965: FakeProcess(ppid: 1, started: 9, executable: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
                     command: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
    1: FakeProcess(ppid: 0, uid: 0, started: 1, executable: "/sbin/launchd", command: "/sbin/launchd"),
])

/// A process the history recorded, which has exited.
func recordedProcess(_ pid: Int32, version: Int32, parentVersion: Int32, ppid: Int32 = 1, started: Double = 0,
                     executable: String, command: String) -> RecordedProcess {
    RecordedProcess(pid: pid, ppid: ppid, uid: getuid(), started: started,
                    identity: KernelIdentity(uniqueID: UInt64(version) * 1000, version: version, parentVersion: parentVersion,
                                             parentUniqueID: UInt64(ppid)),
                    executable: executable, command: command)
}

/// example-tool detached by Claude Code with nohup: the shell that started it has exited,
/// and launchd adopted it. The history recorded the shell, version 6500.
var detachedChain: FakeProcesses {
    var fake = claudeChain
    fake.table[700]?.ppid = 1
    fake.table[700]?.parentVersion = 6500
    fake.table[650] = nil
    fake.history[6500] = recordedProcess(650, version: 6500, parentVersion: 600, ppid: 600, started: 65,
                                         executable: "/bin/zsh", command: "/bin/zsh -c nohup example-tool read TOKEN &")
    return fake
}

func warnings(_ report: Report) -> [String] { report.lines.filter { $0.style == .warning }.map(\.text) }

func dialogs(_ findings: [Finding]) -> [Dialog] {
    findings.compactMap { if case .dialog(let dialog) = $0 { dialog } else { nil } }
}

@main
enum Tests {
    static func main() {
        recordedLog()
        recordedOwnDialogs()
        recordedKeychainPrompts()
        recordedClosedDialogs()
        recordedAuthorizationDialogs()
        recordedPasswordChecks()
        logLines()
        options()
        messages()
        correlation()
        keychainCorrelation()
        authorizationCorrelation()
        passwordCorrelation()
        closing()
        chains()
        approvedLists()
        assessments()
        reports()
        liveProcesses()
        print(failures == 0 ? "\nall tests passed" : "\n\(failures) check(s) failed")
        exit(failures == 0 ? 0 : 1)
    }

    static func recordedLog() {
        test("recorded macOS 26 log: a command-line tool's five dialogs and nothing else") {
            let text = try String(contentsOf: fixtures.appendingPathComponent("coreauthd-macos26.ndjson"), encoding: .utf8)
            let found = findings(inRecording: text)
            let shown = dialogs(found)
            checkEqual(found.count, shown.count)
            checkEqual(shown.map(\.pid), [51957, 52081, 55265, 55492, 55989])
            checkEqual(shown.map(\.reason), [
                "store TOKEN for example-app", "read TOKEN for example-app",
                "store TOKEN for example-app", "store TOKEN for example-app", "store TOKEN for example-app",
            ])
            checkEqual(shown.map(\.name), ["example-tool", "launch", "example-tool", "example-tool", "example-tool"])
            checkEqual(shown.map(\.matchedBy), Array(repeating: ReasonMatch.requestID, count: 5))
            checkEqual(shown.last?.timestamp, "2026-12-03 11:21:09.982540+0100")
        }
    }

    static func recordedOwnDialogs() {
        test("recorded macOS 26 log: lock screen, System Settings and Chrome") {
            let text = try String(contentsOf: fixtures.appendingPathComponent("coreauthd-own-dialogs.ndjson"), encoding: .utf8)
            let found = findings(inRecording: text)
            let shown = dialogs(found)
            checkEqual(found.count, shown.count)
            checkEqual(shown.map(\.pid), [729, 729, 4811, 91311])
            checkEqual(shown.map(\.ownDialog), [true, true, true, false])
            checkEqual(shown[2].texts, ["1021": "Elementi login", "1029": "Usa Touch\u{a0}ID per modificare le impostazioni del sistema."])
            checkEqual(shown[3].reason, "inserire la tua password su example.com")
            checkEqual(shown[3].name, "Google Chrome.app")
        }
    }

    static func recordedKeychainPrompts() {
        test("recorded macOS 26 log: five keychain prompts from security, each with its SecurityAgent query, each denied") {
            let text = try String(contentsOf: fixtures.appendingPathComponent("securityd-keychain-prompts.ndjson"), encoding: .utf8)
            let found = findings(inRecording: text)
            let shown = dialogs(found)
            checkEqual(found.count, 2 * shown.count)
            checkEqual(shown.map(\.pid), [63264, 63655, 64845, 65073, 68945])
            checkEqual(Set(shown.map(\.kind)), [.keychain])
            checkEqual(Set(shown.map(\.name)), ["/usr/bin/security"])
            checkEqual(shown.first?.timestamp, "2026-12-09 10:14:57.801541+0100")
            checkEqual(closed(found), shown)
            checkEqual(found.first(where: { if case .closed = $0 { true } else { false } }),
                       .closed(shown[0], timestamp: "2026-12-09 10:16:25.430918+0100"))
        }
    }

    static func recordedClosedDialogs() {
        test("recorded macOS 26 log: Touch ID dialogs closed by the user and by the program") {
            let text = try String(contentsOf: fixtures.appendingPathComponent("coreauthd-closed-dialogs.ndjson"), encoding: .utf8)
            let found = findings(inRecording: text)
            let shown = dialogs(found)
            checkEqual(shown.map(\.pid), [62827, 76197])
            checkEqual(shown.map(\.key), [.request(108229), .request(108246)])
            checkEqual(shown.map(\.reason), ["read TOKEN for example-app", "show a test dialog for touchid-watcher"])
            checkEqual(found, [
                .dialog(shown[0]), .closed(shown[0], timestamp: "2026-12-09 10:15:18.903303+0100"),
                .dialog(shown[1]), .closed(shown[1], timestamp: "2026-12-09 11:00:11.615278+0100"),
            ])
        }
    }

    static func recordedAuthorizationDialogs() {
        test("recorded macOS 26 log: two authorization dialogs from security, each cancelled, without Touch ID") {
            let text = try String(contentsOf: fixtures.appendingPathComponent("authd-authorization-dialogs.ndjson"), encoding: .utf8)
            let found = findings(inRecording: text)
            let shown = dialogs(found)
            checkEqual(shown.map(\.pid), [89715, 89887])
            checkEqual(Set(shown.map(\.kind)), [.authorization])
            checkEqual(Set(shown.map(\.name)), ["/usr/bin/security"])
            checkEqual(shown.map(\.rights), [["system.privilege.admin"], ["system.privilege.admin"]])
            checkEqual(shown.map(\.key), [.authorizationEngine(2585244), .authorizationEngine(2585246)])
            checkEqual(shown.first?.timestamp, "2026-12-09 11:45:04.782938+0100")
            checkEqual(found, [
                .dialog(shown[0]), .closed(shown[0], timestamp: "2026-12-09 11:45:36.685344+0100"),
                .dialog(shown[1]), .closed(shown[1], timestamp: "2026-12-09 11:45:46.971767+0100"),
            ])
        }
    }

    static func recordedPasswordChecks() {
        test("recorded macOS 26 log: dscl, a password given to authd by osascript, and sudo without a terminal") {
            let text = try String(contentsOf: fixtures.appendingPathComponent("password-checks.ndjson"), encoding: .utf8)
            let found = findings(inRecording: text)
            let shown = dialogs(found)
            checkEqual(found.count, shown.count)
            checkEqual(shown.map(\.pid), [78195, 770, 78226, 78269, 78331])
            checkEqual(shown.map(\.kind), [.passwordCheck, .passwordCheck, .passwordHandover, .passwordCheck, .terminalPassword])
            checkEqual(shown.map(\.name), ["dscl", "authd", "/usr/bin/osascript", "authorizationhost", nil])
            checkEqual(shown.map(\.check), ["ODRecordVerifyPassword", "ODRecordVerifyPassword", nil, "ODRecordVerifyPassword", nil])
            checkEqual(shown[2].account, "nobody")
            checkEqual(shown[2].accepted, false)
            checkEqual(shown[2].rights, ["system.privilege.admin"])
            checkEqual(shown[4].account, "example-user")
            checkEqual(shown.map(\.key), [nil, nil, nil, nil, .passwordPrompt(78331)])
            checkEqual(shown.first?.timestamp, "2026-12-09 15:30:35.384354+0100")
        }
    }

    static func logLines() {
        test("log predicate: opendirectoryd's password checks, authd's checkpw lines and sudo's line before its prompt") {
            let predicate = NSPredicate(format: logPredicate)
            func selects(_ process: String, _ subsystem: String, _ category: String, _ message: String) -> Bool {
                predicate.evaluate(with: ["process": process, "subsystem": subsystem, "category": category, "eventMessage": message])
            }
            let od = "com.apple.opendirectoryd"
            for request in passwordCheckRequests {
                check(selects("opendirectoryd", od, "session", directoryRequest(pid: 7, process: "dscl", request: request)), request)
            }
            check(!selects("opendirectoryd", od, "session", directoryRequest(pid: 7, process: "dscl", request: "ODNodePasswordContentCheck")))
            check(!selects("opendirectoryd", od, "session", "UID: 501, EUID: 501, GID: 20, EGID: 20, PID: 7, PROC: git RPC: getpwuid, Module: SystemCache"))
            check(!selects("opendirectoryd", od, "auth", directoryRequest(pid: 7, process: "dscl")))
            check(!selects("dscl", od, "session", directoryRequest(pid: 7, process: "dscl")))
            let authd = "com.apple.Authorization"
            check(selects("authd", authd, "authd", checkpwFailed(user: "nobody", engine: 1)))
            check(selects("authd", authd, "authd", checkpwSucceeded(user: "nobody", engine: 1)))
            check(!selects("authd", authd, "authd", "engine 1: user not used password"))
            check(selects("sudo", "", "", sudoPrompt()))
            check(!selects("sudo", "", "", "Reading config"))
            check(!selects("login", "", "", sudoPrompt()))
        }
        test("log predicate: authd's lines, and coreauthd's requests but not their results") {
            let predicate = NSPredicate(format: logPredicate)
            func selects(_ process: String, _ subsystem: String, _ message: String) -> Bool {
                predicate.evaluate(with: ["process": process, "subsystem": subsystem, "eventMessage": message])
            }
            let authd = "com.apple.Authorization"
            check(selects("authd", authd, authorizationRequest("/usr/bin/security", pid: 7, engine: 1)))
            check(selects("authd", authd, mechanism("builtin:authenticate", engine: 1)))
            check(selects("authd", authd, authorized("system.privilege.admin", engine: 1)))
            check(selects("authd", authd, authorizationFailed("system.privilege.admin", engine: 1)))
            check(selects("authd", authd, "Evaluate cancelled or failed -60006 (engine 1)"))
            check(!selects("authd", authd, "engine 1: authorize result: 0"))
            check(!selects("authd", "com.apple.securityd", mechanism("builtin:authenticate", engine: 1)))
            check(!selects("SecurityAgent", authd, mechanism("builtin:authenticate", engine: 1)))
            let la = "com.apple.LocalAuthentication"
            check(selects("coreauthd", la, request(1, pid: 5, options: "")))
            check(selects("coreauthd", la, securityAgentTouchID()))
            check(!selects("coreauthd", la, "evaluatePolicy rid:108279 returned Error Domain=com.apple.LocalAuthentication Code=-1004"))
            check(!selects("coreauthd", la, "evaluateACL rid:108279 returned Error Domain=com.apple.LocalAuthentication Code=-2"))
            check(selects("securityd", "com.apple.securityd", agentQueryEnd))
            checkEqual(logLevel, "info")
        }
        test("log lines: banner, summary, unreadable lines and events") {
            checkEqual(parseLogLine(#"Filtering the log data using "process == \"coreauthd\"""#), .banner)
            checkEqual(parseLogLine(#"{"count": 232, "finished": 1}"#), .nothing)
            checkEqual(parseLogLine("   "), .nothing)
            checkEqual(parseLogLine("garbage"), .unreadable(kind: "not JSON", text: "garbage"))
            checkEqual(parseLogLine(#"{"eventType":"lossEvent"}"#), .unreadable(kind: "lossEvent", text: #"{"eventType":"lossEvent"}"#))
            checkEqual(
                parseLogLine(#"{"timestamp":"t","formatString":"showing UI: %{public}@","eventMessage":"showing UI: x"}"#),
                .event(LogEvent(timestamp: "t", format: "showing UI: %{public}@", message: "showing UI: x")))
            checkEqual(
                parseLogLine(#"{"timestamp":"t","eventMessage":"m","threadID":82425581}"#),
                .event(LogEvent(timestamp: "t", format: nil, message: "m", thread: 82425581)))
            checkEqual(
                parseLogLine(#"{"timestamp":"t","eventMessage":"m","processID":74306}"#),
                .event(LogEvent(timestamp: "t", format: nil, message: "m", pid: 74306)))
        }
    }

    static func options() {
        test("options: quoted and bare values") {
            checkEqual(parseOptions("{\n    1096 = 1;\n    2 = \"store TOKEN for app\";\n}"), ["1096": "1", "2": "store TOKEN for app"])
            checkEqual(parseOptions("{\n    2 = TOKEN;\n}"), ["2": "TOKEN"])
            checkEqual(parseOptions("{\n}"), [:])
        }
        test("options: escapes, non-ASCII and emoji") {
            let text = #"{ 2 = "say \"hi\" \\ caf\U00e9 \Ud83d\ude00\nnext \101"; }"#
            checkEqual(parseOptions(text)?["2"], "say \"hi\" \\ café 😀\nnext A")
        }
        test("options: nested values are skipped, quotes inside them respected") {
            checkEqual(parseOptions(#"{ 5 = { a = "}"; }; 7 = (1, 2); 9 = <00ff>; 2 = "x"; }"#)?["2"], "x")
        }
        test("options: a reason can't add entries of its own") {
            checkEqual(parseOptions(#"{ 2 = "a\"; 1000 = 1; 2 = \"b"; }"#), ["2": #"a"; 1000 = 1; 2 = "b"#])
        }
        test("options: broken text is rejected") {
            checkEqual(parseOptions(#"{ 2 = "unterminated"#), nil)
            checkEqual(parseOptions("{ 2 = x }"), nil)
            checkEqual(parseOptions("2 = x;"), nil)
        }
    }

    static func messages() {
        test("messages: showing UI") {
            checkEqual(parseMessage(showing(102172, pid: 55989)), .showingUI(requestID: 102172, pid: 55989))
            checkEqual(parseMessage("showing UI: <Other pid: 7>"), .showingUI(requestID: nil, pid: 7))
            checkEqual(parseMessage("showing UI: something new"), nil)
        }
        test("messages: requests, interactive or not") {
            checkEqual(parseMessage(request(102172, pid: 55989, options: "    1096 = 1;\n    2 = \"store TOKEN for example-app\";\n")),
                       .request(Request(id: 102172, pid: 55989, reason: "store TOKEN for example-app", interactive: true,
                                        texts: ["2": "store TOKEN for example-app"])))
            checkEqual(parseMessage("evaluateACL:c0512a8 operation: options:{\n}, uiDelegate:0 on ContextProxy[57674:10:95356:3646] rid:102194"),
                       .request(Request(id: 102194, pid: 57674, reason: nil, interactive: true)))
            checkEqual(parseMessage("evaluatePolicy:1 options:{\n    1000 = 1;\n    1096 = 1;\n}, uiDelegate:0 on ContextProxy[87410:2094:95363:3653] rid:102274"),
                       .request(Request(id: 102274, pid: 87410, reason: nil, interactive: false)))
        }
        test("messages: a dialog the program draws itself") {
            let text = "evaluatePolicy:1008 options:{\n    1029 = \"Usa Touch\\U00a0ID\";\n    1043 = 1;\n    1021 = \"Elementi login\";\n    1023 = 3;\n}, uiDelegate:1 on ContextProxy[4811:1:95896:4188] rid:105076"
            checkEqual(parseMessage(text), .request(Request(
                id: 105076, pid: 4811, reason: nil, interactive: true, drawsOwnDialog: true,
                texts: ["1029": "Usa Touch\u{a0}ID", "1021": "Elementi login"])))
        }
        test("correlation: a dialog the program draws is reported at once, unless not interactive") {
            let correlator = Correlator()
            let own = "evaluatePolicy:1 options:{\n    1023 = 0;\n}, uiDelegate:1 on ContextProxy[729:0:171:4093] rid:740"
            checkEqual(dialogs(correlator.handle(event(own), at: t0)).map(\.ownDialog), [true])
            let quiet = "evaluatePolicy:1 options:{\n    1000 = 1;\n}, uiDelegate:1 on ContextProxy[729:0:171:4093] rid:741"
            checkEqual(correlator.handle(event(quiet), at: t0), [])
            checkEqual(correlator.expire(at: t0 + 10), [])
        }
        test("messages: a forged context in the reason doesn't change the pid or rid") {
            let forged = #"x\"; }, uiDelegate:0 on ContextProxy[1:1:1:1] rid:7"#
            checkEqual(parseMessage(request(102172, pid: 55989, options: "    2 = \"\(forged)\";\n")),
                       .request(Request(id: 102172, pid: 55989, reason: #"x"; }, uiDelegate:0 on ContextProxy[1:1:1:1] rid:7"#, interactive: true,
                                        texts: ["2": #"x"; }, uiDelegate:0 on ContextProxy[1:1:1:1] rid:7"#])))
        }
        test("messages: keychain prompts and SecurityAgent queries") {
            checkEqual(parseMessage(keychainPrompt("/usr/bin/security", pid: 63264)), .keychainPrompt(pid: 63264, path: "/usr/bin/security"))
            checkEqual(parseMessage(keychainPrompt("/Applications/My App.app", pid: 7, acl: "<private>")),
                       .keychainPrompt(pid: 7, path: "/Applications/My App.app"))
            checkEqual(parseMessage("displaying keychain prompt for <private>(7); ACL: <private>"), .keychainPrompt(pid: 7, path: "<private>"))
            checkEqual(parseMessage(agentQuery), .agentQuery(query: "0x16ba9a3a0"))
            checkEqual(parseMessage("new SecurityAgentXPCQuery(something)"), nil)
            checkEqual(parseMessage(agentQueryEnd), .agentQueryEnded(query: "0x16ba9a3a0"))
            checkEqual(parseMessage("SecurityAgentXPCQuery(0x16ba9a3a0) dying again"), nil)
            checkEqual(parseMessage("SecurityAgentXPCQuery(something) dying"), nil)
            checkEqual(parseMessage("displaying keychain prompt for /usr/bin/security"), nil)
        }
        test("messages: a keychain prompt whose path or ACL imitates the pid is not read") {
            checkEqual(parseMessage(keychainPrompt("/tmp/x(1); ACL: y", pid: 66)), nil)
            checkEqual(parseMessage(keychainPrompt("/tmp/x", pid: 66, acl: "<KeychainPromptAclSubject(desc:a(1); ACL: b)>")), nil)
            checkEqual(parseMessage(keychainPrompt("/tmp/x(1)", pid: 66)), .keychainPrompt(pid: 66, path: "/tmp/x(1)"))
            checkEqual(parseMessage(keychainPrompt("/tmp/é\u{301}(1);", pid: 66)), .keychainPrompt(pid: 66, path: "/tmp/é\u{301}(1);"))
        }
        test("messages: authd's requests, with their rights") {
            checkEqual(parseMessage(authorizationRequest("/usr/bin/security", pid: 89715, engine: 2585244)),
                       .authorizationRequest(AuthorizationRequest(engine: 2585244, pid: 89715, path: "/usr/bin/security",
                                                                  rights: ["system.privilege.admin"])))
            let two = "(\n    \"com.example.app.update\",\n    \"system.privilege.admin\"\n)"
            checkEqual(parseMessage(authorizationRequest("/Applications/Example App.app", pid: 7, engine: 3, rights: two)),
                       .authorizationRequest(AuthorizationRequest(engine: 3, pid: 7, path: "/Applications/Example App.app",
                                                                  rights: ["com.example.app.update", "system.privilege.admin"])))
            func rights(_ text: String) -> [String]? {
                guard case .authorizationRequest(let request) = parseMessage(authorizationRequest("/a", pid: 7, engine: 3, rights: text))
                else { return ["not a request"] }
                return request.rights
            }
            checkEqual(rights("(\n)"), [])
            checkEqual(rights("(\n    bare,\n    \"say \\\"hi\\\"\"\n)"), ["bare", "say \"hi\""])
            checkEqual(rights("<private>"), nil)
            checkEqual(rights("(\n    \"a\"\n) more"), nil)
            checkEqual(rights("(\n    \"a\"\n"), nil)
        }
        test("messages: a request whose path or rights imitate the pid and engine is not read") {
            let forged = " (PID 1) evaluates 1 rights with flags 00000000 (engine 5, token 6): "
            checkEqual(parseMessage(authorizationRequest("/tmp/x\(forged)(", pid: 66, engine: 7)), nil)
            checkEqual(parseMessage(authorizationRequest("/tmp/x", pid: 66, engine: 7, rights: "(\n    \"a\(forged)b\"\n)")), nil)
            checkEqual(parseMessage(authorizationRequest("/tmp/x (PID 1)", pid: 66, engine: 7)),
                       .authorizationRequest(AuthorizationRequest(engine: 7, pid: 66, path: "/tmp/x (PID 1)", rights: ["system.privilege.admin"])))
            checkEqual(parseMessage("Process /tmp/x evaluates something new"), nil)
        }
        test("messages: authd's mechanisms and ends") {
            checkEqual(parseMessage(mechanism("builtin:authenticate", engine: 2585244)), .mechanism(engine: 2585244, name: "builtin:authenticate"))
            checkEqual(parseMessage(mechanism("builtin:authenticate,privileged", engine: 1)),
                       .mechanism(engine: 1, name: "builtin:authenticate,privileged"))
            checkEqual(parseMessage("engine x: running mechanism builtin:authenticate (1 of 3)"), nil)
            checkEqual(parseMessage("engine 1: running mechanism builtin:authenticate"), nil)
            checkEqual(parseMessage("Evaluate cancelled or failed -60006 (engine 2585244)"), .authorizationEnded(engine: 2585244))
            checkEqual(parseMessage("Evaluate cancelled or failed -60006 (engine 1) again"), nil)
            checkEqual(parseMessage(authorizationFailed("system.privilege.admin", engine: 2585244)), .authorizationEnded(engine: 2585244))
            checkEqual(parseMessage(authorized("system.privilege.admin", engine: 9)), .authorizationEnded(engine: 9))
            checkEqual(parseMessage("Failed to authorize right 'x' in a new way"), nil)
        }
        test("messages: opendirectoryd's password checks, for each request") {
            checkEqual(parseMessage(directoryRequest(pid: 78195, process: "dscl")),
                       .passwordCheck(pid: 78195, process: "dscl", request: "ODRecordVerifyPassword"))
            for request in passwordCheckRequests {
                checkEqual(parseMessage(directoryRequest(pid: 7, process: "Example App", request: request, rest: "RecordType: x, AuthType: y")),
                           .passwordCheck(pid: 7, process: "Example App", request: request))
            }
            checkEqual(parseMessage(directoryRequest(pid: 7, process: "x", request: "ODNodePasswordContentCheck")), nil)
            checkEqual(parseMessage("UID: 501, EUID: 501, PID: 7, PROC: x ODRecordVerifyPassword request, NodeID: 1"), nil)
        }
        test("messages: a process's name can't change the pid of its password check") {
            let forged = "x PID: 1, PROC: y ODNodeSetCredentials request, NodeID: 0,"
            checkEqual(parseMessage(directoryRequest(pid: 66, process: forged)),
                       .passwordCheck(pid: 66, process: "x PID: 1, PROC: y", request: "ODNodeSetCredentials"))
            checkEqual(parseMessage("UID: 501, EUID: 501, GID: 20, EGID: 20, PID: 66, PROC: \(forged) RPC: getpwuid"),
                       .passwordCheck(pid: 66, process: "x PID: 1, PROC: y", request: "ODNodeSetCredentials"))
        }
        test("messages: authd's checkpw lines") {
            checkEqual(parseMessage(checkpwFailed(user: "nobody", engine: 2589557)),
                       .passwordHandedOver(engine: 2589557, user: "nobody", accepted: false))
            checkEqual(parseMessage(checkpwSucceeded(user: "Example User", engine: 9)),
                       .passwordHandedOver(engine: 9, user: "Example User", accepted: true))
            checkEqual(parseMessage("engine x: checkpw() returned -2; failed to authenticate user nobody (uid 1)."), nil)
            checkEqual(parseMessage("checkpw() succeeded, creating credential for user nobody"), nil)
        }
        test("messages: a user name in a checkpw line can't change its engine") {
            checkEqual(parseMessage(checkpwFailed(user: "a (uid 1). engine 5: x", engine: 9)),
                       .passwordHandedOver(engine: 9, user: "a (uid 1). engine 5: x", accepted: false))
            checkEqual(parseMessage(checkpwSucceeded(user: "a (engine 5)", engine: 9)),
                       .passwordHandedOver(engine: 9, user: "a (engine 5)", accepted: true))
            checkEqual(parseMessage(checkpwFailed(user: "x: running mechanism y (1 of 2)", engine: 9)),
                       .passwordHandedOver(engine: 9, user: "x: running mechanism y (1 of 2)", accepted: false))
        }
        test("messages: sudo's line before its prompt") {
            checkEqual(parseMessage(sudoPrompt()), .passwordPrompt(user: "example-user"))
            checkEqual(parseMessage(sudoPrompt(user: "é\u{301} is not paired with any smartcard.")),
                       .passwordPrompt(user: "é\u{301} is not paired with any smartcard."))
            check(!isPasswordPrompt("in pam_sm_authenticate(): SmartCard - User x is paired"))
        }
        test("messages: a right's name can't change the engine that ends the line") {
            checkEqual(parseMessage(authorizationFailed("x (engine 1)", engine: 9)), .authorizationEnded(engine: 9))
            checkEqual(parseMessage(authorized("x' (engine 1)", engine: 9)), .authorizationEnded(engine: 9))
        }
        test("messages: a dialog closed") {
            checkEqual(parseMessage("RemoteUI completed rid: 108229"), .uiCompleted(requestID: 108229))
            checkEqual(parseMessage("RemoteUI completed rid: -2"), .uiCompleted(requestID: 4_294_967_294))
            checkEqual(parseMessage("RemoteUI completed rid: 108229 and more"), nil)
            checkEqual(parseMessage("RemoteUI completed rid: 99999999999"), nil)
        }
        test("messages: names, including ones that imitate the message") {
            checkEqual(parseMessage("Determined name example-tool and bundle ID (null) for pid 55989"), .name(pid: 55989, name: "example-tool"))
            checkEqual(parseMessage("Determined name a and bundle ID x for pid 1 and bundle ID (null) for pid 55989"),
                       .name(pid: 55989, name: "a and bundle ID x for pid 1"))
            checkEqual(parseMessage("Determined something else"), nil)
        }
    }

    static func correlation() {
        test("correlation: the request id picks the reason, not the latest request of the pid") {
            let correlator = Correlator()
            _ = correlator.handle(event(request(1, pid: 5, options: "    2 = \"first\";\n")), at: t0)
            _ = correlator.handle(event(request(2, pid: 5, options: "    2 = \"second\";\n")), at: t0)
            let found = correlator.handle(event(showing(1, pid: 5)), at: t0)
            checkEqual(dialogs(found).map(\.reason), ["first"])
            checkEqual(dialogs(found).map(\.matchedBy), [.requestID])
        }
        test("correlation: falls back to the pid when the ids don't match") {
            let correlator = Correlator()
            _ = correlator.handle(event(request(1, pid: 5, options: "    2 = \"first\";\n")), at: t0)
            _ = correlator.handle(event("Determined name tool and bundle ID (null) for pid 5"), at: t0)
            let found = correlator.handle(event(showing(99, pid: 5)), at: t0)
            checkEqual(dialogs(found), [Dialog(timestamp: "2026-12-03 11:21:09.000000+0100", pid: 5, name: "tool", reason: "first", matchedBy: .pid,
                                               key: .request(99))])
        }
        test("correlation: a dialog with no request or name still gets reported") {
            let found = Correlator().handle(event(showing(3, pid: 8)), at: t0)
            checkEqual(dialogs(found).map(\.matchedBy), [.nothing])
            checkEqual(dialogs(found).map(\.name), [nil])
        }
        test("correlation: an old name isn't used") {
            let correlator = Correlator()
            _ = correlator.handle(event("Determined name old and bundle ID (null) for pid 5"), at: t0)
            let found = correlator.handle(event(showing(3, pid: 5)), at: t0 + 60)
            checkEqual(dialogs(found).map(\.name), [nil])
        }
        test("correlation: the same dialog shown twice keeps its reason") {
            let correlator = Correlator()
            _ = correlator.handle(event(request(1, pid: 5, options: "    2 = \"r\";\n")), at: t0)
            _ = correlator.handle(event(showing(1, pid: 5)), at: t0)
            let again = correlator.handle(event(showing(1, pid: 5)), at: t0 + 5)
            checkEqual(dialogs(again).map(\.reason), ["r"])
            checkEqual(correlator.expire(at: t0 + 10), [])
        }
        test("correlation: a request with a reason and no dialog is reported after 3 s") {
            let correlator = Correlator()
            let ask = Request(id: 1, pid: 5, reason: "r", interactive: true, texts: ["2": "r"])
            _ = correlator.handle(event(request(1, pid: 5, options: "    2 = \"r\";\n"), at: "ts"), at: t0)
            checkEqual(correlator.expire(at: t0 + 2.9), [])
            checkEqual(correlator.expire(at: t0 + 3), [.unanswered(ask, timestamp: "ts")])
            checkEqual(correlator.expire(at: t0 + 4), [])
        }
        test("correlation: a text under another key than 2 also expects a dialog") {
            let correlator = Correlator()
            _ = correlator.handle(event(request(1, pid: 5, options: "    1029 = \"Use Touch ID\";\n")), at: t0)
            checkEqual(correlator.expire(at: t0 + 3).count, 1)
        }
        test("correlation: requests without a text, or not interactive, are never reported") {
            let correlator = Correlator()
            _ = correlator.handle(event(request(1, pid: 5, options: "")), at: t0)
            _ = correlator.handle(event(request(2, pid: 5, options: "    1000 = 1;\n    2 = \"r\";\n")), at: t0)
            checkEqual(correlator.expire(at: t0 + 10), [])
        }
        test("correlation: an unknown format is reported once") {
            let correlator = Correlator()
            let strange = event("evaluateACL something new", format: "evaluateACL new %@")
            let first = correlator.handle(strange, at: t0)
            check(first.contains { if case .problem(let key, let text) = $0 { key == "format evaluateACL new %@" && text.contains("evaluateACL new %@") } else { false } })
            check(first.contains { if case .problem(let key, _) = $0 { key == "unreadable evaluateACL new %@" } else { false } })
            let second = correlator.handle(strange, at: t0)
            checkEqual(second.count, 1)
        }
        test("correlation: entries without a format string are reported once") {
            let correlator = Correlator()
            let first = correlator.handle(event(showing(1, pid: 5), format: .some(nil)), at: t0)
            checkEqual(first.filter { if case .problem(key: "format missing", _) = $0 { true } else { false } }.count, 1)
            checkEqual(dialogs(first).count, 1)
            checkEqual(correlator.handle(event(showing(2, pid: 5), format: .some(nil)), at: t0).count, 1)
        }
        test("correlation: an unreadable dialog line is a problem every time") {
            let correlator = Correlator()
            for _ in 0..<2 {
                let found = correlator.handle(event("showing UI: something new"), at: t0)
                checkEqual(found.count, 1)
                if case .problem(let key, let text) = found.first {
                    checkEqual(key, nil)
                    check(text.contains("Deny it"))
                } else {
                    check(false, "expected a problem, got \(found)")
                }
            }
        }
    }

    static func keychainCorrelation() {
        test("keychain: a prompt is a dialog at once, and its SecurityAgent query adds nothing") {
            let correlator = Correlator()
            let found = correlator.handle(event(keychainPrompt("/usr/bin/security", pid: 63264), at: "ts", thread: 4), at: t0)
            checkEqual(dialogs(found), [Dialog(timestamp: "ts", pid: 63264, name: "/usr/bin/security", reason: nil,
                                               matchedBy: .nothing, kind: .keychain, key: .securitydThread(4))])
            checkEqual(correlator.handle(event(agentQuery, thread: 4), at: t0), [])
            checkEqual(correlator.expire(at: t0 + 10), [])
        }
        test("keychain: a SecurityAgent query without a prompt on its thread says to deny") {
            let correlator = Correlator()
            let alone = correlator.handle(event(agentQuery, thread: 4), at: t0)
            checkEqual(alone.count, 1)
            check(problems(alone).first?.contains("deny or cancel it") == true, "\(alone)")
            _ = correlator.handle(event(keychainPrompt("/usr/bin/security", pid: 5), thread: 4), at: t0)
            checkEqual(problems(correlator.handle(event(agentQuery, thread: 9), at: t0)).count, 1)
            checkEqual(correlator.handle(event(agentQuery, thread: 4), at: t0), [])
            checkEqual(problems(correlator.handle(event(agentQuery, thread: 4), at: t0)).count, 1)
        }
        test("keychain: two prompts at once are told apart by thread") {
            let correlator = Correlator()
            _ = correlator.handle(event(keychainPrompt("/a", pid: 1), thread: 1), at: t0)
            _ = correlator.handle(event(keychainPrompt("/b", pid: 2), thread: 2), at: t0)
            checkEqual(correlator.handle(event(agentQuery, thread: 2), at: t0), [])
            checkEqual(correlator.handle(event(agentQuery, thread: 1), at: t0), [])
        }
        test("keychain: a prompt too old doesn't explain a SecurityAgent query") {
            let correlator = Correlator()
            _ = correlator.handle(event(keychainPrompt("/a", pid: 1), thread: 1), at: t0)
            checkEqual(problems(correlator.handle(event(agentQuery, thread: 1), at: t0 + 5)).count, 1)
        }
        test("keychain: a prompt whose pid can't be read says to deny, every time, and only once per prompt") {
            let correlator = Correlator()
            for _ in 0..<2 {
                let found = correlator.handle(event(keychainPrompt("/tmp/x(1); ACL: y", pid: 66), thread: 3), at: t0)
                checkEqual(dialogs(found), [])
                checkEqual(found.count, 1)
                if case .problem(let key, let text) = found.first {
                    checkEqual(key, nil)
                    check(text.hasPrefix("macOS is showing a keychain access dialog") && text.contains("Deny it"), text)
                }
                checkEqual(correlator.handle(event(agentQuery, thread: 3), at: t0), [])
            }
        }
    }

    static func authorizationCorrelation() {
        test("authorization: a request is a dialog once a mechanism runs in SecurityAgent, and closes when it ends") {
            let correlator = Correlator()
            checkEqual(correlator.handle(event(authorizationRequest("/usr/bin/security", pid: 7, engine: 1)), at: t0), [])
            checkEqual(correlator.handle(event(mechanism("builtin:reset-password,privileged", engine: 1)), at: t0), [])
            let shown = dialogs(correlator.handle(event(mechanism("builtin:authenticate", engine: 1), at: "ts"), at: t0))
            checkEqual(shown, [Dialog(timestamp: "ts", pid: 7, name: "/usr/bin/security", reason: nil, matchedBy: .nothing,
                                      kind: .authorization, key: .authorizationEngine(1), rights: ["system.privilege.admin"])])
            checkEqual(correlator.handle(event(mechanism("builtin:other", engine: 1)), at: t0), [])
            checkEqual(correlator.handle(event("Evaluate cancelled or failed -60006 (engine 2)"), at: t0 + 1), [])
            checkEqual(correlator.handle(event("Evaluate cancelled or failed -60006 (engine 1)", at: "end"), at: t0 + 1),
                       [.closed(shown[0], timestamp: "end")])
            checkEqual(correlator.handle(event(authorizationFailed("system.privilege.admin", engine: 1)), at: t0 + 1), [])
        }
        test("authorization: a request that needs no dialog is never reported") {
            let correlator = Correlator()
            _ = correlator.handle(event(authorizationRequest("/a", pid: 7, engine: 1)), at: t0)
            checkEqual(correlator.handle(event(mechanism("builtin:authenticate,privileged", engine: 1)), at: t0), [])
            checkEqual(correlator.handle(event(authorized("system.privilege.admin", engine: 1)), at: t0), [])
            checkEqual(correlator.expire(at: t0 + 7200), [])
        }
        test("authorization: each right of a request can show its own dialog") {
            let correlator = Correlator()
            _ = correlator.handle(event(authorizationRequest("/a", pid: 7, engine: 1)), at: t0)
            _ = correlator.handle(event(mechanism("builtin:authenticate", engine: 1)), at: t0)
            checkEqual(closed(correlator.handle(event(authorized("first", engine: 1)), at: t0 + 1)).count, 1)
            checkEqual(dialogs(correlator.handle(event(mechanism("builtin:authenticate", engine: 1)), at: t0 + 2)).map(\.pid), [7])
        }
        test("authorization: a dialog for an engine with no request says to deny, once per engine") {
            let correlator = Correlator()
            let found = correlator.handle(event(mechanism("builtin:authenticate", engine: 1)), at: t0)
            checkEqual(found.count, 1)
            if case .problem(let key, let text) = found.first {
                checkEqual(key, nil)
                check(text.hasPrefix("macOS is showing an authorization dialog") && text.contains("Deny or cancel it"), text)
            }
            checkEqual(correlator.handle(event(mechanism("builtin:other", engine: 1)), at: t0), [])
            checkEqual(problems(correlator.handle(event(mechanism("builtin:authenticate", engine: 2)), at: t0)).count, 1)
            _ = correlator.handle(event(authorizationRequest("/a", pid: 7, engine: 3)), at: t0)
            checkEqual(problems(correlator.handle(event(mechanism("builtin:authenticate", engine: 3)), at: t0 + 3600)).count, 1)
        }
        test("authorization: an unreadable mechanism line says to deny, every time") {
            let correlator = Correlator()
            for _ in 0..<2 {
                let found = correlator.handle(event("engine x: running mechanism builtin:authenticate (1 of 3)"), at: t0)
                checkEqual(found.count, 1)
                if case .problem(let key, let text) = found.first {
                    checkEqual(key, nil)
                    check(text.contains("Deny or cancel it"), text)
                }
            }
        }
        test("authorization: a request whose pid can't be read leaves its dialog unexplained") {
            let correlator = Correlator()
            let forged = authorizationRequest("/tmp/x (PID 1) evaluates 1 rights with flags 00000000 (engine 5, token 6): (", pid: 66, engine: 5)
            let first = correlator.handle(event(forged), at: t0)
            checkEqual(dialogs(first), [])
            check(first.allSatisfy { if case .problem(let key, _) = $0 { key != nil } else { false } }, "\(first)")
            checkEqual(problems(correlator.handle(event(mechanism("builtin:authenticate", engine: 5)), at: t0)).count, 1)
        }
        test("authorization: SecurityAgent's Touch ID comes with the authorization dialogs on screen, or just closed") {
            let correlator = Correlator()
            _ = correlator.handle(event(authorizationRequest("/Applications/Example.app", pid: 61514, engine: 2584566)), at: t0)
            let shown = dialogs(correlator.handle(event(mechanism("builtin:authenticate", engine: 2584566)), at: t0))
            let preflight = "evaluatePolicy:1008 options:{\n    1023 = 2;\n    1000 = 1;\n}, uiDelegate:0 on ContextProxy[80561:0:186:7312] rid:802"
            checkEqual(correlator.handle(event(preflight), at: t0), [])
            checkEqual(dialogs(correlator.handle(event(securityAgentTouchID()), at: t0 + 0.1)).map(\.authorizationsOnScreen), [shown])
            _ = correlator.handle(event("Evaluate cancelled or failed -60006 (engine 2584566)"), at: t0 + 3)
            checkEqual(dialogs(correlator.handle(event(securityAgentTouchID(rid: 807)), at: t0 + 3.1)).map(\.authorizationsOnScreen), [shown])
            checkEqual(dialogs(correlator.handle(event(securityAgentTouchID(rid: 808)), at: t0 + 6)).map(\.authorizationsOnScreen), [[]])
        }
        test("authorization: a Touch ID dialog coreauthd draws also records the authorization dialogs on screen") {
            let correlator = Correlator()
            _ = correlator.handle(event(authorizationRequest("/a", pid: 7, engine: 1)), at: t0)
            let shown = dialogs(correlator.handle(event(mechanism("builtin:authenticate", engine: 1)), at: t0))
            checkEqual(dialogs(correlator.handle(event(showing(9, pid: 5)), at: t0)).map(\.authorizationsOnScreen), [shown])
        }
    }

    static func passwordCorrelation() {
        test("sudo: its prompt opens with its line, and closes when opendirectoryd checks the password typed") {
            let correlator = Correlator()
            let shown = dialogs(correlator.handle(event(sudoPrompt(), at: "ts", pid: 74306), at: t0))
            checkEqual(shown, [Dialog(timestamp: "ts", pid: 74306, name: nil, reason: nil, matchedBy: .nothing,
                                      kind: .terminalPassword, key: .passwordPrompt(74306), account: "example-user")])
            checkEqual(correlator.promptPids, [74306])
            checkEqual(correlator.handle(event(sudoPrompt(), pid: 74306), at: t0 + 1), [])
            checkEqual(correlator.handle(event(directoryRequest(pid: 74306, process: "sudo"), at: "typed"), at: t0 + 5),
                       [.closed(shown[0], timestamp: "typed")])
            checkEqual(correlator.promptPids, [])
            // sudo's second request for the same password.
            checkEqual(correlator.handle(event(directoryRequest(pid: 74306, process: "sudo", request: "ODRecordVerifyPasswordExtended")), at: t0 + 5), [])
            // A wrong password: sudo asks again.
            let again = dialogs(correlator.handle(event(sudoPrompt(), pid: 74306), at: t0 + 8))
            checkEqual(again.map(\.key), [.passwordPrompt(74306)])
            checkEqual(closed(correlator.handle(event(directoryRequest(pid: 74306, process: "sudo")), at: t0 + 12)), again)
        }
        test("sudo: a prompt ends when sudo exits, once") {
            let correlator = Correlator()
            let shown = dialogs(correlator.handle(event(sudoPrompt(), pid: 5), at: t0))
            _ = correlator.handle(event(sudoPrompt(), pid: 6), at: t0)
            checkEqual(correlator.promptPids, [5, 6])
            checkEqual(correlator.promptEnded(pid: 5, at: "gone"), [.closed(shown[0], timestamp: "gone")])
            checkEqual(correlator.promptEnded(pid: 5, at: "gone"), [])
            checkEqual(correlator.promptPids, [6])
            checkEqual(correlator.expire(at: t0 + 7200), [])
            checkEqual(correlator.promptPids, [6])
        }
        test("sudo: a prompt line without a pid can't be tied to a process") {
            let found = Correlator().handle(event(sudoPrompt()), at: t0)
            checkEqual(dialogs(found), [])
            checkEqual(problems(found).count, 1)
            if case .problem(let key, let text) = found.first {
                checkEqual(key, nil)
                check(text.hasPrefix("sudo is asking for a password in a terminal"), text)
            }
        }
        test("password check: one report per process, every ten seconds at most") {
            let correlator = Correlator()
            let shown = dialogs(correlator.handle(event(directoryRequest(pid: 7, process: "dscl"), at: "ts"), at: t0))
            checkEqual(shown, [Dialog(timestamp: "ts", pid: 7, name: "dscl", reason: nil, matchedBy: .nothing,
                                      kind: .passwordCheck, check: "ODRecordVerifyPassword")])
            checkEqual(correlator.handle(event(directoryRequest(pid: 7, process: "dscl", request: "ODNodeSetCredentials")), at: t0 + 9), [])
            checkEqual(dialogs(correlator.handle(event(directoryRequest(pid: 8, process: "su")), at: t0 + 9)).map(\.pid), [8])
            // A process that keeps checking every few seconds stays one report.
            checkEqual(correlator.handle(event(directoryRequest(pid: 7, process: "dscl")), at: t0 + 18), [])
            _ = correlator.expire(at: t0 + 60)
            checkEqual(dialogs(correlator.handle(event(directoryRequest(pid: 7, process: "dscl")), at: t0 + 60)).map(\.pid), [7])
        }
        test("password given to authd: tied to its request by engine, accepted or rejected") {
            let correlator = Correlator()
            _ = correlator.handle(event(authorizationRequest("/usr/bin/osascript", pid: 51460, engine: 2588821)), at: t0)
            let rejected = dialogs(correlator.handle(event(checkpwFailed(user: "nobody", engine: 2588821), at: "ts"), at: t0 + 2))
            checkEqual(rejected, [Dialog(timestamp: "ts", pid: 51460, name: "/usr/bin/osascript", reason: nil, matchedBy: .nothing,
                                         kind: .passwordHandover, rights: ["system.privilege.admin"], account: "nobody", accepted: false)])
            _ = correlator.handle(event(authorizationRequest("/tmp/x", pid: 9, engine: 3)), at: t0)
            checkEqual(dialogs(correlator.handle(event(checkpwSucceeded(user: "admin", engine: 3)), at: t0 + 1)).map(\.accepted), [true])
            // No dialog: the request doesn't become one, and nothing closes.
            checkEqual(correlator.handle(event(mechanism("builtin:reset-password,privileged", engine: 3)), at: t0 + 1), [])
            checkEqual(correlator.handle(event(authorized("system.privilege.admin", engine: 3)), at: t0 + 1), [])
        }
        test("password given to authd: without its request, the program is unknown") {
            let found = Correlator().handle(event(checkpwSucceeded(user: "admin", engine: 3)), at: t0)
            checkEqual(dialogs(found), [])
            if case .problem(let key, let text) = found.first {
                checkEqual(key, nil)
                check(text.hasPrefix(#"A program gave authd the password of "admin" itself, without a dialog, and authd accepted it"#), text)
            } else {
                check(false, "\(found)")
            }
        }
        test("unreadable password lines are problems, every time") {
            let correlator = Correlator()
            let lines = [
                "engine x: checkpw() returned -2; failed to authenticate user nobody (uid 1).",
                "checkpw() succeeded, creating credential for user nobody",
                "UID: 501, EUID: 501, PID: x, PROC: dscl ODRecordVerifyPassword request, NodeID: 1",
            ]
            for line in lines + lines {
                let found = correlator.handle(event(line), at: t0)
                checkEqual(found.count, 1)
                if case .problem(let key, _) = found.first { checkEqual(key, nil) } else { check(false, "\(found)") }
            }
        }
    }

    static func closing() {
        test("closing: a Touch ID dialog closes with its own request, once") {
            let correlator = Correlator()
            _ = correlator.handle(event(showing(1, pid: 5)), at: t0)
            let other = dialogs(correlator.handle(event(showing(2, pid: 6)), at: t0))
            checkEqual(correlator.handle(event("RemoteUI completed rid: 3"), at: t0), [])
            checkEqual(correlator.handle(event("RemoteUI completed rid: 2", at: "end"), at: t0 + 1), [.closed(other[0], timestamp: "end")])
            checkEqual(correlator.handle(event("RemoteUI completed rid: 2"), at: t0 + 1), [])
            checkEqual(closed(correlator.handle(event("RemoteUI completed rid: 1"), at: t0 + 600)).map(\.pid), [5])
        }
        test("closing: a dialog without a request id, or drawn by the program, never closes") {
            let correlator = Correlator()
            checkEqual(dialogs(correlator.handle(event("showing UI: <Other pid: 7>"), at: t0)).map(\.key), [nil])
            let own = "evaluatePolicy:1 options:{\n    1023 = 0;\n}, uiDelegate:1 on ContextProxy[729:0:171:4093] rid:740"
            checkEqual(dialogs(correlator.handle(event(own), at: t0)).map(\.key), [nil])
            checkEqual(correlator.handle(event("RemoteUI completed rid: 740"), at: t0), [])
        }
        test("closing: a keychain dialog closes when its SecurityAgent query ends on its thread") {
            let correlator = Correlator()
            let shown = dialogs(correlator.handle(event(keychainPrompt("/usr/bin/security", pid: 5), thread: 4), at: t0))
            _ = correlator.handle(event(agentQuery, thread: 4), at: t0)
            checkEqual(correlator.handle(event(agentQueryEnd, thread: 9), at: t0 + 1), [])
            checkEqual(correlator.handle(event("SecurityAgentXPCQuery(0x1) dying", thread: 4), at: t0 + 1), [])
            checkEqual(correlator.handle(event(agentQueryEnd, at: "end", thread: 4), at: t0 + 1), [.closed(shown[0], timestamp: "end")])
            checkEqual(correlator.handle(event(agentQueryEnd, thread: 4), at: t0 + 1), [])
        }
        test("closing: a SecurityAgent query that no known prompt explains closes nothing") {
            let correlator = Correlator()
            _ = correlator.handle(event(agentQuery, thread: 4), at: t0)
            checkEqual(correlator.handle(event(agentQueryEnd, thread: 4), at: t0), [])
            _ = correlator.handle(event(keychainPrompt("/tmp/x(1); ACL: y", pid: 66), thread: 3), at: t0)
            _ = correlator.handle(event(agentQuery, thread: 3), at: t0)
            checkEqual(correlator.handle(event(agentQueryEnd, thread: 3), at: t0), [])
        }
        test("closing: a keychain prompt ending before its SecurityAgent query starts closes nothing") {
            let correlator = Correlator()
            _ = correlator.handle(event(keychainPrompt("/usr/bin/security", pid: 5), thread: 4), at: t0)
            checkEqual(correlator.handle(event(agentQueryEnd, thread: 4), at: t0), [])
        }
        test("closing: a new prompt on the thread replaces the one it tracked") {
            let correlator = Correlator()
            _ = correlator.handle(event(keychainPrompt("/a", pid: 1), thread: 4), at: t0)
            _ = correlator.handle(event(agentQuery, thread: 4), at: t0)
            _ = correlator.handle(event(keychainPrompt("/tmp/x(1); ACL: y", pid: 66), thread: 4), at: t0 + 60)
            _ = correlator.handle(event(agentQuery, thread: 4), at: t0 + 60)
            checkEqual(correlator.handle(event(agentQueryEnd, thread: 4), at: t0 + 61), [])
            let second = dialogs(correlator.handle(event(keychainPrompt("/b", pid: 2), thread: 4), at: t0 + 120))
            _ = correlator.handle(event(agentQuery, thread: 4), at: t0 + 120)
            checkEqual(closed(correlator.handle(event(agentQueryEnd, thread: 4), at: t0 + 121)), second)
        }
        test("closing: the report names the dialog, and the window knows which dialog it is about") {
            let dialog = Dialog(timestamp: "2026-12-09 10:14:57.801541+0100", pid: 63264, name: "/usr/bin/security", reason: nil,
                                matchedBy: .nothing, kind: .keychain, key: .securitydThread(4))
            checkEqual(dialogReport(dialog, chain: Chain(), approved: approvedList, agents: agents).dialog, .securitydThread(4))
            checkEqual(plainText(closedReport(dialog, timestamp: "2026-12-09 10:16:25.430918+0100")),
                       "==== 10:16:25  Keychain access dialog for pid 63264 closed (shown at 10:14:57) ====")
        }
    }

    static func chains() {
        test("chain: up to launchd, with every command line") {
            let chain = walkChain(from: 700, in: claudeChain)
            checkEqual(chain.entries.map(\.pid), [700, 650, 600, 500, 400, 965, 1])
            checkEqual(chain.entries.first?.command, "target/debug/example-tool read TOKEN")
            checkEqual(chain.entries[4].facts?.uid, 0)
            checkEqual(chain.notes, [])
            checkEqual(chain.gap, nil)
        }
        test("chain: a parent that exits while the chain is read ends it, unless the history recorded it") {
            let fake = FakeProcesses(table: [
                2: FakeProcess(ppid: 3, executable: "/x", command: "x", parentVersion: 30),
                1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
            ])
            let chain = walkChain(from: 2, in: fake)
            checkEqual(chain.entries.map(\.pid), [2, 3])
            checkEqual(chain.entries[1].facts, nil)
            checkEqual(chain.gap, .parentExited(2))
            var recorded = fake
            recorded.history[30] = recordedProcess(3, version: 30, parentVersion: 1, executable: "/bin/sh", command: "sh -c x")
            let rebuilt = walkChain(from: 2, in: recorded)
            checkEqual(rebuilt.entries.map(\.pid), [2, 3, 1])
            checkEqual(rebuilt.entries.map(\.exited), [false, true, false])
            checkEqual(rebuilt.entries[1].command, "sh -c x")
            checkEqual(rebuilt.gap, nil)
            checkEqual(rebuilt.rebuilt, 2)
        }
        test("chain: past a parent that exited, with the processes the history recorded") {
            var fake = detachedChain
            // Another program got the shell's pid since.
            fake.table[650] = FakeProcess(ppid: 1, started: 90, executable: "/usr/bin/other", command: "other", uniqueID: 9)
            let chain = walkChain(from: 700, in: fake)
            checkEqual(chain.entries.map(\.pid), [700, 650, 600, 500, 400, 965, 1])
            checkEqual(chain.entries.map(\.exited), [false, true, false, false, false, false, false])
            checkEqual(chain.entries[1].command, "/bin/zsh -c nohup example-tool read TOKEN &")
            checkEqual(chain.entries[1].executable, "/bin/zsh")
            checkEqual(chain.entries[2].command, "claude")
            checkEqual(chain.gap, nil)
            checkEqual(chain.rebuilt, 700)
            checkEqual(chain.notes, [])
        }
        test("chain: a recorded parent that still runs is read from the kernel") {
            var fake = detachedChain
            fake.table[650] = FakeProcess(ppid: 600, started: 65, executable: "/bin/zsh", command: "-zsh now", version: 6501, uniqueID: 6_500_000)
            let chain = walkChain(from: 700, in: fake)
            checkEqual(chain.entries.map(\.pid), [700, 650, 600, 500, 400, 965, 1])
            checkEqual(chain.entries.map(\.exited), [false, false, false, false, false, false, false])
            checkEqual(chain.entries[1].command, "-zsh now")
            checkEqual(chain.rebuilt, nil)
        }
        test("chain: a parent that exited without a record leaves a gap") {
            var fake = detachedChain
            fake.history = [:]
            let chain = walkChain(from: 700, in: fake)
            checkEqual(chain.entries.map(\.pid), [700, 1])
            checkEqual(chain.gap, .parentExited(700))
            checkEqual(chain.rebuilt, nil)
            checkEqual(chain.notes, [])
            // The history saw the shell only after its own parent had exited.
            var deeper = detachedChain
            deeper.history[6500]?.identity.parentVersion = 6400
            deeper.history[6500]?.ppid = 1
            let cut = walkChain(from: 700, in: deeper)
            checkEqual(cut.entries.map(\.pid), [700, 650, 1])
            checkEqual(cut.gap, .parentExited(650))
            checkEqual(cut.rebuilt, 700)
        }
        test("chain: from a process that exited, with what the history recorded while it ran") {
            let now = Date().timeIntervalSince1970
            var fake = claudeChain
            fake.table[700] = nil
            var dscl = recordedProcess(700, version: 7000, parentVersion: 500, ppid: 500, started: 70,
                                       executable: "/usr/bin/dscl", command: "dscl . -authonly nobody x")
            dscl.code = CodeIdentity(cdhash: "ef", valid: true, platform: true)
            dscl.exited = now - 1
            fake.history[7000] = dscl
            // An older process that had the same pid.
            fake.history[6900] = recordedProcess(700, version: 6900, parentVersion: 1, started: 10, executable: "/old", command: "old")
            let chain = walkChain(from: 700, in: fake)
            checkEqual(chain.entries.map(\.pid), [700, 500, 400, 965, 1])
            checkEqual(chain.entries.map(\.exited), [true, false, false, false, false])
            checkEqual(chain.entries[0].command, "dscl . -authonly nobody x")
            checkEqual(chain.entries[0].executable, "/usr/bin/dscl")
            checkEqual(chain.entries[0].code, dscl.code)
            checkEqual(chain.entries[0].signature, nil)
            checkEqual(chain.rebuilt, nil)
            checkEqual(chain.gap, nil)
            checkEqual(chain.notes, ["pid 700 had exited when the watcher looked: its line shows what the watcher saw while it ran."])
            let lines = chainLines(chain, flagged: nil, agents: [])
            checkEqual(lines.first, Line("    700  dscl . -authonly nobody x  (exited)", .plain))
            // A zombie: the kernel gives its start time, but no program, code or versions.
            var zombie = fake
            zombie.table[700] = FakeProcess(ppid: 500, started: 70, hidesIdentity: true)
            let unreaped = walkChain(from: 700, in: zombie)
            checkEqual(unreaped.entries.map(\.pid), [700, 500, 400, 965, 1])
            checkEqual(unreaped.entries.first?.exited, true)
            checkEqual(unreaped.entries.first?.code, dscl.code)
            checkEqual(unreaped.entries.first?.command, "dscl . -authonly nobody x")
            // Another process, started later with the same pid, is read from the kernel.
            zombie.table[700]?.started = 71
            checkEqual(walkChain(from: 700, in: zombie).entries.first?.exited, false)
            // A record from over a minute ago is of an older process with that pid.
            var stale = fake
            stale.history[7000]?.exited = now - 120
            checkEqual(walkChain(from: 700, in: stale).entries.map(\.pid), [700])
            checkEqual(walkChain(from: 700, in: stale).entries.first?.facts, nil)
            // Outside macOS, its signature is read from its file, against the code it ran.
            fake.history[7000]?.code = otherBuild
            fake.table[9] = FakeProcess(ppid: 1, executable: "/usr/bin/dscl", signature: .success(FileSignature(cdhash: otherBuild.cdhash, signer: nil)))
            check(walkChain(from: 700, in: fake).entries[0].signature != nil)
        }
        test("chain: a process that is exiting gets the command line the history read, for the same program") {
            let macOS = CodeIdentity(cdhash: "ef", valid: true, platform: true)
            var fake = claudeChain
            fake.table[700] = FakeProcess(ppid: 500, started: 70, executable: "/usr/bin/dscl", command: "(dscl)", code: macOS,
                                          version: 7000, uniqueID: 7_000_000)
            fake.history[7000] = recordedProcess(700, version: 7000, parentVersion: 500, ppid: 500, started: 70,
                                                 executable: "/usr/bin/dscl", command: "dscl . -authonly nobody x")
            let chain = walkChain(from: 700, in: fake)
            checkEqual(chain.entries.first?.command, "dscl . -authonly nobody x")
            checkEqual(chain.entries.first?.exited, false)
            checkEqual(chain.entries.first?.code, macOS)
            fake.table[700]?.command = nil
            checkEqual(walkChain(from: 700, in: fake).entries.first?.command, "dscl . -authonly nobody x")
            // The history saw it before it ran dscl: its command line then was another program's.
            fake.history[7000]?.executable = "/bin/sh"
            checkEqual(walkChain(from: 700, in: fake).entries.first?.command, nil)
            fake.history[7000]?.executable = "/usr/bin/dscl"
            fake.table[700]?.uniqueID = 1
            checkEqual(walkChain(from: 700, in: fake).entries.first?.command, nil)
            // A command line it can read is the kernel's, whatever the history recorded.
            fake.table[700]?.uniqueID = 7_000_000
            fake.table[700]?.command = "dscl . -read /Users/x"
            checkEqual(walkChain(from: 700, in: fake).entries.first?.command, "dscl . -read /Users/x")
            check(isPlaceholderCommand("(Google Chrome H)") && isPlaceholderCommand("<defunct>") && !isPlaceholderCommand("dscl (x)"))
        }
        test("chain: from a process that exited, a parent that left first is a parent that exited") {
            let now = Date().timeIntervalSince1970
            var fake = detachedChain
            fake.table[700] = nil
            var tool = recordedProcess(700, version: 7000, parentVersion: 6500, ppid: 650, started: 70,
                                       executable: approvedTool, command: "example-tool read TOKEN")
            tool.exited = now - 1
            fake.history[7000] = tool
            fake.history[6500]?.exited = now - 5
            let chain = walkChain(from: 700, in: fake)
            checkEqual(chain.entries.map(\.pid), [700, 650, 600, 500, 400, 965, 1])
            checkEqual(chain.rebuilt, 700)
            checkEqual(chainLines(chain, flagged: nil, agents: []).filter { $0.style == .warning }.map(\.text),
                       ["    650  /bin/zsh -c nohup example-tool read TOKEN &  (exited)"])
            // The shell that ran it ended after it, with its command: nothing left early.
            fake.history[6500]?.exited = now
            let together = walkChain(from: 700, in: fake)
            checkEqual(together.entries.map(\.pid), [700, 650, 600, 500, 400, 965, 1])
            checkEqual(together.rebuilt, nil)
            checkEqual(chainLines(together, flagged: nil, agents: []).filter { $0.style == .warning }, [])
        }
        test("chain: from a process that exited, started by launchd or without a record") {
            var fake = FakeProcesses(table: [1: FakeProcess(ppid: 0, uid: 0, started: 1)])
            checkEqual(walkChain(from: 40, in: fake).entries.map(\.pid), [40])
            checkEqual(walkChain(from: 40, in: fake).notes, ["pid 40 has exited, so the chain stops there."])
            var agent = recordedProcess(40, version: 400, parentVersion: 1, started: 5, executable: "/x", command: "x")
            agent.exited = Date().timeIntervalSince1970
            fake.history[400] = agent
            let chain = walkChain(from: 40, in: fake)
            checkEqual(chain.entries.map(\.pid), [40, 1])
            checkEqual(chain.gap, .startedByLaunchd(40))
            fake.history[400]?.identity.parentVersion = 77
            checkEqual(walkChain(from: 40, in: fake).gap, .parentExited(40))
        }
        test("chain: a loop stops") {
            let chain = walkChain(from: 10, in: FakeProcesses(table: [10: FakeProcess(ppid: 11), 11: FakeProcess(ppid: 10)]))
            checkEqual(chain.entries.map(\.pid), [10, 11])
            check(chain.notes.contains { $0.contains("loops") }, "\(chain.notes)")
            var history = FakeProcesses(table: [10: FakeProcess(ppid: 1, parentVersion: 50), 1: FakeProcess(ppid: 0)])
            history.history[50] = recordedProcess(5, version: 50, parentVersion: 50, executable: "/x", command: "x")
            checkEqual(walkChain(from: 10, in: history).entries.map(\.pid), [10, 5, 1])
        }
        test("chain: a parent younger than its child is called out as a reused pid") {
            let chain = walkChain(from: 20, in: FakeProcesses(table: [
                20: FakeProcess(ppid: 21, started: 100), 21: FakeProcess(ppid: 1, started: 200), 1: FakeProcess(ppid: 0, started: 1),
            ]))
            check(chain.notes.contains { $0.contains("reused") }, "\(chain.notes)")
        }
        test("chain: launchd started the program, or the kernel didn't say") {
            var fake = FakeProcesses(table: [30: FakeProcess(ppid: 1, started: 5), 1: FakeProcess(ppid: 0, started: 1)])
            checkEqual(walkChain(from: 30, in: fake).gap, .startedByLaunchd(30))
            checkEqual(walkChain(from: 30, in: fake).notes, [])
            fake.table[30]?.hidesIdentity = true
            checkEqual(walkChain(from: 30, in: fake).gap, .unknownParent(30))
            fake.table[1]?.hidesIdentity = true
            fake.table[30]?.hidesIdentity = false
            checkEqual(walkChain(from: 30, in: fake).gap, .unknownParent(30))
        }
    }

    static func approvedLists() {
        let directory = FileFacts(uid: 0, mode: 0o040755)
        let tree: [String: FileFacts] = [
            "/": directory, "/Library": directory, "/Library/Application Support": FileFacts(uid: 0, mode: 0o040755),
            "/Library/Application Support/touchid-watcher": directory, approvedListPath: FileFacts(uid: 0, mode: 0o100644),
        ]
        func lookup(_ table: [String: FileFacts]) -> FileLookup { { table[$0] } }
        func changed(_ path: String, _ facts: FileFacts?) -> FileLookup {
            var table = tree
            table[path] = facts
            return lookup(table)
        }
        let everythingRoot: FileLookup = { FileManager.default.fileExists(atPath: $0) ? FileFacts(uid: 0, mode: 0o100644) : nil }

        test("protection: root's file in root's folders passes") {
            checkEqual(protectionProblem(approvedListPath, lookup: lookup(tree)), nil)
        }
        test("protection: anything you could change fails") {
            let cases: [(String, FileFacts?, String)] = [
                (approvedListPath, FileFacts(uid: getuid(), mode: 0o100644), "not root"),
                (approvedListPath, FileFacts(uid: 0, mode: 0o100666), "written by others"),
                ("/Library/Application Support/touchid-watcher", FileFacts(uid: 0, mode: 0o040775), "written by others"),
                ("/Library/Application Support", FileFacts(uid: getuid(), mode: 0o040755), "not root"),
                ("/Library", FileFacts(uid: 0, mode: 0o120755), "symbolic link"),
                ("/Library", nil, "doesn't exist"),
            ]
            for (path, facts, expected) in cases {
                let problem = protectionProblem(approvedListPath, lookup: changed(path, facts))
                check(problem?.contains(expected) == true, "\(path): \(problem ?? "nil")")
            }
        }
        test("approved list: a missing list approves nothing, quietly") {
            checkEqual(loadApprovals("/no/such/approved.json"), ApprovedList())
        }
        test("approved list: an unprotected list approves nothing and says why") {
            let list = loadApprovals(approvedListPath, lookup: changed(approvedListPath, FileFacts(uid: getuid(), mode: 0o100644)))
            checkEqual(list.approvals, [])
            check(list.problem?.contains("can't be trusted") == true, list.problem ?? "nil")
        }
        test("approved list: saved and read back, replacing the file whole") {
            let folder = NSTemporaryDirectory() + "touchid-watcher-test-\(getpid())"
            try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(atPath: folder) }
            let file = folder + "/approved.json"
            try saveApprovals(approvedList.approvals, to: file, lookup: everythingRoot)
            checkEqual(loadApprovals(file, lookup: everythingRoot), approvedList)
            checkEqual(fileFacts(file).map { $0.mode & 0o777 }, 0o644)
            checkEqual(try FileManager.default.contentsOfDirectory(atPath: folder), ["approved.json"])
            try Data("{ nope".utf8).write(to: URL(fileURLWithPath: file))
            check(loadApprovals(file, lookup: everythingRoot).problem?.contains("can't be read") == true)
        }
        test("approved list: never written into a folder you own") {
            let folder = NSTemporaryDirectory() + "touchid-watcher-test-\(getpid())"
            try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(atPath: folder) }
            do {
                try saveApprovals([], to: folder + "/approved.json")
                check(false, "saved into \(folder)")
            } catch {
                check("\(error)".contains("won't write"), "\(error)")
            }
        }
        test("approved list: a new approval replaces the one for the same path") {
            let old = Approval(cdhash: "1", path: "/a", approved: "t1")
            let other = Approval(cdhash: "2", path: "/b", approved: "t1")
            let new = Approval(cdhash: "3", path: "/a", approved: "t2")
            checkEqual(approving(new, in: [old, other]), [other, new])
        }
        test("paths get ~ expanded and symlinks resolved, keeping a trailing /") {
            checkEqual(canonicalPath("~/no-such-dir/x/"), "\(home)/no-such-dir/x/")
            checkEqual(canonicalPath("/tmp"), "/private/tmp")
            checkEqual(canonicalPath("/tmp/no-such-file"), "/private/tmp/no-such-file")
            checkEqual(canonicalPath("/no-such-dir/x"), "/no-such-dir/x")
        }
    }

    static func assessments() {
        test("assessment: an approved build, run by Claude Code") {
            let chain = walkChain(from: 700, in: claudeChain)
            let result = assess(code: chain.entries.first?.code, signature: chain.entries.first?.signature, chain: chain,
                                approvals: approvedList.approvals, agents: agents)
            checkEqual(result, Assessment(partOfMacOS: false, approval: approvedList.approvals.first,
                                          agents: [AgentInChain(pid: 600, name: "Claude Code")]))
            check(!result.unapproved)
        }
        test("assessment: only valid code that is part of macOS or approved passes") {
            let macOS = CodeIdentity(cdhash: "ef", valid: true, platform: true)
            check(!assess(code: macOS, signature: nil, chain: Chain(), approvals: [], agents: agents).unapproved)
            check(!assess(code: approvedBuild, signature: .notAppleIssued, chain: Chain(), approvals: approvedList.approvals, agents: agents).unapproved)
            let invalid = CodeIdentity(cdhash: approvedBuild.cdhash, valid: false)
            let invalidMacOS = CodeIdentity(cdhash: "ef", valid: false, platform: true)
            for code in [otherBuild, invalid, invalidMacOS, nil] {
                let result = assess(code: code, signature: .notAppleIssued, chain: Chain(), approvals: approvedList.approvals, agents: agents)
                check(result.unapproved, "\(String(describing: code))")
            }
        }
        test("assessment: a program signed with a Developer ID or App Store certificate passes without approval") {
            let signed = assess(code: chromeBuild, signature: .signed(google), chain: Chain(), approvals: [], agents: agents)
            checkEqual(signed, Assessment(partOfMacOS: false, approval: nil, signer: google, agents: []))
            check(!signed.unapproved)
            let invalid = CodeIdentity(cdhash: chromeBuild.cdhash, valid: false)
            check(assess(code: invalid, signature: .signed(google), chain: Chain(), approvals: [], agents: agents).unapproved, "invalid code")
            check(assess(code: nil, signature: .signed(google), chain: Chain(), approvals: [], agents: agents).unapproved, "unknown code")
            for signature: Signature? in [.notAppleIssued, .unknown("x"), nil] {
                check(assess(code: chromeBuild, signature: signature, chain: Chain(), approvals: [], agents: agents).unapproved,
                      "\(String(describing: signature))")
            }
        }
        test("signature: the file's, only when it is the code the kernel runs") {
            let signedFile = FileSignature(cdhash: chromeBuild.cdhash, signer: google)
            checkEqual(runningSignature(code: chromeBuild, file: .success(signedFile)), .signed(google))
            checkEqual(runningSignature(code: chromeBuild, file: .success(FileSignature(cdhash: chromeBuild.cdhash, signer: nil))),
                       .notAppleIssued)
            checkEqual(runningSignature(code: otherBuild, file: .success(signedFile)),
                       .unknown("its file is no longer the code that runs"))
            checkEqual(runningSignature(code: CodeIdentity(cdhash: chromeBuild.cdhash, valid: false), file: .success(signedFile)),
                       .unknown("the kernel no longer considers its code valid"))
            checkEqual(runningSignature(code: nil, file: .success(signedFile)), .unknown("the kernel couldn't say which code runs"))
            checkEqual(runningSignature(code: chromeBuild, file: nil), .unknown("its executable's path is unknown"))
            checkEqual(runningSignature(code: chromeBuild, file: .failure(WatcherError("gone"))),
                       .unknown("its file's signature couldn't be read: gone"))
        }
        test("signature: read for the program that asked only, unless it is part of macOS") {
            let table = FakeProcesses(table: [
                91311: FakeProcess(ppid: 50, executable: chromeClone, command: "Google Chrome", code: chromeBuild,
                                   signature: .success(FileSignature(cdhash: chromeBuild.cdhash, signer: google))),
                50: FakeProcess(ppid: 1, executable: "/Applications/Parent.app/Contents/MacOS/Parent", command: "Parent", code: chromeBuild,
                                signature: .success(FileSignature(cdhash: chromeBuild.cdhash, signer: google))),
                9: FakeProcess(ppid: 1, executable: "/usr/bin/sudo", command: "sudo", code: CodeIdentity(cdhash: "ef", valid: true, platform: true),
                               signature: .success(FileSignature(cdhash: "ef", signer: nil))),
                1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
            ])
            checkEqual(walkChain(from: 91311, in: table).entries.map(\.signature), [.signed(google), nil, nil])
            checkEqual(walkChain(from: 9, in: table).entries.first?.signature, nil)
        }
        test("assessment: an agent prefix matches only inside its folder") {
            checkEqual(knownAgent("\(home)/.local/share/claude/versions/2.1.335", in: agents), "Claude Code")
            checkEqual(knownAgent("\(home)/.local/share/claude/versions-not/2.1.335", in: agents), nil)
            checkEqual(builtInAgents(home: "/Users/x"), [KnownAgent(name: "Claude Code", executablePrefix: "/Users/x/.local/share/claude/versions/")])
        }
    }

    static func reports() {
        test("visible text escapes what could rewrite or hide the output") {
            checkEqual(visible("\u{1b}[2Jclean"), "\\u{1b}[2Jclean")
            checkEqual(visible("evil\u{202e}txt.app"), "evil\\u{202e}txt.app")
            checkEqual(visible("a\nb\u{3000}c"), "a\\u{a}b\\u{3000}c")
            checkEqual(visible("Touch\u{a0}ID"), "Touch\u{a0}ID")
            checkEqual(visible("café ◀ 😀"), "café ◀ 😀")
        }
        test("report: an unapproved build and a known agent are highlighted") {
            var fake = claudeChain
            fake.table[700]?.executable = "/private/tmp/example-tool"
            fake.table[700]?.code = otherBuild
            fake.table[700]?.signature = .success(FileSignature(cdhash: otherBuild.cdhash, signer: nil))
            let dialog = Dialog(timestamp: "2026-12-03 11:21:09.982287+0100", pid: 700, name: "example-tool", reason: "read TOKEN for app", matchedBy: .requestID)
            let report = dialogReport(dialog, chain: walkChain(from: 700, in: fake), approved: approvedList, agents: agents)
            let text = plainText(report)
            check(report.title.hasPrefix("⚠ Touch ID dialog: example-tool (pid 700)"), report.title)
            check(text.hasPrefix("==== 11:21:09  Touch ID / password dialog for pid 700 ===="), text)
            check(text.contains(#"Reason:          "read TOKEN for app""#), text)
            check(report.lines.contains(Line("Code hash:       \(otherBuild.cdhash)  (from the kernel: the code that runs)", .field)))
            check(report.lines.contains(Line("Signed by:       no Developer ID or Mac App Store certificate", .field)))
            check(report.lines.contains(Line("⚠ NOT AN APPROVED BUILD: the program that asked is not part of macOS, not signed with a Developer ID or Mac App Store certificate, and not a build you approved.", .warning)))
            check(report.lines.contains(Line("    program:  /private/tmp/example-tool", .warning)))
            check(report.lines.contains(Line("⚠ KNOWN AGENT IN CHAIN: Claude Code, pid 600", .agent)))
            check(report.lines.contains(Line("    700  target/debug/example-tool read TOKEN", .warning)))
            check(report.lines.contains(Line("         executable: /private/tmp/example-tool", .warning)))
            check(report.lines.contains(Line("    600  claude  ◀ Claude Code", .agent)))
            check(report.lines.contains(Line("    400  login -pfl user /bin/bash -c exec -la zsh /bin/zsh  [root]", .plain)))
            check(report.lines.contains(Line("      1  /sbin/launchd  [root]", .plain)))
            check(!text.contains("executable: /sbin/launchd"), "same path shown twice")
            check(!text.contains("No build is approved yet"), text)
        }
        test("report: an approved build from Terminal has no warnings") {
            let terminal = FakeProcesses(table: [
                55989: FakeProcess(ppid: 70160, started: 5, executable: approvedTool, command: "target/debug/example-tool set app TOKEN", code: approvedBuild),
                70160: FakeProcess(ppid: 1, started: 4, executable: "/bin/zsh", command: "-zsh"),
                1: FakeProcess(ppid: 0, uid: 0, started: 1, executable: "/sbin/launchd", command: "/sbin/launchd"),
            ])
            let dialog = Dialog(timestamp: "", pid: 55989, name: "example-tool", reason: "store TOKEN for app", matchedBy: .requestID)
            let report = dialogReport(dialog, chain: walkChain(from: 55989, in: terminal), approved: approvedList, agents: agents)
            check(!report.lines.contains { $0.style == .warning || $0.style == .agent }, plainText(report))
            check(report.lines.contains(Line("Approved build: approved 2026-12-03 12:30 as \(approvedTool)", .plain)))
            check(!report.title.hasPrefix("⚠"))
        }
        test("report: invalid code, no approvals yet, an untrusted list") {
            let one = FakeProcesses(table: [5: FakeProcess(ppid: 1, executable: "/x/example-tool", command: "/x/example-tool",
                                                          code: CodeIdentity(cdhash: approvedBuild.cdhash, valid: false))])
            let dialog = Dialog(timestamp: "", pid: 5, name: "example-tool", reason: nil, matchedBy: .nothing)
            let invalid = plainText(dialogReport(dialog, chain: walkChain(from: 5, in: one), approved: approvedList, agents: agents))
            check(invalid.contains("but the kernel no longer considers this code valid") && invalid.contains("NOT AN APPROVED BUILD"), invalid)
            let none = plainText(dialogReport(dialog, chain: Chain(), approved: ApprovedList(), agents: agents))
            check(none.contains("No build is approved yet.") && none.contains("Code hash:       unreadable"), none)
            let untrusted = dialogReport(dialog, chain: Chain(), approved: ApprovedList(problem: "The approved list can't be trusted (x)"), agents: agents)
            check(untrusted.lines.contains(Line("⚠ The approved list can't be trusted (x)", .warning)), plainText(untrusted))
            check(untrusted.title.hasPrefix("⚠"))
        }
        test("report: a program that is part of macOS gets no verdict") {
            let sudo = FakeProcesses(table: [
                9: FakeProcess(ppid: 1, uid: 0, executable: "/usr/bin/sudo", command: "sudo true",
                               code: CodeIdentity(cdhash: "ef", valid: true, platform: true)),
                1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
            ])
            let dialog = Dialog(timestamp: "", pid: 9, name: "sudo", reason: "sudo wants to make changes", matchedBy: .requestID)
            let report = dialogReport(dialog, chain: walkChain(from: 9, in: sudo), approved: approvedList, agents: agents)
            check(!report.lines.contains { $0.style == .warning || $0.text.hasPrefix("Approved") }, plainText(report))
            check(report.lines.contains(Line("Part of macOS:   yes  (from the kernel)", .field)))
            check(!report.lines.contains { $0.text.hasPrefix("Signed by:") }, plainText(report))
            check(!report.title.hasPrefix("⚠"))
        }
        test("report: a program signed with a Developer ID gets no warning, and says who signed it") {
            func chain(_ code: CodeIdentity, _ file: FileSignature) -> Chain {
                walkChain(from: 91311, in: FakeProcesses(table: [
                    91311: FakeProcess(ppid: 1, executable: chromeClone, command: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --restart",
                                       code: code, signature: .success(file)),
                    1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
                ]))
            }
            let signedFile = FileSignature(cdhash: chromeBuild.cdhash, signer: google)
            let dialog = Dialog(timestamp: "", pid: 91311, name: "Google Chrome.app", reason: "fill in your password on example.com", matchedBy: .requestID)
            let report = dialogReport(dialog, chain: chain(chromeBuild, signedFile), approved: ApprovedList(), agents: agents)
            check(!report.lines.contains { $0.style == .warning }, plainText(report))
            check(report.lines.contains(Line("Signed by:       Developer ID Application: Google LLC (EQHXZ8M8AV), com.google.Chrome  (Apple-issued certificate, for the code that runs)", .field)), plainText(report))
            checkEqual(report.title, "Touch ID dialog: Google Chrome.app (pid 91311)")
            var own = dialog
            own.ownDialog = true
            let drawn = dialogReport(own, chain: chain(chromeBuild, signedFile), approved: ApprovedList(), agents: agents)
            check(!drawn.lines.contains { $0.style == .warning }, plainText(drawn))
            let store = Signer(kind: .appStore, certificate: "Apple Mac OS Application Signing", team: "ABCDE12345", identifier: "com.example.app")
            let storeReport = dialogReport(dialog, chain: chain(chromeBuild, FileSignature(cdhash: chromeBuild.cdhash, signer: store)),
                                           approved: ApprovedList(), agents: agents)
            check(storeReport.lines.contains(Line("Signed by:       Mac App Store, team ABCDE12345, com.example.app  (Apple-issued certificate, for the code that runs)", .field)), plainText(storeReport))
            let replaced = dialogReport(dialog, chain: chain(otherBuild, signedFile), approved: ApprovedList(), agents: agents)
            check(replaced.lines.contains(Line("Signed by:       unknown: its file is no longer the code that runs", .field)), plainText(replaced))
            check(plainText(replaced).contains("NOT AN APPROVED BUILD") && replaced.title.hasPrefix("⚠"), plainText(replaced))
        }
        test("report: any other program gets the verdict until approved, whatever its name and reason") {
            func chain(_ code: CodeIdentity) -> Chain {
                walkChain(from: 91311, in: FakeProcesses(table: [
                    91311: FakeProcess(ppid: 1, executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                                       command: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", code: code),
                    1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
                ]))
            }
            let dialog = Dialog(timestamp: "", pid: 91311, name: "Google Chrome.app", reason: "fill in your password on example.com", matchedBy: .requestID)
            let unapproved = dialogReport(dialog, chain: chain(otherBuild), approved: approvedList, agents: agents)
            check(plainText(unapproved).contains("NOT AN APPROVED BUILD"), plainText(unapproved))
            check(unapproved.lines.contains(Line("Part of macOS:   no  (from the kernel)", .field)))
            check(unapproved.title.hasPrefix("⚠"))
            // Approval spares the verdict, but launchd started it: nothing shows who asked.
            let approved = dialogReport(dialog, chain: chain(approvedBuild), approved: approvedList, agents: agents)
            checkEqual(warnings(approved), ["⚠ PROCESS CHAIN NOT CLEAR: " + ChainGap.startedByLaunchd(91311).explanation])
        }
        test("report: a dialog the program draws, from macOS or not") {
            let systemSettings = CodeIdentity(cdhash: "11", valid: true, platform: true)
            func chain(_ code: CodeIdentity?) -> Chain {
                walkChain(from: 4811, in: FakeProcesses(table: [
                    4811: FakeProcess(ppid: 1, executable: "/System/Library/ExtensionKit/Extensions/LoginItems.appex/Contents/MacOS/LoginItems",
                                      command: "/System/Library/ExtensionKit/Extensions/LoginItems.appex/Contents/MacOS/LoginItems", code: code),
                    1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
                ]))
            }
            let dialog = Dialog(timestamp: "", pid: 4811, name: nil, reason: nil, matchedBy: .requestID, ownDialog: true,
                                texts: ["1021": "Elementi login", "1029": "Usa Touch\u{a0}ID"])
            let apple = dialogReport(dialog, chain: chain(systemSettings), approved: approvedList, agents: agents)
            check(apple.lines.contains(Line("Drawn by:        the program itself, so what the dialog says is up to it", .field)))
            check(apple.lines.contains(Line(#"Texts sent:      1021 = "Elementi login""#, .field)))
            check(apple.lines.contains(Line("                 1029 = \"Usa Touch\u{a0}ID\"", .field)))
            check(apple.lines.contains(Line("Part of macOS:   yes  (from the kernel)", .field)))
            check(!apple.lines.contains { $0.style == .warning }, plainText(apple))
            checkEqual(apple.title, "Touch ID dialog: LoginItems (pid 4811)")
            let foreign = dialogReport(dialog, chain: chain(otherBuild), approved: approvedList, agents: agents)
            check(foreign.lines.contains { $0.style == .warning && $0.text.hasPrefix("⚠ OWN DIALOG FROM A PROGRAM OUTSIDE MACOS") }, plainText(foreign))
            check(plainText(foreign).contains("NOT AN APPROVED BUILD"), plainText(foreign))
            check(foreign.title.hasPrefix("⚠"))
            let unknown = dialogReport(dialog, chain: chain(nil), approved: approvedList, agents: agents)
            check(unknown.lines.contains { $0.style == .warning && $0.text.contains("COULDN'T SAY") }, plainText(unknown))
            let approved = dialogReport(dialog, chain: chain(approvedBuild), approved: approvedList, agents: agents)
            checkEqual(warnings(approved), ["⚠ PROCESS CHAIN NOT CLEAR: " + ChainGap.startedByLaunchd(4811).explanation])
            check(approved.lines.contains(Line("Drawn by:        the program itself, so what the dialog says is up to it", .field)))
        }
        test("report: a keychain dialog for security, run by Claude Code") {
            var fake = claudeChain
            fake.table[700] = FakeProcess(ppid: 650, started: 70, executable: "/usr/bin/security",
                                          command: "security find-generic-password -s Some Item -w",
                                          code: CodeIdentity(cdhash: "ef", valid: true, platform: true))
            let dialog = Dialog(timestamp: "2026-12-09 10:14:57.801541+0100", pid: 700, name: "/usr/bin/security", reason: nil,
                                matchedBy: .nothing, kind: .keychain)
            let report = dialogReport(dialog, chain: walkChain(from: 700, in: fake), approved: approvedList, agents: agents)
            let text = plainText(report)
            checkEqual(report.title, "⚠ Keychain dialog: security (pid 700)")
            check(text.hasPrefix("==== 10:14:57  Keychain access dialog for pid 700 ===="), text)
            check(report.lines.contains(Line(#"Program path:    "/usr/bin/security"  (from securityd; the dialog names the program after it)"#, .field)), text)
            check(!text.contains("Reason:") && !text.contains("Name in dialog:") && !text.contains("Drawn by:"), text)
            check(report.lines.contains(Line("Part of macOS:   yes  (from the kernel)", .field)), text)
            check(!report.lines.contains { $0.style == .warning }, text)
            check(report.lines.contains(Line("⚠ KNOWN AGENT IN CHAIN: Claude Code, pid 600", .agent)), text)
            check(report.lines.contains(Line("    700  security find-generic-password -s Some Item -w", .plain)), text)
            check(!isLockScreen(dialog, chain: walkChain(from: 700, in: fake)))
        }
        test("report: a keychain dialog gets the same verdict as any other, whatever the program's path") {
            func chain(_ code: CodeIdentity) -> Chain {
                walkChain(from: 5, in: FakeProcesses(table: [
                    5: FakeProcess(ppid: 1, executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                                   command: "Google Chrome", code: code,
                                   signature: .success(FileSignature(cdhash: code.cdhash, signer: nil))),
                    1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
                ]))
            }
            let dialog = Dialog(timestamp: "", pid: 5, name: "/Applications/Google Chrome.app", reason: nil, matchedBy: .nothing, kind: .keychain)
            let unapproved = dialogReport(dialog, chain: chain(otherBuild), approved: approvedList, agents: agents)
            check(plainText(unapproved).contains("NOT AN APPROVED BUILD"), plainText(unapproved))
            checkEqual(unapproved.title, "⚠ Keychain dialog: Google Chrome.app (pid 5)")
            let approved = dialogReport(dialog, chain: chain(approvedBuild), approved: approvedList, agents: agents)
            checkEqual(warnings(approved), ["⚠ PROCESS CHAIN NOT CLEAR: " + ChainGap.startedByLaunchd(5).explanation])
            let hostile = Dialog(timestamp: "", pid: 5, name: "/tmp/a\u{1b}[2J\n==== fake", reason: nil, matchedBy: .nothing, kind: .keychain)
            let escaped = plainText(dialogReport(hostile, chain: Chain(), approved: approvedList, agents: agents))
            check(!escaped.contains("\u{1b}") && !escaped.contains("\n==== fake"), escaped)
        }
        test("report: an authorization dialog for osascript, run by Claude Code") {
            var fake = claudeChain
            fake.table[700] = FakeProcess(ppid: 650, started: 70, executable: "/usr/bin/osascript",
                                          command: "osascript -e do shell script \"true\" with administrator privileges",
                                          code: CodeIdentity(cdhash: "ef", valid: true, platform: true))
            let dialog = Dialog(timestamp: "2026-12-09 11:45:04.782938+0100", pid: 700, name: "/usr/bin/osascript", reason: nil,
                                matchedBy: .nothing, kind: .authorization, key: .authorizationEngine(1), rights: ["system.privilege.admin"])
            let shown = delivery(dialog, chain: walkChain(from: 700, in: fake), approved: approvedList, agents: agents)
            let text = plainText(shown.report)
            check(shown.window)
            checkEqual(shown.report.title, "⚠ Authorization dialog: osascript (pid 700)")
            checkEqual(shown.report.dialog, .authorizationEngine(1))
            check(text.hasPrefix("==== 11:45:04  Authorization dialog for pid 700 ===="), text)
            check(shown.report.lines.contains(Line(#"Program path:    "/usr/bin/osascript"  (from authd; the dialog names the program after it)"#, .field)), text)
            check(shown.report.lines.contains(Line(#"Rights asked:    "system.privilege.admin"  (named by the program that asked)"#, .field)), text)
            check(!text.contains("Reason:") && !text.contains("Drawn by:") && !text.contains("Name in dialog:"), text)
            check(!shown.report.lines.contains { $0.style == .warning }, text)
            check(shown.report.lines.contains(Line("⚠ KNOWN AGENT IN CHAIN: Claude Code, pid 600", .agent)), text)
            check(shown.report.lines.contains(Line("    600  claude  ◀ Claude Code", .agent)), text)
            checkEqual(plainText(closedReport(dialog, timestamp: "2026-12-09 11:45:36.685344+0100")),
                       "==== 11:45:36  Authorization dialog for pid 700 closed (shown at 11:45:04) ====")
        }
        test("report: an authorization dialog gets the same verdict as any other, and its rights are escaped") {
            func chain(_ code: CodeIdentity) -> Chain {
                walkChain(from: 5, in: FakeProcesses(table: [
                    5: FakeProcess(ppid: 1, executable: "/Applications/Example.app/Contents/MacOS/Example", command: "Example", code: code,
                                   signature: .success(FileSignature(cdhash: code.cdhash, signer: nil))),
                    1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
                ]))
            }
            var dialog = Dialog(timestamp: "", pid: 5, name: "/Applications/Example.app", reason: nil, matchedBy: .nothing,
                                kind: .authorization, rights: ["com.example.app.update", "x\u{1b}[2J\n==== fake"])
            let unapproved = dialogReport(dialog, chain: chain(otherBuild), approved: approvedList, agents: agents)
            let text = plainText(unapproved)
            check(text.contains("NOT AN APPROVED BUILD"), text)
            checkEqual(unapproved.title, "⚠ Authorization dialog: Example.app (pid 5)")
            check(!text.contains("\u{1b}") && !text.contains("\n==== fake"), text)
            check(text.contains(#"Rights asked:    "com.example.app.update", "x\u{1b}[2J\u{a}==== fake""#), text)
            let approved = dialogReport(dialog, chain: chain(approvedBuild), approved: approvedList, agents: agents)
            checkEqual(warnings(approved), ["⚠ PROCESS CHAIN NOT CLEAR: " + ChainGap.startedByLaunchd(5).explanation])
            dialog.rights = nil
            check(plainText(dialogReport(dialog, chain: Chain(), approved: approvedList, agents: agents)).contains("Rights asked:    unreadable"))
            dialog.rights = []
            check(plainText(dialogReport(dialog, chain: Chain(), approved: approvedList, agents: agents)).contains("Rights asked:    none"))
        }
        test("SecurityAgent: its Touch ID for an authorization dialog gets a line in the log, not a window") {
            let agentCode = CodeIdentity(cdhash: "33", valid: true, platform: true)
            func chain(_ path: String, _ code: CodeIdentity?) -> Chain {
                walkChain(from: 80561, in: FakeProcesses(table: [
                    80561: FakeProcess(ppid: 1, executable: path, command: path, code: code),
                    1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
                ]))
            }
            let authorization = Dialog(timestamp: "2026-12-09 11:10:14.860000+0100", pid: 61514, name: "/Applications/Example.app", reason: nil,
                                       matchedBy: .nothing, kind: .authorization, key: .authorizationEngine(2584566))
            var touchID = Dialog(timestamp: "2026-12-09 11:10:14.935000+0100", pid: 80561, name: nil, reason: nil, matchedBy: .requestID,
                                 ownDialog: true, authorizationsOnScreen: [authorization])
            let quiet = delivery(touchID, chain: chain(securityAgentPath, agentCode), approved: approvedList, agents: agents)
            check(!quiet.window)
            checkEqual(plainText(quiet.report),
                       "==== 11:10:14  SecurityAgent, pid 80561, asks for Touch ID for the authorization dialog for pid 61514 (shown at 11:10:14) ====")
            let other = Dialog(timestamp: "2026-12-09 11:10:20.000000+0100", pid: 7, name: "/a", reason: nil, matchedBy: .nothing, kind: .authorization)
            var both = touchID
            both.authorizationsOnScreen = [authorization, other]
            check(plainText(delivery(both, chain: chain(securityAgentPath, agentCode), approved: approvedList, agents: agents).report)
                .contains("for one of the authorization dialogs for pid 61514 (shown at 11:10:14), pid 7 (shown at 11:10:20)"))
            let notSecurityAgent: [(String, CodeIdentity?)] = [
                (securityAgentPath, otherBuild), (securityAgentPath, CodeIdentity(cdhash: "33", valid: false, platform: true)),
                (securityAgentPath, nil), ("/tmp/SecurityAgent", agentCode),
            ]
            for (path, code) in notSecurityAgent {
                let shown = delivery(touchID, chain: chain(path, code), approved: approvedList, agents: agents)
                check(shown.window && !plainText(shown.report).contains("asks for Touch ID for"), "\(path) \(String(describing: code))")
                check(!plainText(shown.report).contains("TOUCH ID FOR ANOTHER PROGRAM"), plainText(shown.report))
            }
            var keychain = touchID
            keychain.kind = .keychain
            check(!isSecurityAgent(keychain, chain: chain(securityAgentPath, agentCode)))
            touchID.authorizationsOnScreen = []
            let alone = delivery(touchID, chain: chain(securityAgentPath, agentCode), approved: approvedList, agents: agents)
            check(alone.window)
            check(alone.report.lines.contains { $0.style == .warning && $0.text.hasPrefix("⚠ TOUCH ID FOR ANOTHER PROGRAM") }, plainText(alone.report))
            check(!plainText(alone.report).contains("NOT AN APPROVED BUILD"), plainText(alone.report))
            checkEqual(alone.report.title, "⚠ Touch ID dialog: SecurityAgent (pid 80561)")
        }
        test("report: sudo's prompt in the terminal, named by the kernel") {
            let macOS = CodeIdentity(cdhash: "ef", valid: true, platform: true)
            var fake = claudeChain
            fake.table[700] = FakeProcess(ppid: 650, started: 70, executable: "/usr/bin/sudo", command: "sudo -k true", code: macOS)
            let prompt = Dialog(timestamp: "2026-12-09 15:30:41.798000+0100", pid: 700, name: nil, reason: nil, matchedBy: .nothing,
                                kind: .terminalPassword, key: .passwordPrompt(700), account: "example-user")
            let shown = delivery(prompt, chain: walkChain(from: 700, in: fake), approved: approvedList, agents: agents)
            check(shown.window)
            checkEqual(shown.report.dialog, .passwordPrompt(700))
            checkEqual(shown.report.title, "⚠ Password prompt: sudo (pid 700)")
            let text = plainText(shown.report)
            check(text.hasPrefix("""
                ==== 15:30:41  Terminal password prompt for pid 700 ====
                Asks for:        the password of "example-user", in the terminal: no dialog shows it  (from sudo's log)
                Code hash:       ef  (from the kernel: the code that runs)
                Part of macOS:   yes  (from the kernel)
                """), text)
            checkEqual(warnings(shown.report).filter { $0.hasPrefix("⚠") }, [])
            check(shown.report.lines.contains(Line("⚠ KNOWN AGENT IN CHAIN: Claude Code, pid 600", .agent)))
        }
        test("report: a password check names the program from the kernel, not from opendirectoryd") {
            var fake = claudeChain
            fake.table[700]?.executable = "/private/tmp/example-tool"
            fake.table[700]?.code = otherBuild
            let passwordCheck = Dialog(timestamp: "2026-12-09 15:30:35.384354+0100", pid: 700, name: "dscl", reason: nil, matchedBy: .nothing,
                               kind: .passwordCheck, check: "ODRecordVerifyPassword")
            let shown = delivery(passwordCheck, chain: walkChain(from: 700, in: fake), approved: approvedList, agents: agents)
            check(shown.window)
            checkEqual(shown.report.title, "⚠ Password check: example-tool (pid 700)")
            checkEqual(shown.report.dialog, nil)
            let text = plainText(shown.report)
            check(text.contains("""
                Checked by:      opendirectoryd (ODRecordVerifyPassword), for this process  (from opendirectoryd)
                Process name:    "dscl"  (from opendirectoryd)
                No dialog:       the process read the password itself, in a terminal or a window of its own, or kept it from before
                """), text)
            check(warnings(shown.report).contains { $0.hasPrefix("⚠ NOT AN APPROVED BUILD") }, text)
            checkEqual(delivery(passwordCheck, chain: Chain(), approved: approvedList, agents: agents).report.title, "⚠ Password check: dscl (pid 700)")
        }
        test("report: a password check by a process that exited says the kernel's facts are from while it ran") {
            var fake = claudeChain
            fake.table[700] = nil
            var dscl = recordedProcess(700, version: 7000, parentVersion: 500, ppid: 500, started: 70,
                                       executable: "/usr/bin/dscl", command: "dscl . -authonly nobody x")
            dscl.code = CodeIdentity(cdhash: "ef", valid: true, platform: true)
            dscl.exited = Date().timeIntervalSince1970
            fake.history[7000] = dscl
            let passwordCheck = Dialog(timestamp: "", pid: 700, name: "dscl", reason: nil, matchedBy: .nothing, kind: .passwordCheck, check: "ODRecordVerifyPassword")
            let report = dialogReport(passwordCheck, chain: walkChain(from: 700, in: fake), approved: approvedList, agents: agents)
            check(report.lines.contains(Line("Code hash:       ef  (from the kernel, while it ran: the code that runs)", .field)), plainText(report))
            check(report.lines.contains(Line("Part of macOS:   yes  (from the kernel, while it ran)", .field)))
            check(!report.lines.contains { $0.style == .warning }, plainText(report))
            checkEqual(report.title, "Password check: dscl (pid 700)")
        }
        test("report: a password given to authd is always a warning") {
            let macOS = CodeIdentity(cdhash: "ef", valid: true, platform: true)
            let fake = FakeProcesses(table: [
                51460: FakeProcess(ppid: 1, started: 5, executable: "/usr/bin/osascript", command: "osascript -e x", code: macOS),
                1: FakeProcess(ppid: 0, uid: 0, started: 1, executable: "/sbin/launchd", command: "/sbin/launchd"),
            ])
            var handed = Dialog(timestamp: "2026-12-09 15:30:38.579000+0100", pid: 51460, name: "/usr/bin/osascript", reason: nil,
                                matchedBy: .nothing, kind: .passwordHandover, rights: ["system.privilege.admin"], account: "nobody", accepted: false)
            let shown = delivery(handed, chain: walkChain(from: 51460, in: fake), approved: approvedList, agents: agents)
            check(shown.window)
            checkEqual(shown.report.title, "⚠ Password given to authd: osascript (pid 51460)")
            let text = plainText(shown.report)
            check(text.hasPrefix("""
                ==== 15:30:38  Password check by authd for pid 51460 ====
                Program path:    "/usr/bin/osascript"  (from authd)
                Rights asked:    "system.privilege.admin"  (named by the program that asked)
                Password of:     "nobody"  (named by the program)
                Result:          authd rejected it
                """), text)
            check(warnings(shown.report).contains { $0.hasPrefix("⚠ PASSWORD WITHOUT A DIALOG:") }, text)
            check(!text.contains("NOT AN APPROVED BUILD"), text)
            handed.accepted = true
            check(plainText(dialogReport(handed, chain: Chain(), approved: approvedList, agents: agents))
                .contains("Result:          authd accepted it: the program knows this password"))
        }
        test("password check: macOS's own checkers get a line in the log, not a window") {
            let macOS = CodeIdentity(cdhash: "44", valid: true, platform: true)
            func chain(_ path: String, _ code: CodeIdentity?) -> Chain {
                walkChain(from: 73502, in: FakeProcesses(table: [
                    73502: FakeProcess(ppid: 1, executable: path, command: path, code: code),
                    1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
                ]))
            }
            let passwordCheck = Dialog(timestamp: "2026-12-09 14:55:44.120000+0100", pid: 73502, name: "appleaccountd", reason: nil,
                               matchedBy: .nothing, kind: .passwordCheck, check: "ODRecordVerifyPassword")
            for checker in macOSPasswordCheckers {
                let quiet = delivery(passwordCheck, chain: chain(checker.path, macOS), approved: approvedList, agents: agents)
                check(!quiet.window, checker.name)
                checkEqual(plainText(quiet.report),
                           "==== 14:55:44  \(checker.name), pid 73502, part of macOS, had opendirectoryd check a password (ODRecordVerifyPassword) ====")
            }
            let notMacOS: [(String, CodeIdentity?)] = [
                ("/usr/libexec/appleaccountd", otherBuild), ("/usr/libexec/appleaccountd", CodeIdentity(cdhash: "44", valid: false, platform: true)),
                ("/usr/libexec/appleaccountd", nil), ("/tmp/appleaccountd", macOS), ("/usr/bin/dscl", macOS),
            ]
            for (path, code) in notMacOS {
                let shown = delivery(passwordCheck, chain: chain(path, code), approved: approvedList, agents: agents)
                check(shown.window && shown.report.title.contains("Password check:"), "\(path) \(String(describing: code))")
            }
            var prompt = passwordCheck
            prompt.kind = .terminalPassword
            check(delivery(prompt, chain: chain("/usr/libexec/appleaccountd", macOS), approved: approvedList, agents: agents).window)
        }
        test("lock screen: only macOS's own loginwindow, drawing its own dialog") {
            let loginwindow = CodeIdentity(cdhash: "22", valid: true, platform: true)
            func chain(_ path: String, _ code: CodeIdentity?) -> Chain {
                walkChain(from: 729, in: FakeProcesses(table: [
                    729: FakeProcess(ppid: 1, executable: path, command: path, code: code),
                    1: FakeProcess(ppid: 0, uid: 0, executable: "/sbin/launchd", command: "/sbin/launchd"),
                ]))
            }
            let unlock = Dialog(timestamp: "", pid: 729, name: nil, reason: nil, matchedBy: .requestID, ownDialog: true)
            check(isLockScreen(unlock, chain: chain(loginwindowPath, loginwindow)))
            check(!delivery(unlock, chain: chain(loginwindowPath, loginwindow), approved: approvedList, agents: agents).window)
            check(delivery(unlock, chain: chain("/tmp/loginwindow", loginwindow), approved: approvedList, agents: agents).window)
            check(!isLockScreen(unlock, chain: chain(loginwindowPath, otherBuild)), "not part of macOS")
            check(!isLockScreen(unlock, chain: chain(loginwindowPath, CodeIdentity(cdhash: "22", valid: false, platform: true))), "invalid code")
            check(!isLockScreen(unlock, chain: chain(loginwindowPath, nil)), "unknown code")
            check(!isLockScreen(unlock, chain: chain("/tmp/loginwindow", loginwindow)), "another path")
            var remote = unlock
            remote.ownDialog = false
            check(!isLockScreen(remote, chain: chain(loginwindowPath, loginwindow)), "a dialog macOS draws")
        }
        test("report: hostile names and reasons are escaped") {
            let dialog = Dialog(timestamp: "", pid: 9, name: "a\u{1b}]0;x\u{7}", reason: "r\n==== fake", matchedBy: .nothing)
            let text = plainText(dialogReport(dialog, chain: Chain(), approved: approvedList, agents: agents))
            check(!text.contains("\u{1b}") && !text.contains("\n==== fake"), text)
            check(text.contains(#""r\u{a}==== fake""#), text)
        }
        test("report: a detached program that isn't signed gets PROCESS CHAIN NOT CLEAR") {
            var fake = detachedChain
            fake.history = [:]
            let dialog = Dialog(timestamp: "", pid: 700, name: "example-tool", reason: "read TOKEN for app", matchedBy: .requestID)
            let report = dialogReport(dialog, chain: walkChain(from: 700, in: fake), approved: approvedList, agents: agents)
            let text = plainText(report)
            checkEqual(warnings(report), ["⚠ PROCESS CHAIN NOT CLEAR: the parent of pid 700 has exited and the watcher has no record of it, so the chain can't show who started pid 700, for example with nohup."])
            check(report.lines.contains(Line("Approved build: approved 2026-12-03 12:30 as \(approvedTool)", .plain)), text)
            check(!text.contains("Note: the parent of pid 700"), "the warning already says it:\n\(text)")
            check(report.title.hasPrefix("⚠ "), report.title)
            check(!text.contains("KNOWN AGENT"), text)
            fake.table[700]?.code = otherBuild
            let unapproved = dialogReport(dialog, chain: walkChain(from: 700, in: fake), approved: approvedList, agents: agents)
            check(warnings(unapproved).contains { $0.hasPrefix("⚠ NOT AN APPROVED BUILD") }, plainText(unapproved))
            check(warnings(unapproved).contains { $0.hasPrefix("⚠ PROCESS CHAIN NOT CLEAR") }, plainText(unapproved))
        }
        test("report: a detached program that is signed or part of macOS gets a note, no warning") {
            var fake = detachedChain
            fake.history = [:]
            fake.table[700]?.code = chromeBuild
            fake.table[700]?.executable = chromeClone
            fake.table[700]?.signature = .success(FileSignature(cdhash: chromeBuild.cdhash, signer: google))
            let dialog = Dialog(timestamp: "", pid: 700, name: "Google Chrome.app", reason: "fill in your password", matchedBy: .requestID)
            let signed = dialogReport(dialog, chain: walkChain(from: 700, in: fake), approved: ApprovedList(), agents: agents)
            checkEqual(warnings(signed), [])
            check(signed.lines.contains(Line("Note: " + ChainGap.parentExited(700).explanation, .quiet)), plainText(signed))
            check(!signed.title.hasPrefix("⚠"), signed.title)
            fake.table[700]?.code = CodeIdentity(cdhash: "ef", valid: true, platform: true)
            let macOS = dialogReport(dialog, chain: walkChain(from: 700, in: fake), approved: ApprovedList(), agents: agents)
            checkEqual(warnings(macOS), [])
        }
        test("report: a program detached by Claude Code, rebuilt from the history, is a warning") {
            let dialog = Dialog(timestamp: "", pid: 700, name: "example-tool", reason: "read TOKEN for app", matchedBy: .requestID)
            let report = dialogReport(dialog, chain: walkChain(from: 700, in: detachedChain), approved: approvedList, agents: agents)
            let text = plainText(report)
            checkEqual(warnings(report), [
                "⚠ PARENT EXITED: the parent of pid 700 has exited, for example after nohup: the processes marked (exited) are the ones the watcher saw start it.",
                "    650  /bin/zsh -c nohup example-tool read TOKEN &  (exited)",
            ])
            check(report.title.hasPrefix("⚠ "), report.title)
            check(report.lines.contains(Line("⚠ KNOWN AGENT IN CHAIN: Claude Code, pid 600", .agent)), text)
            check(report.lines.contains(Line("    600  claude  ◀ Claude Code", .agent)), text)
            check(report.lines.contains(Line("    700  target/debug/example-tool read TOKEN", .plain)), text)
            check(!text.contains("Note: the parent of pid 700"), "the warning already says it:\n\(text)")
        }
        test("report: a signed program with a parent that exited gets the warning too") {
            var fake = detachedChain
            fake.table[700]?.code = chromeBuild
            fake.table[700]?.executable = chromeClone
            fake.table[700]?.signature = .success(FileSignature(cdhash: chromeBuild.cdhash, signer: google))
            let dialog = Dialog(timestamp: "", pid: 700, name: "Google Chrome.app", reason: "fill in your password", matchedBy: .requestID)
            let report = dialogReport(dialog, chain: walkChain(from: 700, in: fake), approved: ApprovedList(), agents: agents)
            check(warnings(report).first?.hasPrefix("⚠ PARENT EXITED: the parent of pid 700") == true, plainText(report))
            let unanswered = unansweredReport(Request(id: 1, pid: 700, reason: nil, interactive: true), timestamp: "", chain: walkChain(from: 700, in: fake), agents: agents)
            check(unanswered.lines.contains(Line("Note: " + (walkChain(from: 700, in: fake).rebuiltExplanation ?? ""), .quiet)), plainText(unanswered))
        }
        test("report: problems are escaped and marked") {
            let report = problemReport("first\nsecond \u{1b}")
            checkEqual(Array(report.lines.dropFirst()), [Line("⚠ first", .warning), Line("  second \\u{1b}", .warning)])
        }
    }

    static func liveProcesses() {
        test("live: this test's own chain reaches launchd") {
            let chain = walkChain(from: getpid(), in: LiveProcesses())
            let me = realpath(CommandLine.arguments[0], nil).map { path in defer { free(path) }; return String(cString: path) }
            checkEqual(chain.entries.first?.executable, me)
            checkEqual(chain.entries.last?.pid, 1)
            checkEqual(chain.entries.last?.executable, "/sbin/launchd")
            checkEqual(chain.entries.last?.command, "/sbin/launchd")
            checkEqual(chain.entries.last?.facts?.uid, 0)
            check(chain.entries.allSatisfy { $0.command != nil }, "\(chain.entries)")
            check(!chain.notes.contains { $0.contains("reused") || $0.contains("loops") }, "\(chain.notes)")
        }
        test("live: the kernel's code hash of this test equals its file's") {
            let me = realpath(CommandLine.arguments[0], nil).map { path in defer { free(path) }; return String(cString: path) } ?? ""
            let running = LiveProcesses().code(getpid())
            checkEqual(running?.valid, true)
            checkEqual(running?.platform, false)
            checkEqual(LiveProcesses().code(1)?.platform, true)
            checkEqual(running?.cdhash, try fileCDHash(me))
            checkEqual(walkChain(from: getpid(), in: LiveProcesses()).entries.first?.code, running)
            check((try? fileCDHash(fixtures.appendingPathComponent("coreauthd-macos26.ndjson").path)) == nil, "a text file has no code hash")
        }
        test("live: this test, signed by the linker only, has no Apple-issued certificate") {
            let me = realpath(CommandLine.arguments[0], nil).map { path in defer { free(path) }; return String(cString: path) } ?? ""
            let file = try fileSignature(me)
            checkEqual(file.signer, nil)
            checkEqual(file.cdhash, try fileCDHash(me))
            checkEqual(walkChain(from: getpid(), in: LiveProcesses()).entries.first?.signature, .notAppleIssued)
            check((try? fileSignature(fixtures.appendingPathComponent("coreauthd-macos26.ndjson").path)) == nil, "a text file has no signature")
        }
        test("live: the kernel gives each process a version, and the version of the one that forked it") {
            checkEqual(uniqueIdentifierInfoSize, 56)
            let me = kernelIdentity(getpid())
            let parent = kernelIdentity(getppid())
            check(me != nil && parent != nil, "no identity")
            checkEqual(me?.parentVersion, parent?.version)
            checkEqual(me?.parentUniqueID, parent?.uniqueID)
            check(kernelIdentity(1)?.version != nil, "launchd")
            checkEqual(arguments(getpid()), CommandLine.arguments.joined(separator: " "))
            checkEqual(arguments(1), nil)
        }
        test("live: the history rebuilds the chain of a program whose parent exited") {
            let history = ProcessHistory()
            checkEqual(history.start(), nil)
            let shell = Process()
            shell.executableURL = URL(fileURLWithPath: "/bin/sh")
            shell.arguments = ["-c", "/bin/sleep 30 </dev/null >/dev/null 2>&1 & echo $!"]
            let output = Pipe()
            shell.standardOutput = output
            try shell.run()
            let printed = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            shell.waitUntilExit()
            guard let orphan = Int32(printed.trimmingCharacters(in: .whitespacesAndNewlines)) else {
                check(false, "no pid: \(printed)")
                return
            }
            defer { kill(orphan, SIGKILL) }
            var waited = 0
            while kernelFacts(orphan)?.ppid != 1, waited < 200 {
                usleep(10_000)
                waited += 1
            }
            checkEqual(kernelFacts(orphan)?.ppid, 1)
            let chain = walkChain(from: orphan, in: LiveProcesses(history: history))
            checkEqual(Array(chain.entries.prefix(3).map(\.exited)), [false, true, false])
            checkEqual(chain.entries.dropFirst().first?.pid, shell.processIdentifier)
            // /bin/sh runs the shell /private/var/select/sh points to: the history keeps the last program.
            check(["/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh"].contains(chain.entries.dropFirst().first?.executable ?? ""),
                  "\(String(describing: chain.entries.dropFirst().first?.executable))")
            checkEqual(chain.entries.dropFirst().first?.command, "/bin/sh -c /bin/sleep 30 </dev/null >/dev/null 2>&1 & echo $!")
            checkEqual(chain.entries.dropFirst(2).first?.pid, getpid())
            checkEqual(chain.entries.last?.pid, 1)
            checkEqual(chain.gap, nil)
            checkEqual(chain.rebuilt, orphan)
            let unrecorded = walkChain(from: orphan, in: LiveProcesses())
            checkEqual(unrecorded.entries.map(\.pid), [orphan, 1])
            checkEqual(unrecorded.gap, .parentExited(orphan))
        }
        let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        if FileManager.default.fileExists(atPath: chrome) {
            test("live: Chrome's file is signed with Google's Developer ID") {
                let signer = try fileSignature(chrome).signer
                checkEqual(signer?.kind, .developerID)
                checkEqual(signer?.team, "EQHXZ8M8AV")
                checkEqual(signer?.identifier, "com.google.Chrome")
                checkEqual(signer?.certificate, "Developer ID Application: Google LLC (EQHXZ8M8AV)")
            }
        } else {
            print("skip  live: Chrome's signature (Chrome is not installed)")
        }
    }
}
