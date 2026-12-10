// touchid-watcher: each time macOS shows a Touch ID, password, keychain access or
// authorization dialog, opens a window showing which process asked for it and the chain of
// processes that started it, so you can judge whether to approve. It does the same when sudo
// asks for your password in a terminal, and when a process has macOS check a password that
// it read itself, with no dialog. It only shows evidence: it never approves or denies.
//
// It reads coreauthd's, securityd's, authd's, opendirectoryd's and sudo's log messages, which
// Apple doesn't document and may change in any macOS update. When it meets one it doesn't
// understand, it says so in a window instead of going quiet.
//
// What it trusts lives where a program running as you can't change it: the kernel's facts
// about each process, this binary and the list of approved builds, owned by root, and
// Apple's root certificate, built into macOS, for programs signed with a Developer ID.

import AppKit
import Darwin
import Foundation
import Security

/// This release: change it before tagging the next one.
let watcherVersion = "0.1.0"

/// Where `make install` puts this binary (BIN in the Makefile), next to the approved list.
/// Root owns this folder and those above it on every Mac, while /usr/local/bin belongs to
/// you on a Mac where Homebrew for Intel was installed: there a program running as you could
/// replace the binary.
let installedPath = "/Library/Application Support/touchid-watcher/touchid-watcher"

/// How to run this binary as root: always by its full path, since a bare
/// `sudo touchid-watcher` may find a lookalike earlier in your PATH.
let rootCommand = "sudo '\(installedPath)'"

// MARK: - The log

/// Selects coreauthd's messages about requests, dialog names and dialogs shown and closed;
/// securityd's about the dialogs it has SecurityAgent show and close: the keychain's
/// "allow access" prompt, and any dialog at all; and authd's about the authorization
/// requests it receives, the dialogs it has SecurityAgent show for them, their end, and the
/// passwords programs hand it; opendirectoryd's about the processes that have it check a
/// password; and sudo's just before it asks for one in the terminal. Apple's logging profiles
/// for com.apple.securityd and com.apple.Authorization make these messages public, so the
/// programs' paths are readable too.
let logPredicate = """
    (process == "coreauthd" AND subsystem == "com.apple.LocalAuthentication" AND (\
    eventMessage BEGINSWITH "showing UI:" OR eventMessage BEGINSWITH "evaluateACL:" OR \
    eventMessage BEGINSWITH "evaluatePolicy:" OR eventMessage BEGINSWITH "Determined name" OR \
    eventMessage BEGINSWITH "\(uiCompletedPrefix)")) OR \
    (process == "securityd" AND subsystem == "com.apple.securityd" AND (\
    eventMessage BEGINSWITH "\(keychainPromptPrefix)" OR eventMessage BEGINSWITH "\(agentQueryPrefix)" OR \
    (eventMessage BEGINSWITH "\(agentQueryEndPrefix)" AND eventMessage ENDSWITH "\(agentQueryEndSuffix)"))) OR \
    (process == "authd" AND subsystem == "com.apple.Authorization" AND (\
    eventMessage BEGINSWITH "\(authorizationRequestPrefix)" OR \
    (eventMessage BEGINSWITH "\(mechanismPrefix)" AND eventMessage CONTAINS "\(mechanismInfix)") OR \
    eventMessage BEGINSWITH "\(authorizedPrefix)" OR eventMessage BEGINSWITH "\(notAuthorizedPrefix)" OR \
    eventMessage BEGINSWITH "\(evaluationFailedPrefix)" OR \
    (eventMessage BEGINSWITH "\(checkpwFailedPrefix)" AND eventMessage CONTAINS "\(checkpwFailedInfix)") OR \
    eventMessage BEGINSWITH "\(checkpwSucceededPrefix)")) OR \
    (process == "opendirectoryd" AND subsystem == "com.apple.opendirectoryd" AND category == "session" AND \
    eventMessage BEGINSWITH "\(directoryRequestPrefix)" AND (\
    \(passwordCheckRequests.map { "eventMessage CONTAINS \" \($0)\(directoryRequestInfix)\"" }.joined(separator: " OR ")))) OR \
    (process == "sudo" AND eventMessage BEGINSWITH "\(sudoPromptPrefix)" AND eventMessage ENDSWITH "\(sudoPromptSuffix)")
    """

/// The log level `log stream` must show: authd names the process that asked for an
/// authorization, and opendirectoryd the process that has it check a password, only at the
/// info level, which macOS streams but doesn't keep on disk.
let logLevel = "info"

/// coreauthd's dialog for a request has closed: approved, denied, cancelled or withdrawn.
let uiCompletedPrefix = "RemoteUI completed rid:"
/// securityd is about to have SecurityAgent ask whether a program may use a keychain item.
let keychainPromptPrefix = "displaying keychain prompt for "
/// securityd contacts SecurityAgent to show a dialog, whichever it is.
let agentQueryPrefix = "new SecurityAgentXPCQuery("
/// securityd is done with a SecurityAgent query: its dialog has closed.
let agentQueryEndPrefix = "SecurityAgentXPCQuery("
let agentQueryEndSuffix = ") dying"
/// authd received a request for rights, from the process it names (info level).
let authorizationRequestPrefix = "Process "
/// authd runs one step of the request's evaluation. A step not marked ",privileged" runs in
/// SecurityAgent, which shows the dialog.
let mechanismPrefix = "engine "
let mechanismInfix = ": running mechanism "
/// authd is done with a right: granted, refused, or the dialog cancelled.
let authorizedPrefix = "Succeeded authorizing right "
let notAuthorizedPrefix = "Failed to authorize right "
let evaluationFailedPrefix = "Evaluate cancelled or failed "
/// authd checked a user name and password that the program put in its request itself: it
/// shows no dialog for those. Logged only for such passwords, never for one typed into a dialog.
let checkpwFailedPrefix = "engine "
let checkpwFailedInfix = ": checkpw() returned "
let checkpwSucceededPrefix = "checkpw() succeeded, creating credential for user "
/// opendirectoryd received a request from the process it names (info level):
/// "UID: 501, EUID: 501, GID: 20, EGID: 20, PID: 7, PROC: dscl ODRecordVerifyPassword request, NodeID: …".
let directoryRequestPrefix = "UID: "
let directoryRequestInfix = " request, NodeID: "
/// The requests to opendirectoryd that check a password: the process that sends one read the
/// password itself, in a terminal or a window of its own, or kept it from before.
let passwordCheckRequests = [
    "ODRecordVerifyPassword", "ODRecordVerifyPasswordWithOptions", "ODRecordVerifyPasswordExtended",
    "ODNodeVerifyCredentialsExtended", "ODNodeSetCredentials", "ODNodeSetCredentialsExtended", "ODRecordChangePassword",
]
/// sudo is about to ask for a password in the terminal: the first module of its PAM stack,
/// pam_smartcard, found no smart card paired with the user. The log entry's pid is sudo's.
let sudoPromptPrefix = "in pam_sm_authenticate(): SmartCard - User "
let sudoPromptSuffix = " is not paired with any smartcard."

/// The format strings of the messages the watcher understands, as macOS 26 logs them.
/// Each log entry carries its format string, so a new one means macOS changed.
let knownFormats: Set<String> = [
    "evaluateACL:%x operation:%{public}@ options:%{public}@, uiDelegate:%d on %{public}@ rid:%u",
    "evaluatePolicy:%d options:%{public}@, uiDelegate:%d on %{public}@ rid:%u",
    "Determined name %{public}@ and bundle ID %{public}@ for pid %d",
    "showing UI: %{public}@",
    "RemoteUI completed rid: %d",
    "displaying keychain prompt for %s(%d); ACL: %@",
    "new SecurityAgentXPCQuery(%p)",
    "SecurityAgentXPCQuery(%p) dying",
    "Process %{public}s (PID %d) evaluates %ld rights with flags %08x (engine %llu, token %llu): %{public}@",
    "engine %llu: running mechanism %{public}s (%li of %li)",
    "Succeeded authorizing right '%{public}s' by client '%{public}s' [%d] for authorization created by '%{public}s' [%d] (%X,%d) (engine %llu)",
    "Failed to authorize right '%{public}s' by client '%{public}s' [%d] for authorization created by '%{public}s' [%d] (%X,%d) (%i) (engine %llu)",
    "Failed to authorize right '%{public}s' by client '%{public}s' [%d] for authorization created by '%{public}s' [%d] (%X,%d) (%d) (engine %llu)",
    "Evaluate cancelled or failed %d (engine %llu)",
    "engine %llu: checkpw() returned %d; failed to authenticate user %{public}s (uid %u).",
    "checkpw() succeeded, creating credential for user %{public}s (engine %llu)",
    "%{public}s ODRecordVerifyPassword request, NodeID: %{public,uuid_t}.16P, RecordType: %{public}@, Record: %@",
    "%{public}s ODRecordVerifyPasswordWithOptions request, NodeID: %{public,uuid_t}.16P, RecordType: %{public}@, Record: %@, Options: %@",
    "%{public}s ODRecordVerifyPasswordExtended request, NodeID: %{public,uuid_t}.16P, RecordType: %{public}@, Record: %@, MetaRecordName: %@, AuthType: %{public}@, Context: %{public,uuid_t}.16P",
    "%{public}s ODNodeVerifyCredentialsExtended request, NodeID: %{public,uuid_t}.16P, RecordType: %{public}@, AuthType: %{public}@, Context: %{public,uuid_t}.16P",
    "%{public}s ODNodeSetCredentials request, NodeID: %{public,uuid_t}.16P, RecordType: %{public}@, RecordName: %@",
    "%{public}s ODNodeSetCredentialsExtended request, NodeID: %{public,uuid_t}.16P, RecordType: %{public}@, AuthType: %{public}@, Context: %{public,uuid_t}.16P",
    "%{public}s ODRecordChangePassword request, NodeID: %{public,uuid_t}.16P, RecordType: %{public}@, Record: %@, MetaRecordName: %@",
    // libpam logs pam_smartcard's message, sudo's line, as one string.
    "%s",
]

/// LocalAuthentication's option keys, as they appear in a request's options.
enum OptionKey {
    /// The reason text the dialog shows.
    static let reason = "2"
    /// Set to 1 for checks that must not show a dialog.
    static let notInteractive = "1000"
}

/// One entry of `log stream --style ndjson`.
struct LogEvent: Equatable {
    var timestamp: String
    var format: String?
    var message: String
    /// The thread that logged it. securityd handles each request on one thread, start to end.
    var thread: UInt64? = nil
    /// The process that logged it, as the kernel identified it to the log.
    var pid: Int32? = nil
}

enum LogLine: Equatable {
    case event(LogEvent)
    /// The "Filtering the log data…" line `log stream` prints once it runs.
    case banner
    /// An empty line, or the summary that ends `log show`.
    case nothing
    case unreadable(kind: String, text: String)
}

func parseLogLine(_ line: String) -> LogLine {
    let text = line.trimmingCharacters(in: .whitespacesAndNewlines)
    if text.isEmpty { return .nothing }
    if text.hasPrefix("Filtering the log data") { return .banner }
    guard let object = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any]
    else { return .unreadable(kind: "not JSON", text: text) }
    guard let message = object["eventMessage"] as? String else {
        if object["finished"] != nil { return .nothing }
        return .unreadable(kind: object["eventType"] as? String ?? "no message", text: text)
    }
    return .event(LogEvent(
        timestamp: object["timestamp"] as? String ?? "",
        format: object["formatString"] as? String,
        message: message,
        thread: (object["threadID"] as? NSNumber)?.uint64Value,
        pid: (object["processID"] as? NSNumber)?.int32Value))
}

private let logDateFormatter: DateFormatter = {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.dateFormat = "yyyy-MM-dd HH:mm:ss.SSSSSSZ"
    return formatter
}()

/// The date of a log timestamp such as `2026-12-03 11:21:09.982431+0100`.
func logDate(_ timestamp: String) -> Date? { logDateFormatter.date(from: timestamp) }

/// A date as the log writes its timestamps.
func logTimestamp(_ date: Date) -> String { logDateFormatter.string(from: date) }

// MARK: - Reading the messages

/// A request coreauthd received (evaluateACL or evaluatePolicy).
struct Request: Equatable {
    var id: UInt64
    /// The PID that owns the request's context: usually the caller, but it can be ctkd,
    /// which performs Secure Enclave operations on a caller's behalf.
    var pid: Int32
    /// The reason text the dialog shows, chosen by the program that asked.
    var reason: String?
    var interactive: Bool
    /// The program draws the dialog itself (`uiDelegate:1`): coreauthd only runs Touch ID
    /// for it and never logs "showing UI". System Settings and the lock screen do this.
    var drawsOwnDialog = false
    /// Every text option the program sent, by option key: the reason under 2, and for
    /// a dialog the program draws, its texts (System Settings uses 1021 and 1029).
    var texts: [String: String] = [:]
}

enum Message: Equatable {
    case request(Request)
    /// The name the dialog shows for a process: its executable's file name.
    case name(pid: Int32, name: String)
    /// A dialog is on screen. Its ID starts with the id of the request it is for.
    case showingUI(requestID: UInt64?, pid: Int32)
    /// The dialog for this request has closed.
    case uiCompleted(requestID: UInt64)
    /// securityd is having SecurityAgent ask whether the process may use a keychain item.
    /// `path` is securityd's path for the process's code; the dialog names it after it.
    case keychainPrompt(pid: Int32, path: String)
    /// securityd is contacting SecurityAgent to show a dialog, whichever it is. `query` is
    /// the address securityd logs for it, which its end repeats.
    case agentQuery(query: String)
    /// securityd is done with the SecurityAgent query at this address: its dialog has closed.
    case agentQueryEnded(query: String)
    /// authd received a request for rights; `engine` numbers its evaluation.
    case authorizationRequest(AuthorizationRequest)
    /// authd runs a step of an evaluation. One that isn't privileged shows a dialog.
    case mechanism(engine: UInt64, name: String)
    /// authd is done with a right of this evaluation: its dialog, if any, has closed.
    case authorizationEnded(engine: UInt64)
    /// authd checked a password that the program of this evaluation put in its request.
    /// `user` is the account it named; authd found it, or it would have logged nothing.
    case passwordHandedOver(engine: UInt64, user: String, accepted: Bool)
    /// opendirectoryd is checking a password for this process. `process` is the name
    /// opendirectoryd logs for it, and `request` its name for the request.
    case passwordCheck(pid: Int32, process: String, request: String)
    /// sudo is about to ask for the password of `user` in the terminal. The log entry's pid is sudo's.
    case passwordPrompt(user: String)
}

/// A request for rights that authd received (AuthorizationCopyRights).
struct AuthorizationRequest: Equatable {
    var engine: UInt64
    /// The process that sent the request, as the kernel identifies it to authd.
    var pid: Int32
    /// authd's path for the process's code: its app bundle, or its executable.
    var path: String
    /// The rights asked for, named by the program. Nil when the list can't be read.
    var rights: [String]?
}

private func regex(_ pattern: String, _ options: NSRegularExpression.Options = []) -> NSRegularExpression {
    try! NSRegularExpression(pattern: pattern, options: options)
}

/// The text of each capture group of the first match, or nil when there is no match.
func firstMatch(_ regex: NSRegularExpression, in text: String) -> [String]? {
    guard let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text))
    else { return nil }
    return (1..<match.numberOfRanges).map { index in
        Range(match.range(at: index), in: text).map { String(text[$0]) } ?? ""
    }
}

// Greedy and anchored at the end, so text the caller chose (the reason, inside the
// options) cannot stand in for the real context and request id that end the message.
private let requestPattern = regex(
    #"^evaluate(?:ACL|Policy):\S* (?:operation:\S* )?options:(\{.*\}), uiDelegate:(\d+) on ContextProxy\[(\d+):[^\]]*\] rid:(\d+)$"#,
    .dotMatchesLineSeparators)
private let namePattern = regex(
    #"^Determined name (.*) and bundle ID (.*) for pid (\d+)$"#, .dotMatchesLineSeparators)
private let showingIDPattern = regex(#"^showing UI: <\w+ ID:(\d+)-"#)
private let showingPIDPattern = regex(#"[<,\s]pid: (\d+)\s*[,>]"#)
private let uiCompletedPattern = regex(#"^RemoteUI completed rid: (-?\d+)$"#)
private let keychainPIDPattern = regex(#"\((\d+)\); ACL: "#)
private let agentQueryPattern = regex(#"^new SecurityAgentXPCQuery\((0x[0-9a-fA-F]+)\)$"#)
private let agentQueryEndPattern = regex(#"^SecurityAgentXPCQuery\((0x[0-9a-fA-F]+)\) dying$"#)
private let authorizationRequestPattern = regex(
    #" \(PID (\d+)\) evaluates \d+ rights with flags [0-9a-fA-F]+ \(engine (\d+), token \d+\): "#)
// The mechanism's name comes from authd's rules, which only an administrator can change.
private let mechanismPattern = regex(#"^engine (\d+): running mechanism (.+) \(\d+ of \d+\)$"#, .dotMatchesLineSeparators)
// The right's name and the paths come first and can hold any text; the engine ends the line.
private let authorizationEndPattern = regex(#"\(engine (\d+)\)$"#)
private let evaluationFailedPattern = regex(#"^Evaluate cancelled or failed -?\d+ \(engine (\d+)\)$"#)
// The user name comes from the program, so the engine is read where the program can't write:
// at the start of a failure, at the end of a success.
private let checkpwFailedPattern = regex(
    #"^engine (\d+): checkpw\(\) returned -?\d+; failed to authenticate user (.*) \(uid \d+\)\.$"#, .dotMatchesLineSeparators)
private let checkpwSucceededPattern = regex(
    #"^checkpw\(\) succeeded, creating credential for user (.*) \(engine (\d+)\)$"#, .dotMatchesLineSeparators)
// opendirectoryd writes the numbers before the process's name, which the process chose.
private let directoryRequestPattern = regex(#"^UID: \d+, EUID: \d+, GID: \d+, EGID: \d+, PID: (\d+), PROC: "#)
private let passwordCheckPattern = regex(" (" + passwordCheckRequests.joined(separator: "|") + ")" + NSRegularExpression.escapedPattern(for: directoryRequestInfix))

/// "UID: …, PID: %d, PROC: %s ODRecordVerifyPassword request, NodeID: …". The pid comes
/// before the process's name, so the name can't change it. A name that imitates a request can
/// only change the name and request the window shows, and only for its own process.
private func parsePasswordCheck(_ text: String) -> Message? {
    let string = text as NSString
    guard let head = directoryRequestPattern.firstMatch(in: text, range: NSRange(location: 0, length: string.length)),
          let pid = Int32(string.substring(with: head.range(at: 1)))
    else { return nil }
    let start = head.range.location + head.range.length
    guard let request = passwordCheckPattern.firstMatch(in: text, range: NSRange(location: start, length: string.length - start))
    else { return nil }
    return .passwordCheck(pid: pid, process: string.substring(with: NSRange(location: start, length: request.range.location - start)),
                          request: string.substring(with: request.range(at: 1)))
}

/// authd's "checkpw()" lines, read or not.
func isCheckpw(_ text: String) -> Bool {
    (text.hasPrefix(checkpwFailedPrefix) && text.contains(checkpwFailedInfix)) || text.hasPrefix(checkpwSucceededPrefix)
}

/// sudo's line before it asks for a password, read or not. Compares code units, like the log.
func isPasswordPrompt(_ text: String) -> Bool {
    text.utf16.starts(with: sudoPromptPrefix.utf16) && text.utf16.reversed().starts(with: sudoPromptSuffix.utf16.reversed())
}

/// "Process %s (PID %d) evaluates %ld rights with flags %08x (engine %llu, token %llu): %@".
/// The path before and the rights after can hold any text the program chose, so the message
/// counts only when the part between them occurs in it once.
private func parseAuthorizationRequest(_ text: String) -> Message? {
    let string = text as NSString
    let start = authorizationRequestPrefix.utf16.count
    let matches = authorizationRequestPattern.matches(in: text, range: NSRange(location: start, length: string.length - start))
    guard matches.count == 1, let match = matches.first,
          let pid = Int32(string.substring(with: match.range(at: 1))),
          let engine = UInt64(string.substring(with: match.range(at: 2)))
    else { return nil }
    var scanner = PlistScanner(string.substring(from: match.range.location + match.range.length))
    let rights = scanner.array().flatMap { scanner.isAtEnd() ? $0 : nil }
    return .authorizationRequest(AuthorizationRequest(
        engine: engine, pid: pid, path: string.substring(with: NSRange(location: start, length: match.range.location - start)),
        rights: rights))
}

/// The engine that ends a "Succeeded authorizing right…" or "Failed to authorize right…" line.
private func parseAuthorizationEnd(_ text: String) -> Message? {
    firstMatch(authorizationEndPattern, in: text).flatMap { UInt64($0[0]) }.map { .authorizationEnded(engine: $0) }
}

/// The pid and path in "displaying keychain prompt for %s(%d); ACL: %@". Both the path and
/// the ACL (whose descriptions the item's creator wrote) can hold any text, so the message
/// counts only when "(pid); ACL: " occurs in it once.
private func parseKeychainPrompt(_ text: String) -> Message? {
    let string = text as NSString
    let start = keychainPromptPrefix.utf16.count
    let matches = keychainPIDPattern.matches(in: text, range: NSRange(location: start, length: string.length - start))
    guard matches.count == 1, let match = matches.first,
          let pid = Int32(string.substring(with: match.range(at: 1)))
    else { return nil }
    let path = string.substring(with: NSRange(location: start, length: match.range.location - start))
    return .keychainPrompt(pid: pid, path: path)
}

/// Compares code units, not characters: what follows the prefix can't merge into it.
func isKeychainPrompt(_ text: String) -> Bool { text.utf8.starts(with: keychainPromptPrefix.utf8) }

/// authd's "engine N: running mechanism …" line, read or not.
func isMechanism(_ text: String) -> Bool { text.hasPrefix(mechanismPrefix) && text.contains(mechanismInfix) }

/// The message's meaning, or nil when the watcher can't read it.
func parseMessage(_ text: String) -> Message? {
    if isKeychainPrompt(text) { return parseKeychainPrompt(text) }
    if text.hasPrefix(authorizationRequestPrefix) { return parseAuthorizationRequest(text) }
    if text.hasPrefix(directoryRequestPrefix) { return parsePasswordCheck(text) }
    if isPasswordPrompt(text) {
        let user = text.utf16.dropFirst(sudoPromptPrefix.utf16.count).dropLast(sudoPromptSuffix.utf16.count)
        return String(user).map { .passwordPrompt(user: $0) }
    }
    // Before the mechanisms: the user name in a checkpw line is the program's text.
    if let groups = firstMatch(checkpwFailedPattern, in: text), let engine = UInt64(groups[0]) {
        return .passwordHandedOver(engine: engine, user: groups[1], accepted: false)
    }
    if let groups = firstMatch(checkpwSucceededPattern, in: text), let engine = UInt64(groups[1]) {
        return .passwordHandedOver(engine: engine, user: groups[0], accepted: true)
    }
    if isCheckpw(text) { return nil }
    if isMechanism(text) {
        return firstMatch(mechanismPattern, in: text).flatMap { groups in
            UInt64(groups[0]).map { .mechanism(engine: $0, name: groups[1]) }
        }
    }
    if text.hasPrefix(authorizedPrefix) || text.hasPrefix(notAuthorizedPrefix) { return parseAuthorizationEnd(text) }
    if text.hasPrefix(evaluationFailedPrefix) {
        return firstMatch(evaluationFailedPattern, in: text).flatMap { UInt64($0[0]) }.map { .authorizationEnded(engine: $0) }
    }
    if text.hasPrefix(agentQueryPrefix) { return firstMatch(agentQueryPattern, in: text).map { .agentQuery(query: $0[0]) } }
    if text.hasPrefix(agentQueryEndPrefix) {
        return firstMatch(agentQueryEndPattern, in: text).map { .agentQueryEnded(query: $0[0]) }
    }
    if text.hasPrefix(uiCompletedPrefix) {
        // Logged with %d, while requests carry it with %u: the same 32 bits.
        guard let rid = firstMatch(uiCompletedPattern, in: text).flatMap({ Int32($0[0]) }) else { return nil }
        return .uiCompleted(requestID: UInt64(UInt32(bitPattern: rid)))
    }
    if text.hasPrefix("showing UI:") {
        guard let pid = firstMatch(showingPIDPattern, in: text).flatMap({ Int32($0[0]) }) else { return nil }
        let id = firstMatch(showingIDPattern, in: text).flatMap { UInt64($0[0]) }
        return .showingUI(requestID: id, pid: pid)
    }
    if text.hasPrefix("Determined name ") {
        guard let groups = firstMatch(namePattern, in: text), let pid = Int32(groups[2]) else { return nil }
        return .name(pid: pid, name: groups[0])
    }
    guard let groups = firstMatch(requestPattern, in: text),
          let options = parseOptions(groups[0]),
          let uiDelegate = Int(groups[1]), let pid = Int32(groups[2]), let id = UInt64(groups[3])
    else { return nil }
    return .request(Request(
        id: id, pid: pid, reason: options[OptionKey.reason],
        interactive: options[OptionKey.notInteractive] != "1",
        drawsOwnDialog: uiDelegate != 0,
        texts: options.filter { key, value in
            Int(value) == nil && !["{", "(", "<"].contains { value.hasPrefix($0) }
        }))
}

/// Reads an options dictionary as NSDictionary prints it, keeping values as text:
/// `{\n    1096 = 1;\n    2 = "store TOKEN for app";\n}`. Nil if it isn't one.
func parseOptions(_ text: String) -> [String: String]? {
    var scanner = PlistScanner(text)
    return scanner.dictionary()
}

/// Reads the old-style property list text that NSDictionary's description produces.
struct PlistScanner {
    private let chars: [Unicode.Scalar]
    private var index = 0

    init(_ text: String) { chars = Array(text.unicodeScalars) }

    mutating func dictionary() -> [String: String]? {
        guard take("{") else { return nil }
        var result: [String: String] = [:]
        while true {
            skipSpace()
            if take("}") { return result }
            guard let key = value() else { return nil }
            skipSpace()
            guard take("=") else { return nil }
            skipSpace()
            guard let value = value() else { return nil }
            skipSpace()
            guard take(";") else { return nil }
            result[key] = value
        }
    }

    /// An array as NSArray prints it, keeping values as text: `(\n    "system.privilege.admin"\n)`.
    mutating func array() -> [String]? {
        guard take("(") else { return nil }
        var result: [String] = []
        skipSpace()
        if take(")") { return result }
        while true {
            skipSpace()
            guard let value = value(endingAt: "=;,)") else { return nil }
            result.append(value)
            skipSpace()
            if take(")") { return result }
            guard take(",") else { return nil }
        }
    }

    /// Whether only white space is left.
    mutating func isAtEnd() -> Bool {
        skipSpace()
        return index == chars.count
    }

    /// A quoted string, a nested collection kept as raw text, or a bare word, which ends at
    /// white space or at one of `terminators`.
    private mutating func value(endingAt terminators: String = "=;") -> String? {
        guard index < chars.count else { return nil }
        switch chars[index] {
        case "\"": return quoted()
        case "{", "(", "<": return nested()
        default:
            let start = index
            while index < chars.count, !terminators.unicodeScalars.contains(chars[index]),
                  !chars[index].properties.isWhitespace {
                index += 1
            }
            return index > start ? text(chars[start..<index]) : nil
        }
    }

    private mutating func quoted() -> String? {
        index += 1
        var units: [UInt16] = []
        while index < chars.count {
            let char = chars[index]
            index += 1
            if char == "\"" { return String(decoding: units, as: UTF16.self) }
            guard char == "\\" else {
                units.append(contentsOf: Character(char).utf16)
                continue
            }
            guard index < chars.count else { return nil }
            let escaped = chars[index]
            index += 1
            switch escaped {
            case "n": units.append(10)
            case "t": units.append(9)
            case "r": units.append(13)
            case "a": units.append(7)
            case "b": units.append(8)
            case "f": units.append(12)
            case "v": units.append(11)
            case "U", "u":
                guard let unit = number(radix: 16, maxDigits: 4) else { return nil }
                units.append(unit)
            case "0"..."7":
                index -= 1
                guard let unit = number(radix: 8, maxDigits: 3) else { return nil }
                units.append(unit)
            default: units.append(contentsOf: Character(escaped).utf16)
            }
        }
        return nil
    }

    private mutating func number(radix: UInt32, maxDigits: Int) -> UInt16? {
        var value: UInt32 = 0
        var digits = 0
        while digits < maxDigits, index < chars.count,
              let digit = Character(chars[index]).hexDigitValue, UInt32(digit) < radix {
            value = value * radix + UInt32(digit)
            index += 1
            digits += 1
        }
        return digits > 0 ? UInt16(value & 0xFFFF) : nil
    }

    private mutating func nested() -> String? {
        let start = index
        var depth = 0
        while index < chars.count {
            let char = chars[index]
            if char == "\"" {
                guard quoted() != nil else { return nil }
                continue
            }
            index += 1
            if "{(<".unicodeScalars.contains(char) {
                depth += 1
            } else if "})>".unicodeScalars.contains(char) {
                depth -= 1
                if depth == 0 { return text(chars[start..<index]) }
            }
        }
        return nil
    }

    private mutating func skipSpace() {
        while index < chars.count, chars[index].properties.isWhitespace { index += 1 }
    }

    private mutating func take(_ char: Unicode.Scalar) -> Bool {
        guard index < chars.count, chars[index] == char else { return false }
        index += 1
        return true
    }

    private func text(_ scalars: ArraySlice<Unicode.Scalar>) -> String {
        var view = String.UnicodeScalarView()
        view.append(contentsOf: scalars)
        return String(view)
    }
}

// MARK: - Tying messages to dialogs

/// Which part of macOS shows a dialog.
enum DialogKind: Equatable {
    /// coreauthd: Touch ID or your password, for LocalAuthentication.
    case touchID
    /// SecurityAgent, for securityd: whether a program may use an item in a keychain kept in
    /// a file, such as the login keychain (the "allow access" prompt).
    case keychain
    /// SecurityAgent, for authd: an administrator's password or Touch ID, to grant a program
    /// rights such as running a command as root ("… wants to make changes").
    case authorization
    /// No dialog: sudo asks for your password in the terminal.
    case terminalPassword
    /// No dialog: opendirectoryd checks a password for a process that read it itself, in a
    /// terminal or a window of its own, or kept it from before.
    case passwordCheck
    /// No dialog: authd checks a user name and password that the program put in its request.
    case passwordHandover

    var name: String {
        switch self {
        case .touchID: "Touch ID / password dialog"
        case .keychain: "Keychain access dialog"
        case .authorization: "Authorization dialog"
        case .terminalPassword: "Terminal password prompt"
        case .passwordCheck: "Password check by opendirectoryd"
        case .passwordHandover: "Password check by authd"
        }
    }

    /// The name in a window's title.
    var shortName: String {
        switch self {
        case .touchID: "Touch ID dialog"
        case .keychain: "Keychain dialog"
        case .authorization: "Authorization dialog"
        case .terminalPassword: "Password prompt"
        case .passwordCheck: "Password check"
        case .passwordHandover: "Password given to authd"
        }
    }
}

/// What ties a dialog to the message that says it closed.
enum DialogKey: Hashable {
    /// coreauthd's request id, which starts the dialog's ID in "showing UI".
    case request(UInt64)
    /// The securityd thread that logged the keychain prompt. It waits for the answer, so it
    /// handles no other request until the dialog closes.
    case securitydThread(UInt64)
    /// authd's number for the evaluation of a request, which all its messages carry.
    case authorizationEngine(UInt64)
    /// sudo's pid: its prompt ends when opendirectoryd checks the password typed, or when sudo exits.
    case passwordPrompt(Int32)
}

struct Dialog: Equatable {
    var timestamp: String
    var pid: Int32
    /// The name the dialog shows. For a keychain or authorization dialog, securityd's or
    /// authd's path for the program, which the dialog names it after; for a password given to
    /// authd, authd's path for it. For a password check, the name opendirectoryd logs for the process.
    var name: String?
    var reason: String?
    var matchedBy: ReasonMatch
    /// The program draws this dialog itself, so it decides everything it shows.
    var ownDialog = false
    /// The texts the program sent with its request; see `Request.texts`.
    var texts: [String: String] = [:]
    var kind = DialogKind.touchID
    /// Nil when the watcher can't tell when the dialog closes: then its window stays open.
    var key: DialogKey? = nil
    /// For an authorization dialog, the rights the program asked for; nil if unreadable.
    var rights: [String]? = nil
    /// For a Touch ID dialog, the authorization dialogs on screen when it came, or closed in
    /// the seconds before. SecurityAgent asks for Touch ID for those on its own behalf.
    var authorizationsOnScreen: [Dialog] = []
    /// For a terminal password prompt or a password given to authd, the account whose
    /// password it is, as sudo or the program named it.
    var account: String? = nil
    /// For a password check, opendirectoryd's name for the request, such as ODRecordVerifyPassword.
    var check: String? = nil
    /// For a password given to authd, whether authd accepted it.
    var accepted: Bool? = nil
}

/// How the dialog was tied to the request that carries its reason text.
enum ReasonMatch: Equatable { case requestID, pid, nothing }

enum Finding: Equatable {
    case dialog(Dialog)
    /// The dialog reported earlier is no longer on screen: you answered it, or the program
    /// withdrew it. `timestamp` is when it closed.
    case closed(Dialog, timestamp: String)
    /// An interactive request with a reason or other text that no dialog followed.
    case unanswered(Request, timestamp: String)
    /// Something the watcher doesn't understand. Problems with the same key get a
    /// window only once; a nil key gets one every time.
    case problem(key: String?, text: String)
}

/// Follows coreauthd's, securityd's, authd's, opendirectoryd's and sudo's messages and reports
/// each dialog, prompt and password check, with its reason text and name when coreauthd logs them.
final class Correlator {
    /// How long a request with a text may wait for its "showing UI" line.
    static let dialogDeadline: TimeInterval = 3
    /// A process's password checks this close together count as one: sudo sends two requests
    /// for one password.
    static let checkInterval: TimeInterval = 10

    private struct Pending {
        var request: Request
        var timestamp: String
        var seen: Date
        var shown = false
    }

    private var requests: [UInt64: Pending] = [:]
    private var names: [Int32: (name: String, seen: Date)] = [:]
    private var formatsReported: Set<String> = []
    /// The securityd threads that just logged a keychain prompt, readable or not. The
    /// SecurityAgent query that follows on the same thread shows that prompt.
    private var keychainPrompts: [UInt64?: Date] = [:]
    /// The dialogs reported and not yet closed, whose closing the watcher can see.
    private var openDialogs: [DialogKey: Dialog] = [:]
    /// The SecurityAgent query showing each open keychain dialog, by its securityd thread.
    private var promptQueries: [UInt64: String] = [:]
    /// authd's requests by engine. Kept for an hour, not until their end: a request for
    /// several rights can show a dialog for each.
    private var authorizationRequests: [UInt64: (request: AuthorizationRequest, seen: Date)] = [:]
    /// Engines that showed a dialog the watcher couldn't tie to a request, reported once each.
    private var unexplainedEngines: [UInt64: Date] = [:]
    /// Authorization dialogs that closed in the last seconds, with when.
    private var closedAuthorizations: [(dialog: Dialog, closed: Date)] = []
    /// When opendirectoryd last checked a password for each pid.
    private var checkedPids: [Int32: Date] = [:]

    /// The pids of the sudo prompts reported and not yet ended.
    var promptPids: [Int32] {
        openDialogs.keys.compactMap { if case .passwordPrompt(let pid) = $0 { pid } else { nil } }.sorted()
    }

    /// sudo exited without a password checked: its prompt has ended.
    func promptEnded(pid: Int32, at timestamp: String) -> [Finding] { close(.passwordPrompt(pid), at: timestamp) }

    func handle(_ event: LogEvent, at now: Date) -> [Finding] {
        var findings = expire(at: now)
        if let problem = checkFormat(event.format) { findings.append(problem) }
        if isKeychainPrompt(event.message) {
            keychainPrompts[event.thread] = now
            if let thread = event.thread {
                // The thread has moved on to another prompt: what it tracked before is stale.
                openDialogs[.securitydThread(thread)] = nil
                promptQueries[thread] = nil
            }
        }
        guard let message = parseMessage(event.message) else {
            if event.message.hasPrefix("showing UI:") {
                findings.append(.problem(key: nil, text: """
                    macOS showed a Touch ID or password dialog, but the watcher couldn't read which process asked for it. Deny it.
                    \(event.message)
                    """))
            } else if isKeychainPrompt(event.message) {
                findings.append(.problem(key: nil, text: """
                    macOS is showing a keychain access dialog, but the watcher couldn't read which process asked for it. Deny it.
                    \(event.message)
                    """))
            } else if isCheckpw(event.message) {
                findings.append(.problem(key: nil, text: """
                    A program gave authd a password itself, without a dialog, but the watcher couldn't read which program or whose password.
                    \(event.message)
                    """))
            } else if isMechanism(event.message) {
                findings.append(.problem(key: nil, text: """
                    macOS may be showing an authorization dialog (an administrator's password or Touch ID), but the watcher couldn't read which process asked for it. Deny or cancel it.
                    \(event.message)
                    """))
            } else if event.message.hasPrefix(directoryRequestPrefix) {
                findings.append(.problem(key: nil, text: """
                    A process had opendirectoryd check a password it read itself, but the watcher couldn't read which process.
                    \(event.message)
                    """))
            } else {
                findings.append(.problem(
                    key: "unreadable " + (event.format ?? String(event.message.prefix(24))),
                    text: "The watcher couldn't read this message, so it may miss dialogs, reason texts or names:\n\(event.message)"))
            }
            return findings
        }
        switch message {
        case .request(let request) where request.interactive && request.drawsOwnDialog:
            // No "showing UI" line will follow: the request is the only sign of the dialog.
            findings.append(.dialog(Dialog(
                timestamp: event.timestamp, pid: request.pid, name: nil, reason: request.reason,
                matchedBy: .requestID, ownDialog: true, texts: request.texts,
                authorizationsOnScreen: authorizationsOnScreen())))
        case .request(let request):
            if request.interactive {
                requests[request.id] = Pending(request: request, timestamp: event.timestamp, seen: now)
            }
        case .name(let pid, let name):
            names[pid] = (name, now)
        case .showingUI(let id, let pid):
            var dialog = Dialog(timestamp: event.timestamp, pid: pid, name: nil, reason: nil, matchedBy: .nothing,
                                key: id.map(DialogKey.request), authorizationsOnScreen: authorizationsOnScreen())
            if let name = names[pid], now.timeIntervalSince(name.seen) < 30 { dialog.name = name.name }
            if let id, requests[id] != nil {
                requests[id]!.shown = true
                dialog.reason = requests[id]!.request.reason
                dialog.matchedBy = .requestID
            } else if let latest = requests.values.filter({ $0.request.pid == pid }).max(by: { $0.seen < $1.seen }) {
                requests[latest.request.id]!.shown = true
                dialog.reason = latest.request.reason
                dialog.matchedBy = .pid
            }
            findings.append(open(dialog))
        case .uiCompleted(let id):
            findings += close(.request(id), at: event.timestamp)
        case .keychainPrompt(let pid, let path):
            findings.append(open(Dialog(
                timestamp: event.timestamp, pid: pid, name: path, reason: nil, matchedBy: .nothing, kind: .keychain,
                key: event.thread.map(DialogKey.securitydThread))))
        case .agentQuery(let query):
            if keychainPrompts.removeValue(forKey: event.thread) == nil {
                findings.append(.problem(key: nil, text: """
                    securityd is having SecurityAgent show a dialog that is not a keychain access prompt the watcher knows, such as a request to unlock a keychain. The watcher can't tell which process asked.
                    If a keychain or password dialog is on screen now and no window names the process that asked, deny or cancel it.
                    """))
            } else if let thread = event.thread, openDialogs[.securitydThread(thread)] != nil {
                promptQueries[thread] = query
            }
        case .agentQueryEnded(let query):
            // Only the query that showed the prompt, ending on the thread that logged both.
            if let thread = event.thread, promptQueries[thread] == query {
                promptQueries[thread] = nil
                findings += close(.securitydThread(thread), at: event.timestamp)
            }
        case .authorizationRequest(let request):
            authorizationRequests[request.engine] = (request, now)
        case .mechanism(let engine, let name):
            // A privileged mechanism runs in authorizationhost, as root, and shows nothing.
            // One dialog per engine is enough: more mechanisms may run while it is shown.
            guard !name.hasSuffix(",privileged"), openDialogs[.authorizationEngine(engine)] == nil else { break }
            if let request = authorizationRequests[engine]?.request {
                findings.append(open(Dialog(
                    timestamp: event.timestamp, pid: request.pid, name: request.path, reason: nil, matchedBy: .nothing,
                    kind: .authorization, key: .authorizationEngine(engine), rights: request.rights)))
            } else if unexplainedEngines.updateValue(now, forKey: engine) == nil {
                findings.append(.problem(key: nil, text: """
                    macOS is showing an authorization dialog (an administrator's password or Touch ID), but the watcher couldn't tell which process asked for it. Deny or cancel it.
                    \(event.message)
                    """))
            }
        case .authorizationEnded(let engine):
            let closing = close(.authorizationEngine(engine), at: event.timestamp)
            for case .closed(let dialog, _) in closing { closedAuthorizations.append((dialog, now)) }
            findings += closing
        case .passwordHandedOver(let engine, let user, let accepted):
            if let request = authorizationRequests[engine]?.request {
                findings.append(.dialog(Dialog(
                    timestamp: event.timestamp, pid: request.pid, name: request.path, reason: nil, matchedBy: .nothing,
                    kind: .passwordHandover, rights: request.rights, account: user, accepted: accepted)))
            } else {
                findings.append(.problem(key: nil, text: """
                    A program gave authd the password of \(quoted(user)) itself, without a dialog, and authd \(accepted ? "accepted" : "rejected") it, but the watcher couldn't tell which program.
                    \(event.message)
                    """))
            }
        case .passwordPrompt(let user):
            guard let pid = event.pid else {
                findings.append(.problem(key: nil, text: """
                    sudo is asking for a password in a terminal, but the log didn't say which process it is.
                    \(event.message)
                    """))
                break
            }
            // Asking again before any check, after an empty answer, is the same prompt.
            guard openDialogs[.passwordPrompt(pid)] == nil else { break }
            findings.append(open(Dialog(
                timestamp: event.timestamp, pid: pid, name: nil, reason: nil, matchedBy: .nothing,
                kind: .terminalPassword, key: .passwordPrompt(pid), account: user)))
        case .passwordCheck(let pid, let process, let request):
            let recent = checkedPids[pid].map { now.timeIntervalSince($0) < Self.checkInterval } ?? false
            checkedPids[pid] = now
            if openDialogs[.passwordPrompt(pid)] != nil {
                // The password typed at sudo's prompt: the prompt has ended.
                findings += close(.passwordPrompt(pid), at: event.timestamp)
            } else if !recent {
                findings.append(.dialog(Dialog(
                    timestamp: event.timestamp, pid: pid, name: process, reason: nil, matchedBy: .nothing,
                    kind: .passwordCheck, check: request)))
            }
        }
        return findings
    }

    /// The authorization dialogs open now, or closed in the last seconds: log messages from
    /// different processes may arrive a little out of order.
    private func authorizationsOnScreen() -> [Dialog] {
        openDialogs.values.filter { $0.kind == .authorization }.sorted { ($0.timestamp, $0.pid) < ($1.timestamp, $1.pid) }
            + closedAuthorizations.map(\.dialog)
    }

    private func open(_ dialog: Dialog) -> Finding {
        if let key = dialog.key { openDialogs[key] = dialog }
        return .dialog(dialog)
    }

    private func close(_ key: DialogKey, at timestamp: String) -> [Finding] {
        guard let dialog = openDialogs.removeValue(forKey: key) else { return [] }
        return [.closed(dialog, timestamp: timestamp)]
    }

    /// Reports requests with a reason text whose dialog never came, and forgets old state.
    func expire(at now: Date) -> [Finding] {
        var findings: [Finding] = []
        for (id, pending) in requests.sorted(by: { $0.key < $1.key }) {
            let age = now.timeIntervalSince(pending.seen)
            if !pending.shown, age >= Self.dialogDeadline {
                requests[id] = nil
                if !pending.request.texts.isEmpty {
                    findings.append(.unanswered(pending.request, timestamp: pending.timestamp))
                }
            } else if age >= 120 {
                requests[id] = nil
            }
        }
        names = names.filter { now.timeIntervalSince($0.value.seen) < 120 }
        keychainPrompts = keychainPrompts.filter { now.timeIntervalSince($0.value) < Self.dialogDeadline }
        authorizationRequests = authorizationRequests.filter { now.timeIntervalSince($0.value.seen) < 3600 }
        unexplainedEngines = unexplainedEngines.filter { now.timeIntervalSince($0.value) < 3600 }
        closedAuthorizations.removeAll { now.timeIntervalSince($0.closed) >= Self.dialogDeadline }
        checkedPids = checkedPids.filter { now.timeIntervalSince($0.value) < Self.checkInterval }
        return findings
    }

    private func checkFormat(_ format: String?) -> Finding? {
        let key = format ?? ""
        guard !knownFormats.contains(key), formatsReported.insert(key).inserted else { return nil }
        guard let format else {
            return .problem(key: "format missing", text: "Log entries no longer say which message format they use, so the watcher can't tell when macOS changes its messages.")
        }
        return .problem(key: "format " + format, text: "coreauthd, securityd, authd, opendirectoryd or sudo logged a message in a format the watcher doesn't know, so macOS may have changed its log:\n\(format)")
    }
}

/// The findings in recorded ndjson (as `log show --style ndjson` prints it), timed by
/// the entries' own timestamps.
func findings(inRecording text: String) -> [Finding] {
    let correlator = Correlator()
    var now = Date.distantPast
    var result: [Finding] = []
    for line in text.split(separator: "\n") {
        switch parseLogLine(String(line)) {
        case .event(let event):
            now = logDate(event.timestamp) ?? now
            result += correlator.handle(event, at: now)
        case .unreadable(let kind, let text):
            result.append(.problem(key: nil, text: "The log has a line the watcher can't read (\(kind)):\n\(text)"))
        case .banner, .nothing:
            break
        }
    }
    return result + correlator.expire(at: now.addingTimeInterval(3600))
}

// MARK: - The process chain

struct ProcessFacts: Equatable {
    var ppid: Int32
    var uid: uid_t
    /// Seconds since 1970, from the kernel.
    var started: Double
    /// Nil when the kernel didn't say.
    var identity: KernelIdentity? = nil
}

/// How the kernel tells processes apart, from proc_pidinfo's PROC_PIDUNIQIDENTIFIERINFO,
/// which Apple leaves out of the SDK's headers.
struct KernelIdentity: Equatable {
    /// Never given to another process while macOS runs, and kept when the process runs
    /// another program.
    var uniqueID: UInt64
    /// Changes each time the process runs another program (exec).
    var version: Int32
    /// The version of the process that forked this one, at that moment. Unlike the parent
    /// pid, it stays the same when that process exits and launchd adopts this one.
    var parentVersion: Int32
    /// The unique id of the parent. An exec after the parent exited makes it launchd's, so
    /// it can't tell who forked the process.
    var parentUniqueID: UInt64
}

/// xnu's struct proc_uniqidentifierinfo.
private struct UniqueIdentifierInfo {
    var uuid: (UInt64, UInt64) = (0, 0)
    var uniqueID: UInt64 = 0
    var parentUniqueID: UInt64 = 0
    var version: Int32 = 0
    var originalParentVersion: Int32 = 0
    var reserved: (UInt64, UInt64) = (0, 0)
}
private let procPidUniqueIdentifierInfo: Int32 = 17
let uniqueIdentifierInfoSize = MemoryLayout<UniqueIdentifierInfo>.size

func kernelIdentity(_ pid: Int32) -> KernelIdentity? {
    var info = UniqueIdentifierInfo()
    let size = Int32(MemoryLayout<UniqueIdentifierInfo>.size)
    guard proc_pidinfo(pid, procPidUniqueIdentifierInfo, 0, &info, size) == size else { return nil }
    return KernelIdentity(uniqueID: info.uniqueID, version: info.version, parentVersion: info.originalParentVersion,
                          parentUniqueID: info.parentUniqueID)
}

func kernelFacts(_ pid: Int32) -> ProcessFacts? {
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0, size > 0 else { return nil }
    let start = info.kp_proc.p_un.__p_starttime
    return ProcessFacts(
        ppid: info.kp_eproc.e_ppid, uid: info.kp_eproc.e_ucred.cr_uid,
        started: Double(start.tv_sec) + Double(start.tv_usec) / 1_000_000, identity: kernelIdentity(pid))
}

func executablePath(_ pid: Int32) -> String? {
    var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
    return String(cString: buffer)
}

/// A process's command line, as ps shows it. The kernel gives it only for your own
/// processes, and each process can rewrite its own.
func arguments(_ pid: Int32) -> String? {
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    var size = 0
    guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
    var buffer = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > 4 else { return nil }
    let argc = buffer.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
    var index = 4
    while index < size, buffer[index] != 0 { index += 1 }  // the executable's path
    while index < size, buffer[index] == 0 { index += 1 }
    var parts: [String] = []
    while parts.count < argc, index < size {
        let end = buffer[index..<size].firstIndex(of: 0) ?? size
        parts.append(String(decoding: buffer[index..<end], as: UTF8.self))
        index = end + 1
    }
    let line = parts.joined(separator: " ")
    return line.count > 4096 ? String(line.prefix(4096)) + "…" : line
}

/// A process as the history recorded it while it ran.
struct RecordedProcess: Equatable {
    var pid: Int32
    var ppid: Int32
    var uid: uid_t
    var started: Double
    /// As the kernel gave it when the history first saw the process.
    var identity: KernelIdentity
    /// The program it ran last, and its command line then.
    var executable: String?
    var command: String?
    /// The code of that program, as the kernel checked it while it ran.
    var code: CodeIdentity? = nil
    /// When it exited, in seconds since 1970; nil while it runs.
    var exited: Double? = nil
}

/// The code a process runs, as the kernel checks it.
struct CodeIdentity: Equatable {
    /// The hash of the code directory that the kernel checks the process's code pages
    /// against. It stays that of the code that runs even if the file is replaced.
    var cdhash: String
    /// Whether the kernel still considers the running code valid.
    var valid: Bool
    /// The kernel's platform-binary flag: the code is part of macOS, signed by Apple.
    var platform = false
}

/// Who signed a program outside macOS, with a certificate Apple issued: a Developer ID
/// (Apple checks who buys one) or the Mac App Store's.
struct Signer: Equatable {
    enum Kind: Equatable { case developerID, appStore }
    var kind: Kind
    /// The leaf certificate's name, e.g. "Developer ID Application: Google LLC (EQHXZ8M8AV)".
    var certificate: String
    var team: String?
    var identifier: String?
}

/// What an executable file's signature says.
struct FileSignature: Equatable {
    var cdhash: String
    /// Nil when no Developer ID or Mac App Store certificate signed it.
    var signer: Signer?
}

/// The signature of the code a process runs.
enum Signature: Equatable {
    case signed(Signer)
    /// Valid code, but no Developer ID or Mac App Store certificate signed it.
    case notAppleIssued
    case unknown(String)
}

protocol ProcessSource {
    func facts(_ pid: Int32) -> ProcessFacts?
    /// The executable's path as the kernel knows it, which the process can't rewrite.
    func executable(_ pid: Int32) -> String?
    /// The command lines, which each process can rewrite.
    func commandLines(_ pids: [Int32]) -> [Int32: String]
    func code(_ pid: Int32) -> CodeIdentity?
    func signature(_ executable: String) -> Result<FileSignature, Error>
    /// The process that had this version, as the history recorded it, even if it has exited.
    func recorded(version: Int32) -> RecordedProcess?
    /// The last process the history recorded with this pid, even if it has exited.
    func recorded(pid: Int32) -> RecordedProcess?
}

func hex(_ bytes: some Sequence<UInt8>) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private typealias CsopsFunction = @convention(c) (pid_t, UInt32, UnsafeMutableRawPointer?, Int) -> Int32
/// The kernel's code-signing call for a process, from libSystem.
private let csops: CsopsFunction? = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "csops")
    .map { unsafeBitCast($0, to: CsopsFunction.self) }
private let csOpsStatus: UInt32 = 0
private let csOpsCDHash: UInt32 = 5
private let csValid: UInt32 = 0x1
private let csPlatformBinary: UInt32 = 0x0400_0000

/// The code the process runs, as the kernel checks it.
func codeIdentity(_ pid: Int32) -> CodeIdentity? {
    guard let csops else { return nil }
    var hash = [UInt8](repeating: 0, count: 20)
    var status: UInt32 = 0
    guard csops(pid, csOpsCDHash, &hash, hash.count) == 0,
          csops(pid, csOpsStatus, &status, MemoryLayout<UInt32>.size) == 0
    else { return nil }
    return CodeIdentity(cdhash: hex(hash), valid: status & csValid != 0, platform: status & csPlatformBinary != 0)
}

struct LiveProcesses: ProcessSource {
    /// Nil where nothing records processes, as in --demo: a chain then stops where a
    /// parent has exited.
    var history: ProcessHistory? = nil

    func recorded(version: Int32) -> RecordedProcess? { history?.process(version: version) }

    func recorded(pid: Int32) -> RecordedProcess? { history?.process(pid: pid) }

    func code(_ pid: Int32) -> CodeIdentity? { codeIdentity(pid) }

    func facts(_ pid: Int32) -> ProcessFacts? { kernelFacts(pid) }

    func executable(_ pid: Int32) -> String? { executablePath(pid) }

    func commandLines(_ pids: [Int32]) -> [Int32: String] {
        // ps is setuid root, so it can read the arguments of root's processes (login,
        // launchd), which sysctl(KERN_PROCARGS2) refuses to a normal user.
        guard !pids.isEmpty else { return [:] }
        let ps = Process()
        ps.executableURL = URL(fileURLWithPath: "/bin/ps")
        ps.arguments = ["-ww", "-o", "pid=,command=", "-p", pids.map(String.init).joined(separator: ",")]
        let output = Pipe()
        ps.standardOutput = output
        ps.standardError = FileHandle.nullDevice
        ps.standardInput = FileHandle.nullDevice
        guard (try? ps.run()) != nil else { return [:] }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        ps.waitUntilExit()
        var result: [Int32: String] = [:]
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let row = line.drop { $0 == " " }
            guard let space = row.firstIndex(of: " "), let pid = Int32(row[..<space]) else { continue }
            result[pid] = String(row[row.index(after: space)...])
        }
        return result
    }

    func signature(_ executable: String) -> Result<FileSignature, Error> {
        Result { try fileSignature(executable) }
    }
}

private func requirement(_ text: String) -> SecRequirement {
    var requirement: SecRequirement?
    let status = SecRequirementCreateWithString(text as CFString, [], &requirement)
    guard status == errSecSuccess, let requirement else { fatalError("can't compile \(text): status \(status)") }
    return requirement
}

/// Certificates that Apple's root, built into macOS, vouches for, with the marks Apple puts
/// on a Developer ID or Mac App Store certificate. `anchor apple generic` checks the chain
/// against that built-in root, never against trust settings you can edit. Free Apple
/// Development certificates, which anyone with an Apple ID gets, match neither.
private let signerRequirements: [(kind: Signer.Kind, requirement: SecRequirement)] = [
    (.developerID, requirement("anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists")),
    (.appStore, requirement("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists")),
]

/// What the signature of an executable file says. Only the signature over its code
/// directory is checked, not the pages it lists: the kernel checks the running pages.
func fileSignature(_ path: String) throws -> FileSignature {
    var code: SecStaticCode?
    var status = SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code)
    guard status == errSecSuccess, let code else { throw WatcherError("\(path) is not signed code (status \(status))") }
    let flags = SecCSFlags(rawValue: kSecCSDoNotValidateExecutable | kSecCSDoNotValidateResources)
    status = SecStaticCodeCheckValidity(code, flags, nil)
    guard status == errSecSuccess else { throw WatcherError("the signature of \(path) is not valid (status \(status))") }
    var info: CFDictionary?
    status = SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
    guard status == errSecSuccess, let info = info as? [String: Any],
          let hash = info[kSecCodeInfoUnique as String] as? Data
    else { throw WatcherError("can't read the signature of \(path) (status \(status))") }
    let kind = signerRequirements.first { SecStaticCodeCheckValidity(code, flags, $0.requirement) == errSecSuccess }?.kind
    let leaf = (info[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first
    return FileSignature(cdhash: hex(hash), signer: kind.map { kind in
        Signer(kind: kind,
               certificate: leaf.flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? "unnamed certificate",
               team: info[kSecCodeInfoTeamIdentifier as String] as? String,
               identifier: info[kSecCodeInfoIdentifier as String] as? String)
    })
}

/// The signature of the code a process runs: its file's, but only when the kernel runs
/// exactly the code that signature covers. Anyone can replace the file; not the kernel's hash.
func runningSignature(code: CodeIdentity?, file: Result<FileSignature, Error>?) -> Signature {
    guard let code else { return .unknown("the kernel couldn't say which code runs") }
    guard code.valid else { return .unknown("the kernel no longer considers its code valid") }
    switch file {
    case nil: return .unknown("its executable's path is unknown")
    case .failure(let error): return .unknown("its file's signature couldn't be read: \(error)")
    case .success(let file) where file.cdhash != code.cdhash: return .unknown("its file is no longer the code that runs")
    case .success(let file): return file.signer.map(Signature.signed) ?? .notAppleIssued
    }
}

struct ChainEntry: Equatable {
    var pid: Int32
    var facts: ProcessFacts?
    var executable: String?
    var command: String?
    /// Read for the first process only: the one that asked.
    var code: CodeIdentity?
    /// Read for the first process only, unless it is part of macOS.
    var signature: Signature?
    /// The process has exited: what the entry shows is what the history recorded while it ran.
    var exited = false
}

/// Why a chain can't show who started a process.
enum ChainGap: Equatable {
    /// launchd started the program that asked, so nothing shows who asked launchd to.
    case startedByLaunchd(Int32)
    /// The process's parent exited, and the history has no record of it.
    case parentExited(Int32)
    /// The process's parent is launchd, and the kernel didn't say if launchd started it or
    /// adopted it after its parent exited.
    case unknownParent(Int32)

    var explanation: String {
        switch self {
        case .startedByLaunchd(let pid):
            "launchd started pid \(pid), so the chain can't show who asked launchd to start it, for example with open or launchctl."
        case .parentExited(let pid):
            "the parent of pid \(pid) has exited and the watcher has no record of it, so the chain can't show who started pid \(pid), for example with nohup."
        case .unknownParent(let pid):
            "the parent of pid \(pid) is launchd, and the kernel didn't say if launchd started it or adopted it after its parent exited."
        }
    }
}

struct Chain: Equatable {
    var entries: [ChainEntry] = []
    var notes: [String] = []
    var gap: ChainGap? = nil
    /// The process whose parent had exited: from that parent up, the chain shows what the
    /// history recorded, marked (exited).
    var rebuilt: Int32? = nil

    var rebuiltExplanation: String? {
        rebuilt.map { "the parent of pid \($0) has exited, for example after nohup: the processes marked (exited) are the ones the watcher saw start it." }
    }
}

/// The process, its parent, and so on up to launchd (PID 1). Where a process has exited, the
/// chain goes on with the processes the history recorded while they ran.
func walkChain(from start: Int32, in source: ProcessSource, limit: Int = 64) -> Chain {
    enum Step {
        case live(Int32)
        /// The process with this version exited: look it up in the history. `child` is the
        /// process it started; nil for the one that asked, gone before the chain was read.
        case recorded(version: Int32, child: Int32?)
    }
    var chain = Chain()
    let now = Date().timeIntervalSince1970
    var step = Step.live(start)
    // A process that exited longer ago is an older one that had the same pid: the history
    // keeps the parents of running processes for as long as those run.
    if let record = source.recorded(pid: start), now - (record.exited ?? now) < 60 {
        // A zombie, exited but not yet reaped by its parent: the kernel still gives its start
        // time, but not its program or its code.
        let zombie = source.facts(start).map {
            $0.started == record.started && source.executable(start) == nil && source.code(start) == nil
        }
        if zombie ?? true { step = .recorded(version: record.identity.version, child: nil) }
    }
    var seenPids: Set<Int32> = []
    var seenVersions: Set<Int32> = []
    // launchd never runs another program, so its version stays the same.
    let launchd = source.facts(1)?.identity?.version
    /// When the process of the last entry exited; infinity while it runs.
    var lastExit = Double.infinity
    walk: while true {
        guard chain.entries.count < limit else {
            chain.notes.append("The chain is too long, so it stops after \(limit) processes.")
            break
        }
        switch step {
        case .live(let pid):
            guard seenPids.insert(pid).inserted else {
                chain.notes.append("The chain loops, so it stops at pid \(pid).")
                break walk
            }
            let facts = source.facts(pid)
            if facts == nil, let child = chain.entries.last, let version = child.facts?.identity?.parentVersion,
               source.recorded(version: version) != nil {
                // The parent exited while the chain was read.
                step = .recorded(version: version, child: child.pid)
                continue
            }
            if let child = chain.entries.last, let childStarted = child.facts?.started,
               let started = facts?.started, started > childStarted {
                chain.notes.append("pid \(pid) started after its child \(child.pid), so the pid was probably reused: from pid \(pid) up, these are not the real ancestors.")
            }
            var entry = ChainEntry(pid: pid, facts: facts, executable: source.executable(pid))
            if chain.entries.isEmpty {
                entry.code = source.code(pid)
                if entry.code?.platform != true {
                    entry.signature = runningSignature(code: entry.code, file: entry.executable.map(source.signature))
                }
            }
            chain.entries.append(entry)
            lastExit = .infinity
            guard let facts else {
                if let child = chain.entries.dropLast().last {
                    chain.gap = chain.gap ?? .parentExited(child.pid)
                } else {
                    chain.notes.append("pid \(pid) has exited, so the chain stops there.")
                }
                break walk
            }
            if pid <= 1 { break walk }
            guard facts.ppid == 1 else {
                step = .live(facts.ppid)
                continue
            }
            switch (facts.identity?.parentVersion, launchd) {
            case let (parent?, launchd?) where parent == launchd:
                if pid == start { chain.gap = chain.gap ?? .startedByLaunchd(pid) }
                step = .live(1)
            case let (parent?, _?):
                step = .recorded(version: parent, child: pid)
            default:
                chain.gap = chain.gap ?? .unknownParent(pid)
                step = .live(1)
            }
        case .recorded(let version, let child):
            guard seenVersions.insert(version).inserted, let record = source.recorded(version: version) else {
                chain.gap = chain.gap ?? .parentExited(child ?? start)
                step = .live(1)
                continue
            }
            if child != nil, source.facts(record.pid)?.identity?.uniqueID == record.identity.uniqueID {
                step = .live(record.pid)
                continue
            }
            // A parent that exited before its child: the child went on alone, as after nohup.
            // One that exited after it only outlived it.
            let exited = record.exited ?? now
            if let child, exited < lastExit { chain.rebuilt = chain.rebuilt ?? child }
            var entry = ChainEntry(
                pid: record.pid,
                facts: ProcessFacts(ppid: record.ppid, uid: record.uid, started: record.started, identity: record.identity),
                executable: record.executable, command: record.command, exited: true)
            if child == nil {
                entry.code = record.code
                if entry.code?.platform != true {
                    entry.signature = runningSignature(code: entry.code, file: entry.executable.map(source.signature))
                }
                chain.notes.append("pid \(record.pid) had exited when the watcher looked: its line shows what the watcher saw while it ran.")
            }
            chain.entries.append(entry)
            lastExit = exited
            let parent = record.identity.parentVersion
            if parent == launchd {
                if child == nil { chain.gap = chain.gap ?? .startedByLaunchd(record.pid) }
                step = .live(1)
            } else if record.ppid != 1, source.facts(record.ppid)?.identity?.uniqueID == record.identity.parentUniqueID {
                // Its parent still runs: the history recorded it while that parent was its parent.
                step = .live(record.ppid)
            } else {
                step = .recorded(version: parent, child: record.pid)
            }
        }
    }
    let commands = source.commandLines(chain.entries.filter { !$0.exited }.map(\.pid))
    for index in chain.entries.indices where !chain.entries[index].exited {
        let entry = chain.entries[index]
        var command = commands[entry.pid]
        // ps shows "(name)" for a process that is exiting, its arguments gone: the history
        // read them while it ran, if it saw the program that runs now.
        if command.map(isPlaceholderCommand) ?? true, let record = source.recorded(pid: entry.pid),
           let unique = entry.facts?.identity?.uniqueID, record.identity.uniqueID == unique,
           let executable = entry.executable, record.executable == executable, let recorded = record.command {
            command = recorded
        }
        chain.entries[index].command = command
    }
    return chain
}

/// What ps shows for a process whose arguments it can't read: "(name)" while it exits,
/// "<defunct>" once it has.
func isPlaceholderCommand(_ command: String) -> Bool {
    (command.hasPrefix("(") && command.hasSuffix(")")) || command == "<defunct>"
}

// MARK: - Process history

/// The processes the watcher has seen run, so that a chain can go on past a parent that
/// has exited: kqueue tells it about each fork, exec and exit, and it keeps an exited
/// process while a running one descends from it. Only in memory: in a file you can write,
/// a program could hide who started it.
final class ProcessHistory {
    private struct Record {
        var process: RecordedProcess
        /// Each program the process ran has its own version.
        var versions: [Int32] = []
    }

    private let queue = DispatchQueue(label: "touchid-watcher.history", qos: .userInteractive)
    private var kq: Int32 = -1
    private var events: DispatchSourceRead?
    private var timer: DispatchSourceTimer?
    private var records: [UInt64: Record] = [:]
    private var byVersion: [Int32: UInt64] = [:]
    private var byPid: [Int32: UInt64] = [:]
    private var sweeps = 0

    /// Records the processes running now, then follows them and every new one. Returns
    /// why it can't, if it can't.
    func start() -> String? {
        queue.sync {
            guard kq < 0 else { return nil }
            guard kernelIdentity(getpid()) != nil else {
                return "The kernel doesn't give process versions (proc_pidinfo flavor \(procPidUniqueIdentifierInfo)), so a chain stops where a parent has exited."
            }
            kq = kqueue()
            guard kq >= 0 else {
                return "The watcher can't follow processes (kqueue: \(String(cString: strerror(errno)))), so a chain stops where a parent has exited."
            }
            sweep()
            let events = DispatchSource.makeReadSource(fileDescriptor: kq, queue: queue)
            events.setEventHandler { [weak self] in self?.drain() }
            events.resume()
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + 2, repeating: 2)
            timer.setEventHandler { [weak self] in self?.sweep() }
            timer.resume()
            self.events = events
            self.timer = timer
            return nil
        }
    }

    func process(version: Int32) -> RecordedProcess? {
        queue.sync {
            drain()
            return byVersion[version].flatMap { records[$0]?.process }
        }
    }

    /// The last process recorded with this pid, running or exited.
    func process(pid: Int32) -> RecordedProcess? {
        queue.sync {
            drain()
            return records.values.map(\.process).filter { $0.pid == pid }.max { $0.started < $1.started }
        }
    }

    /// Watches the process, and records it if it is new. Returns its unique id.
    @discardableResult
    private func watch(_ pid: Int32) -> UInt64? {
        if let known = byPid[pid], kernelIdentity(pid)?.uniqueID == known { return known }
        // Registers before reading, so that a fork or exec right after the read still notifies.
        guard register(pid, as: 0), let identity = kernelIdentity(pid), let facts = kernelFacts(pid) else { return nil }
        _ = register(pid, as: identity.uniqueID)
        if records[identity.uniqueID] == nil {
            records[identity.uniqueID] = Record(process: RecordedProcess(
                pid: pid, ppid: facts.ppid, uid: facts.uid, started: facts.started, identity: identity,
                executable: executablePath(pid), command: arguments(pid), code: codeIdentity(pid)))
        }
        remember(identity.version, of: identity.uniqueID)
        byPid[pid] = identity.uniqueID
        return identity.uniqueID
    }

    private func register(_ pid: Int32, as id: UInt64) -> Bool {
        var change = kevent(
            ident: UInt(pid), filter: Int16(EVFILT_PROC), flags: UInt16(EV_ADD | EV_CLEAR),
            fflags: UInt32(NOTE_FORK) | UInt32(NOTE_EXEC) | UInt32(NOTE_EXIT), data: 0, udata: UnsafeMutableRawPointer(bitPattern: UInt(id)))
        return kevent(kq, &change, 1, nil, 0, nil) == 0
    }

    private func remember(_ version: Int32, of id: UInt64) {
        guard records[id] != nil, byVersion[version] == nil else { return }
        byVersion[version] = id
        records[id]?.versions.append(version)
    }

    private func drain() {
        guard kq >= 0 else { return }
        var list = Array(repeating: kevent(ident: 0, filter: 0, flags: 0, fflags: 0, data: 0, udata: nil), count: 64)
        var noWait = timespec()
        while true {
            let count = Int(kevent(kq, nil, 0, &list, Int32(list.count), &noWait))
            guard count > 0 else { return }
            for event in list[..<count] { handle(event) }
            if count < list.count { return }
        }
    }

    private func handle(_ event: kevent) {
        let pid = Int32(event.ident)
        let id = UInt64(UInt(bitPattern: event.udata))
        if event.fflags & UInt32(NOTE_EXEC) != 0, let identity = kernelIdentity(pid), identity.uniqueID == id {
            remember(identity.version, of: id)
            records[id]?.process.executable = executablePath(pid)
            records[id]?.process.command = arguments(pid)
            records[id]?.process.code = codeIdentity(pid)
        }
        if event.fflags & UInt32(NOTE_FORK) != 0 {
            for child in childPids(pid) {
                guard let childID = watch(child), let identity = records[childID]?.process.identity else { continue }
                // Its parent version is this process's version when it forked: the process may
                // have run another program before the history read its version.
                if id != 0, identity.parentUniqueID == id { remember(identity.parentVersion, of: id) }
            }
        }
        if event.fflags & UInt32(NOTE_EXIT) != 0 { exited(id) }
    }

    private func exited(_ id: UInt64) {
        guard let record = records[id], record.process.exited == nil else { return }
        records[id]?.process.exited = Date().timeIntervalSince1970
        if byPid[record.process.pid] == id { byPid[record.process.pid] = nil }
    }

    /// Records any process the events missed, and the exits they missed.
    private func sweep() {
        var running: Set<UInt64> = []
        for pid in allPids() where pid > 0 {
            if let id = watch(pid) { running.insert(id) }
        }
        for (id, record) in records where record.process.exited == nil && !running.contains(id) { exited(id) }
        sweeps += 1
        if sweeps % 15 == 0 { prune() }
    }

    /// Forgets the processes that exited over 30 s ago and that no running process descends from.
    private func prune() {
        var keep: Set<UInt64> = []
        for (id, record) in records where record.process.exited == nil {
            var next: UInt64? = id
            while let current = next, keep.insert(current).inserted {
                next = records[current].flatMap { byVersion[$0.process.identity.parentVersion] }
            }
        }
        let before = Date().timeIntervalSince1970 - 30
        for (id, record) in records where !keep.contains(id) && (record.process.exited ?? .infinity) < before {
            for version in record.versions where byVersion[version] == id { byVersion[version] = nil }
            records[id] = nil
        }
    }

    private func allPids() -> [Int32] {
        let count = proc_listallpids(nil, 0)
        guard count > 0 else { return [] }
        var pids = [Int32](repeating: 0, count: Int(count) + 64)
        let found = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size))
        return Array(pids.prefix(Int(max(found, 0))))
    }

    private func childPids(_ pid: Int32) -> [Int32] {
        let count = proc_listchildpids(pid, nil, 0)
        guard count > 0 else { return [] }
        var pids = [Int32](repeating: 0, count: Int(count) + 64)
        let found = proc_listchildpids(pid, &pids, Int32(pids.count * MemoryLayout<Int32>.size))
        return Array(pids.prefix(Int(max(found, 0))))
    }
}

// MARK: - Approved builds

/// The builds of programs outside macOS that you approved, by code hash: their dialogs get
/// no red warning. Root owns it and the folders above it, so a program running as you
/// can't add its own build.
let approvedListPath = "/Library/Application Support/touchid-watcher/approved.json"

struct Approval: Codable, Equatable {
    var cdhash: String
    /// Where the file was when you approved it, to recognize it in the window.
    var path: String
    var approved: String
}

struct ApprovedList: Equatable {
    var approvals: [Approval] = []
    /// Why the list can't be used; then no build counts as approved.
    var problem: String?
}

struct WatcherError: Error, CustomStringConvertible {
    var description: String
    init(_ description: String) { self.description = description }
}

struct FileFacts: Equatable {
    var uid: uid_t
    var mode: mode_t
}

typealias FileLookup = (String) -> FileFacts?

/// The owner and mode of a path itself (a symbolic link is not followed).
func fileFacts(_ path: String) -> FileFacts? {
    var info = stat()
    guard lstat(path, &info) == 0 else { return nil }
    return FileFacts(uid: info.st_uid, mode: info.st_mode)
}

/// Why a program running as you could change the file, or nil when the file and every
/// folder above it belong to root and nobody else may write them.
func protectionProblem(_ path: String, lookup: FileLookup = fileFacts) -> String? {
    var current = path
    while true {
        guard let facts = lookup(current) else { return "\(current) doesn't exist" }
        if facts.mode & 0o170000 == 0o120000 { return "\(current) is a symbolic link" }
        if facts.uid != 0 { return "\(current) belongs to \(userName(facts.uid)), not root" }
        if facts.mode & 0o022 != 0 { return "\(current) can be written by others than root" }
        if current == "/" { return nil }
        current = (current as NSString).deletingLastPathComponent
    }
}

/// The approved list, read again for each dialog. A missing list approves nothing.
func loadApprovals(_ path: String = approvedListPath, lookup: FileLookup = fileFacts) -> ApprovedList {
    guard lookup(path) != nil else { return ApprovedList() }
    if let problem = protectionProblem(path, lookup: lookup) {
        return ApprovedList(problem: "The approved list can't be trusted (\(problem)), so no build counts as approved.")
    }
    guard let data = FileManager.default.contents(atPath: path),
          let approvals = try? JSONDecoder().decode([Approval].self, from: data)
    else { return ApprovedList(problem: "The approved list at \(path) can't be read, so no build counts as approved.") }
    return ApprovedList(approvals: approvals)
}

/// Writes the list as root: into a new file next to it, then renamed over it.
func saveApprovals(_ approvals: [Approval], to path: String = approvedListPath, lookup: FileLookup = fileFacts) throws {
    let directory = (path as NSString).deletingLastPathComponent
    if lookup(directory) == nil {
        try FileManager.default.createDirectory(
            atPath: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o755])
    }
    if let problem = protectionProblem(directory, lookup: lookup) {
        throw WatcherError("won't write the approved list: \(problem)")
    }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    let temporary = directory + "/.approved.json.new"
    guard FileManager.default.createFile(
        atPath: temporary, contents: try encoder.encode(approvals), attributes: [.posixPermissions: 0o644])
    else { throw WatcherError("can't write \(temporary)") }
    guard rename(temporary, path) == 0 else {
        throw WatcherError("can't replace \(path): \(String(cString: strerror(errno)))")
    }
}

/// The list with this approval, replacing an earlier one for the same path.
func approving(_ approval: Approval, in approvals: [Approval]) -> [Approval] {
    approvals.filter { $0.path != approval.path } + [approval]
}

/// The code hash an executable file will run with, as the kernel will check it.
func fileCDHash(_ path: String) throws -> String {
    var code: SecStaticCode?
    var status = SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code)
    guard status == errSecSuccess, let code else { throw WatcherError("\(path) is not signed code (status \(status))") }
    status = SecStaticCodeCheckValidity(code, [], nil)
    guard status == errSecSuccess else {
        throw WatcherError("the signature of \(path) doesn't match its contents (status \(status))")
    }
    var info: CFDictionary?
    status = SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
    guard status == errSecSuccess, let hash = (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data
    else { throw WatcherError("can't read the code hash of \(path) (status \(status))") }
    return hex(hash)
}

/// The path with `~` expanded and symlinks resolved, even when its last parts don't
/// exist yet (/tmp/x becomes /private/tmp/x). A trailing "/" is kept.
func canonicalPath(_ path: String) -> String {
    var head = NSString(string: path).expandingTildeInPath
    var result = head
    var missing: [String] = []
    while !head.isEmpty {
        if let resolved = realpath(head, nil) {
            result = missing.reversed().reduce(String(cString: resolved)) { ($0 as NSString).appendingPathComponent($1) }
            free(resolved)
            break
        }
        let parent = (head as NSString).deletingLastPathComponent
        if parent == head { break }
        missing.append((head as NSString).lastPathComponent)
        head = parent
    }
    if path.hasSuffix("/"), !result.hasSuffix("/") { result += "/" }
    return result
}

// MARK: - Judging the evidence

struct KnownAgent: Equatable {
    var name: String
    /// Everything under this folder; it ends with "/".
    var executablePrefix: String
}

/// Built into this root-owned binary, not read from a file you can edit: a program
/// running as you could otherwise drop itself from the list. To add one, change this
/// and install again.
func builtInAgents(home: String = NSHomeDirectory()) -> [KnownAgent] {
    [KnownAgent(name: "Claude Code", executablePrefix: canonicalPath(home + "/.local/share/claude/versions/"))]
}

func knownAgent(_ executable: String, in agents: [KnownAgent]) -> String? {
    agents.first { executable.hasPrefix($0.executablePrefix) }?.name
}

struct AgentInChain: Equatable {
    var pid: Int32
    var name: String
}

struct Assessment: Equatable {
    /// The kernel says the program that asked is part of macOS, and its code is valid.
    var partOfMacOS: Bool
    /// The approval whose code hash the program that asked runs, if its code is still valid.
    var approval: Approval?
    /// The Developer ID or Mac App Store certificate that signed the code that runs. It
    /// says who made the program, not that it is safe: it only spares the red warning.
    var signer: Signer?
    var agents: [AgentInChain]
    /// Part of macOS, or signed with an Apple-issued certificate.
    var signed: Bool { partOfMacOS || signer != nil }
    /// Not part of macOS, not signed with an Apple-issued certificate and not an approved
    /// build, or the kernel couldn't say.
    var unapproved: Bool { !signed && approval == nil }
}

func agentsInChain(_ chain: Chain, _ agents: [KnownAgent]) -> [AgentInChain] {
    chain.entries.compactMap { entry in
        entry.executable.flatMap { knownAgent($0, in: agents) }.map { AgentInChain(pid: entry.pid, name: $0) }
    }
}

/// `code` is the kernel's view of the program that asked; nil when it couldn't be read.
/// `signature` is that of the code it runs, as `runningSignature` checks it.
func assess(code: CodeIdentity?, signature: Signature?, chain: Chain, approvals: [Approval], agents: [KnownAgent]) -> Assessment {
    let valid = code?.valid == true
    var signer: Signer?
    if valid, case .signed(let found) = signature { signer = found }
    return Assessment(
        partOfMacOS: valid && code?.platform == true,
        approval: valid ? approvals.first { $0.cdhash == code?.cdhash } : nil,
        signer: signer,
        agents: agentsInChain(chain, agents))
}

// MARK: - Reports

enum Style: Equatable { case title, plain, field, warning, agent, quiet }

struct Line: Equatable {
    var text: String
    var style: Style
    init(_ text: String, _ style: Style) {
        self.text = text
        self.style = style
    }
}

struct Report: Equatable {
    var title: String
    var lines: [Line]
    /// The dialog this report is about: its window closes when the dialog does.
    var dialog: DialogKey? = nil
}

/// Text as the watcher shows it: characters that could hide, rewrite or reorder what
/// you see (control characters, invisible formatting, unusual spaces) become \u{…}.
/// Non-breaking spaces stay: Apple writes "Touch ID" with one.
func visible(_ text: String) -> String {
    var result = ""
    for scalar in text.unicodeScalars {
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .surrogate, .unassigned:
            result += "\\u{" + String(scalar.value, radix: 16) + "}"
        case .spaceSeparator where ![" ", "\u{a0}", "\u{202f}"].contains(scalar):
            result += "\\u{" + String(scalar.value, radix: 16) + "}"
        default:
            result.unicodeScalars.append(scalar)
        }
    }
    return result
}

func quoted(_ text: String?) -> String {
    text.map { "\"" + visible($0) + "\"" } ?? "(not found in the log)"
}

func clockTime(_ date: Date) -> String {
    let formatter = DateFormatter()
    formatter.dateFormat = "HH:mm:ss"
    return formatter.string(from: date)
}

/// The time of day of a log timestamp, or the current time if it has none.
func clockTime(fromLog timestamp: String) -> String {
    let chars = Array(timestamp)
    return chars.count >= 19 ? String(chars[11..<19]) : clockTime(Date())
}

func userName(_ uid: uid_t) -> String {
    guard let entry = getpwuid(uid) else { return "uid \(uid)" }
    return String(cString: entry.pointee.pw_name)
}

func describe(_ code: CodeIdentity?) -> String {
    guard let code else { return "unreadable" }
    return code.valid ? code.cdhash : "\(code.cdhash), but the kernel no longer considers this code valid"
}

func describe(_ signature: Signature?) -> String {
    switch signature {
    case nil: return "unknown"
    case .notAppleIssued: return "no Developer ID or Mac App Store certificate"
    case .unknown(let why): return "unknown: \(visible(why))"
    case .signed(let signer):
        let who = switch signer.kind {
        case .developerID: [signer.certificate, signer.identifier]
        case .appStore: ["Mac App Store", signer.team.map { "team " + $0 }, signer.identifier]
        }
        return who.compactMap { $0.map(visible) }.joined(separator: ", ") + "  (Apple-issued certificate, for the code that runs)"
    }
}

func dialogReport(_ dialog: Dialog, chain: Chain, approved: ApprovedList, agents: [KnownAgent]) -> Report {
    let caller = chain.entries.first { $0.pid == dialog.pid }
    let assessment = assess(code: caller?.code, signature: caller?.signature, chain: chain,
                            approvals: approved.approvals, agents: agents)
    var lines = [Line("\(clockTime(fromLog: dialog.timestamp))  \(dialog.kind.name) for pid \(dialog.pid)", .title)]
    let rights = dialog.rights.map { $0.isEmpty ? "none" : $0.map(quoted).joined(separator: ", ") } ?? "unreadable"
    if dialog.kind == .keychain {
        lines.append(Line("Program path:    \(quoted(dialog.name))  (from securityd; the dialog names the program after it)", .field))
    } else if dialog.kind == .authorization {
        lines.append(Line("Program path:    \(quoted(dialog.name))  (from authd; the dialog names the program after it)", .field))
        lines.append(Line("Rights asked:    \(rights)  (named by the program that asked)", .field))
    } else if dialog.kind == .terminalPassword {
        lines.append(Line("Asks for:        the password of \(quoted(dialog.account)), in the terminal: no dialog shows it  (from sudo's log)", .field))
    } else if dialog.kind == .passwordCheck {
        lines.append(Line("Checked by:      opendirectoryd (\(visible(dialog.check ?? "?"))), for this process  (from opendirectoryd)", .field))
        lines.append(Line("Process name:    \(quoted(dialog.name))  (from opendirectoryd)", .field))
        lines.append(Line("No dialog:       the process read the password itself, in a terminal or a window of its own, or kept it from before", .field))
    } else if dialog.kind == .passwordHandover {
        lines.append(Line("Program path:    \(quoted(dialog.name))  (from authd)", .field))
        lines.append(Line("Rights asked:    \(rights)  (named by the program that asked)", .field))
        lines.append(Line("Password of:     \(quoted(dialog.account))  (named by the program)", .field))
        let result = dialog.accepted.map { $0 ? "authd accepted it: the program knows this password" : "authd rejected it" } ?? "unknown"
        lines.append(Line("Result:          \(result)", .field))
    } else if dialog.ownDialog {
        lines.append(Line("Drawn by:        the program itself, so what the dialog says is up to it", .field))
        lines += textLines(dialog.texts)
    } else {
        lines.append(Line("Name in dialog:  \(quoted(dialog.name))  (the executable's file name)", .field))
        lines.append(Line("Reason:          \(quoted(dialog.reason))  (written by the program that asked)", .field))
        if dialog.matchedBy == .pid {
            lines.append(Line("                 (tied to this dialog by pid, not by request id)", .quiet))
        }
    }
    let kernel = caller?.exited == true ? "from the kernel, while it ran" : "from the kernel"
    lines.append(Line("Code hash:       \(describe(caller?.code))  (\(kernel): the code that runs)", .field))
    lines.append(Line("Part of macOS:   \(caller?.code.map { $0.platform ? "yes" : "no" } ?? "unknown")  (\(kernel))", .field))
    if caller?.code?.platform != true {
        lines.append(Line("Signed by:       \(describe(caller?.signature))", .field))
    }
    lines.append(Line("", .plain))
    var verdict = false
    let forAnother = isSecurityAgent(dialog, chain: chain)
    if forAnother {
        lines.append(Line("⚠ TOUCH ID FOR ANOTHER PROGRAM: SecurityAgent draws the dialogs of authd and securityd, and asks for Touch ID on their behalf. No authorization dialog the watcher saw is on screen, so it can't tell which program this is for. Deny or cancel it, unless another window names who asked.", .warning))
        verdict = true
    }
    let handedOver = dialog.kind == .passwordHandover
    if handedOver {
        lines.append(Line("⚠ PASSWORD WITHOUT A DIALOG: the program gave authd this password itself, so macOS showed no dialog for it. It read the password some other way: typed into a window of its own or a terminal, or kept from before.", .warning))
        verdict = true
    }
    if dialog.ownDialog, assessment.unapproved {
        lines.append(Line(caller?.code == nil
            ? "⚠ OWN DIALOG, AND THE KERNEL COULDN'T SAY WHETHER THE PROGRAM IS PART OF MACOS: whatever the dialog shows may be the program's own."
            : "⚠ OWN DIALOG FROM A PROGRAM OUTSIDE MACOS: whatever this Touch ID dialog shows, the program wrote it.", .warning))
        verdict = true
    }
    if let problem = approved.problem {
        lines.append(Line("⚠ \(problem)", .warning))
        verdict = true
    }
    if assessment.unapproved {
        lines.append(Line("⚠ NOT AN APPROVED BUILD: the program that asked is not part of macOS, not signed with a Developer ID or Mac App Store certificate, and not a build you approved.", .warning))
        lines.append(Line("    program:  \(caller?.executable.map(visible) ?? "unknown, the process wasn't found")", .warning))
        if approved.approvals.isEmpty, approved.problem == nil {
            lines.append(Line("    No build is approved yet.", .warning))
        }
        lines.append(Line("    To approve a build you trust: \(rootCommand) approve PATH", .quiet))
        verdict = true
    } else if let approval = assessment.approval {
        lines.append(Line("Approved build: approved \(visible(approval.approved)) as \(visible(approval.path))", .plain))
        verdict = true
    }
    // A signed program gets only a note: programs signed with a Developer ID often detach.
    let unclear = chain.gap != nil && !assessment.signed
    if unclear, let gap = chain.gap {
        lines.append(Line("⚠ PROCESS CHAIN NOT CLEAR: \(gap.explanation)", .warning))
        verdict = true
    }
    if let rebuilt = chain.rebuiltExplanation {
        lines.append(Line("⚠ PARENT EXITED: \(rebuilt)", .warning))
        verdict = true
    }
    for agent in assessment.agents {
        lines.append(Line("⚠ KNOWN AGENT IN CHAIN: \(visible(agent.name)), pid \(agent.pid)", .agent))
    }
    if verdict || !assessment.agents.isEmpty { lines.append(Line("", .plain)) }
    lines.append(Line("Process chain (the program that asked first, then who started it):", .field))
    lines += chainLines(chain, flagged: assessment.unapproved ? dialog.pid : nil, agents: assessment.agents, gapShown: unclear, rebuiltShown: true)
    let alarm = forAnother || handedOver || assessment.unapproved || unclear || chain.rebuilt != nil || approved.problem != nil
        || !assessment.agents.isEmpty ? "⚠ " : ""
    let fileName = { (path: String) in (path as NSString).lastPathComponent }
    let executable = caller?.executable.map(fileName)
    let name: String? = switch dialog.kind {
    case .touchID: dialog.name ?? executable
    // The kernel's name first: opendirectoryd's comes from the process.
    case .terminalPassword, .passwordCheck: executable ?? dialog.name
    case .keychain, .authorization, .passwordHandover: dialog.name.map(fileName) ?? executable
    }
    return Report(title: "\(alarm)\(dialog.kind.shortName): \(visible(name ?? "?")) (pid \(dialog.pid))", lines: lines, dialog: dialog.key)
}

/// A dialog's report, and whether it gets a window. The lock screen gets none, and neither
/// does SecurityAgent's Touch ID for an authorization dialog: that dialog has its own. Nor
/// do the password checks of macOS's own programs in `macOSPasswordCheckers`.
func delivery(_ dialog: Dialog, chain: Chain, approved: ApprovedList, agents: [KnownAgent]) -> (report: Report, window: Bool) {
    if isSecurityAgent(dialog, chain: chain), !dialog.authorizationsOnScreen.isEmpty {
        return (securityAgentReport(dialog), false)
    }
    if dialog.kind == .passwordCheck, let checker = macOSPasswordChecker(dialog, chain: chain) {
        return (checkerReport(dialog, checker: checker), false)
    }
    return (dialogReport(dialog, chain: chain, approved: approved, agents: agents), !isLockScreen(dialog, chain: chain))
}

/// macOS's own programs that have opendirectoryd check passwords, by name and path. authd,
/// authorizationhost, SecurityAgent and coreauthd check the ones typed into the dialogs that
/// get windows, and a password a program hands authd gets one too; loginwindow checks the
/// lock screen's. appleaccountd and cdpd check the password they keep for your Apple Account
/// and iCloud Keychain, unasked, several times a day. akd checks it each time the Mac locks or
/// unlocks, and filevaultd as you unlock it. Their checks get a line in the log.
let macOSPasswordCheckers = [
    (name: "authd", path: "/System/Library/Frameworks/Security.framework/Versions/A/XPCServices/authd.xpc/Contents/MacOS/authd"),
    (name: "authorizationhost", path: "/System/Library/Frameworks/Security.framework/Versions/A/MachServices/authorizationhost.bundle/Contents/MacOS/authorizationhost"),
    (name: "SecurityAgent", path: securityAgentPath),
    (name: "coreauthd", path: "/System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd"),
    (name: "loginwindow", path: loginwindowPath),
    (name: "appleaccountd", path: "/usr/libexec/appleaccountd"),
    (name: "cdpd", path: "/System/Library/PrivateFrameworks/CoreCDP.framework/Versions/A/Resources/cdpd"),
    (name: "akd", path: "/System/Library/PrivateFrameworks/AuthKit.framework/Versions/A/Support/akd"),
    (name: "filevaultd", path: "/usr/libexec/filevaultd"),
]

/// The name of the program in `macOSPasswordCheckers` that the process checking the password
/// runs, as the kernel's facts show it; nil for any other program.
func macOSPasswordChecker(_ dialog: Dialog, chain: Chain) -> String? {
    macOSPasswordCheckers.first { asksAsMacOSProgram($0.path, dialog, chain: chain) }?.name
}

/// One line for the log file: a program in `macOSPasswordCheckers` had a password checked.
func checkerReport(_ dialog: Dialog, checker: String) -> Report {
    Report(title: "", lines: [Line(
        "\(clockTime(fromLog: dialog.timestamp))  \(checker), pid \(dialog.pid), part of macOS, had opendirectoryd check a password (\(visible(dialog.check ?? "?")))",
        .title)])
}

/// One line for the log file: SecurityAgent asked for Touch ID for an authorization dialog
/// that has a window of its own. The time it was shown ties the line to that dialog's report.
func securityAgentReport(_ dialog: Dialog) -> Report {
    let shown = dialog.authorizationsOnScreen.map { "pid \($0.pid) (shown at \(clockTime(fromLog: $0.timestamp)))" }
    let target = shown.count == 1 ? "the authorization dialog for \(shown[0])" : "one of the authorization dialogs for \(shown.joined(separator: ", "))"
    return Report(title: "", lines: [Line(
        "\(clockTime(fromLog: dialog.timestamp))  SecurityAgent, pid \(dialog.pid), asks for Touch ID for \(target)", .title)])
}

/// One line for the log file: the dialog has closed. The time it was shown ties the line to
/// the dialog's own report.
func closedReport(_ dialog: Dialog, timestamp: String) -> Report {
    Report(title: "", lines: [Line(
        "\(clockTime(fromLog: timestamp))  \(dialog.kind.name) for pid \(dialog.pid) closed (shown at \(clockTime(fromLog: dialog.timestamp)))",
        .title)])
}

let loginwindowPath = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"
let securityAgentPath = "/System/Library/Frameworks/Security.framework/Versions/A/MachServices/SecurityAgent.bundle/Contents/MacOS/SecurityAgent"

/// Whether the kernel says the process that asked for the dialog runs macOS's own program
/// at this path, with valid code.
func asksAsMacOSProgram(_ path: String, _ dialog: Dialog, chain: Chain) -> Bool {
    guard let caller = chain.entries.first, caller.pid == dialog.pid, let code = caller.code else { return false }
    return caller.executable == path && code.platform && code.valid
}

/// The lock screen asking for Touch ID to unlock, as the kernel's facts show it: macOS's
/// own loginwindow draws it. It is logged but gets no window, or every unlock would.
func isLockScreen(_ dialog: Dialog, chain: Chain) -> Bool {
    dialog.ownDialog && asksAsMacOSProgram(loginwindowPath, dialog, chain: chain)
}

/// macOS's own SecurityAgent asking coreauthd for Touch ID, as the kernel's facts show it.
/// It draws the dialogs of authd and securityd and asks on their behalf, so the program
/// behind the dialog is the one they name, not SecurityAgent.
func isSecurityAgent(_ dialog: Dialog, chain: Chain) -> Bool {
    dialog.kind == .touchID && asksAsMacOSProgram(securityAgentPath, dialog, chain: chain)
}

/// The texts a program sent with its request, one per line, by option key.
func textLines(_ texts: [String: String]) -> [Line] {
    if texts.isEmpty { return [Line("Texts sent:      none", .field)] }
    return texts.sorted { $0.key < $1.key }.enumerated().map { index, text in
        Line((index == 0 ? "Texts sent:      " : "                 ") + "\(visible(text.key)) = \(quoted(text.value))", .field)
    }
}

func unansweredReport(_ request: Request, timestamp: String, chain: Chain, agents: [KnownAgent]) -> Report {
    var lines = [
        Line("\(clockTime(fromLog: timestamp))  request with a text but no dialog, pid \(request.pid)", .title),
        Line("⚠ coreauthd received a request with a text, but logged no dialog for it.", .warning),
        Line("  If a Touch ID or password dialog is on screen now, the watcher no longer", .warning),
        Line("  understands macOS's log: deny it. If none appeared, you can ignore this.", .warning),
    ]
    lines += textLines(request.texts)
    lines.append(Line("", .plain))
    lines.append(Line("Process chain (from the request's pid, which may be ctkd acting for the caller):", .field))
    lines += chainLines(chain, flagged: nil, agents: agentsInChain(chain, agents))
    return Report(title: "touchid-watcher: request without a dialog", lines: lines)
}

func problemReport(_ text: String, title: String = "touchid-watcher: warning") -> Report {
    var lines = [Line("\(clockTime(Date()))  \(title)", .title)]
    for (index, part) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
        lines.append(Line((index == 0 ? "⚠ " : "  ") + visible(String(part)), .warning))
    }
    return Report(title: title, lines: lines)
}

/// Whether the command line starts with the executable's real path, so showing the
/// path again would add nothing.
func commandShowsExecutable(_ command: String?, _ executable: String?) -> Bool {
    guard let command, let executable else { return false }
    return command == executable || command.hasPrefix(executable + " ")
}

/// The chain, one process per line; `flagged` marks the process that asked in red.
/// Parents that have exited are red too when one exited before its child, as after nohup;
/// the process that asked is not, for having exited. `gapShown` and `rebuiltShown` say a
/// warning above already explains the chain's gap, or the parents that exited.
func chainLines(_ chain: Chain, flagged: Int32?, agents: [AgentInChain], gapShown: Bool = false, rebuiltShown: Bool = false) -> [Line] {
    var lines: [Line] = []
    for (index, entry) in chain.entries.enumerated() {
        let agent = agents.first { $0.pid == entry.pid }
        let style: Style = index == 0 && entry.pid == flagged ? .warning : agent != nil ? .agent
            : entry.exited && index > 0 && chain.rebuilt != nil ? .warning : .plain
        let pid = String(entry.pid)
        var text = String(repeating: " ", count: max(0, 7 - pid.count)) + pid + "  "
        text += entry.command.map(visible) ?? "(command line unreadable)"
        if entry.exited { text += "  (exited)" }
        if let uid = entry.facts?.uid, uid != getuid() { text += "  [\(visible(userName(uid)))]" }
        if let agent { text += "  ◀ \(visible(agent.name))" }
        lines.append(Line(text, style))
        if !commandShowsExecutable(entry.command, entry.executable) {
            let executable = entry.executable.map(visible) ?? (entry.facts == nil ? "unknown, it has exited" : "unreadable")
            lines.append(Line("         executable: \(executable)", style == .plain ? .quiet : style))
        }
    }
    for note in chain.notes { lines.append(Line("Note: \(note)", .quiet)) }
    if let rebuilt = chain.rebuiltExplanation, !rebuiltShown { lines.append(Line("Note: \(rebuilt)", .quiet)) }
    if let gap = chain.gap, !gapShown { lines.append(Line("Note: \(gap.explanation)", .quiet)) }
    return lines
}

/// The report as text for the log file. Each report starts with a "==== " line.
func plainText(_ report: Report) -> String {
    report.lines.map { $0.style == .title ? "==== \($0.text) ====" : $0.text }.joined(separator: "\n")
}

// MARK: - Watching

/// Runs `log stream`, follows its messages and reports each dialog. Everything but
/// starting and stopping happens on its own queue.
final class Watcher {
    /// Shows a report: always in the log file, and in a window when the flag says so.
    typealias Deliver = (_ report: Report, _ window: Bool) -> Void
    /// Closes the windows of a dialog that is no longer on screen.
    typealias Dismiss = (_ dialog: DialogKey) -> Void

    private let queue = DispatchQueue(label: "touchid-watcher")
    private let correlator = Correlator()
    private let agents = builtInAgents()
    private let deliver: Deliver
    private let dismiss: Dismiss
    private let history = ProcessHistory()
    private let processes: LiveProcesses
    private var stream: Process?
    private var buffer = Data()
    private var stoppedAt: Date?
    private var shownProblems: Set<String> = []
    private var timer: DispatchSourceTimer?
    /// The kernel's unique id of each sudo whose prompt has a window, by pid, when the kernel gave it.
    private var prompts: [Int32: UInt64] = [:]

    init(deliver: @escaping Deliver, dismiss: @escaping Dismiss) {
        self.deliver = deliver
        self.dismiss = dismiss
        processes = LiveProcesses(history: history)
    }

    func start() {
        // Before the log stream, so the history knows the processes that will ask.
        if let problem = history.start() {
            queue.async { self.report(.problem(key: "history", text: problem)) }
        }
        queue.async { self.launch() }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1, repeating: 1)
        timer.setEventHandler { [unowned self] in
            self.correlator.expire(at: Date()).forEach(self.report)
            self.endPrompts()
        }
        timer.resume()
        self.timer = timer
    }

    func stop() {
        queue.sync {
            stream?.terminationHandler = nil
            stream?.terminate()
        }
    }

    private func launch() {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        process.arguments = ["stream", "--style", "ndjson", "--level", logLevel, "--predicate", logPredicate]
        let output = Pipe()
        let errors = Pipe()
        process.standardOutput = output
        process.standardError = errors
        process.standardInput = FileHandle.nullDevice
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            self?.queue.async { self?.receive(data) }
        }
        process.terminationHandler = { [weak self] process in
            let detail = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            self?.queue.async { self?.streamStopped("exit status \(process.terminationStatus)", detail) }
        }
        do {
            try process.run()
            stream = process
        } catch {
            streamStopped("/usr/bin/log could not start", "\(error)")
        }
    }

    private func receive(_ data: Data) {
        buffer.append(data)
        while let end = buffer.firstIndex(of: UInt8(ascii: "\n")) {
            let line = String(decoding: buffer[buffer.startIndex..<end], as: UTF8.self)
            buffer = Data(buffer[(end + 1)...])
            handle(line)
        }
    }

    private func handle(_ line: String) {
        switch parseLogLine(line) {
        case .banner:
            if let stoppedAt {
                self.stoppedAt = nil
                let text = "Watching again. Dialogs shown between \(clockTime(stoppedAt)) and \(clockTime(Date())) were not seen."
                deliver(problemReport(text, title: "touchid-watcher: watching again"), true)
            } else {
                deliver(Report(title: "", lines: [Line("\(clockTime(Date()))  watching for Touch ID, password, keychain and authorization dialogs, sudo prompts and password checks, pid \(getpid())", .title)]), false)
            }
        case .nothing:
            break
        case .unreadable(let kind, let text):
            report(.problem(key: "line " + kind, text: "log stream printed something the watcher can't read (\(kind)):\n\(text.prefix(1000))"))
        case .event(let event):
            correlator.handle(event, at: Date()).forEach(report)
        }
    }

    private func report(_ finding: Finding) {
        switch finding {
        case .dialog(let dialog):
            // First, while the program that asked still waits for the dialog.
            let chain = walkChain(from: dialog.pid, in: processes)
            let shown = delivery(dialog, chain: chain, approved: loadApprovals(), agents: agents)
            deliver(shown.report, shown.window)
            if case .passwordPrompt(let pid)? = dialog.key, let sudo = chain.entries.first, !sudo.exited {
                prompts[pid] = sudo.facts?.identity?.uniqueID
            }
        case .closed(let dialog, let timestamp):
            deliver(closedReport(dialog, timestamp: timestamp), false)
            if let key = dialog.key { dismiss(key) }
            if case .passwordPrompt(let pid)? = dialog.key { prompts[pid] = nil }
        case .unanswered(let request, let timestamp):
            let chain = walkChain(from: request.pid, in: processes)
            deliver(unansweredReport(request, timestamp: timestamp, chain: chain, agents: agents), true)
        case .problem(let key, let text):
            deliver(problemReport(text), key.map { shownProblems.insert($0).inserted } ?? true)
        }
    }

    /// Ends the prompts of the sudo processes that exited without a password checked, as
    /// when you press Control-C.
    private func endPrompts() {
        for pid in correlator.promptPids {
            let unique = prompts[pid]
            guard let facts = kernelFacts(pid) else {
                correlator.promptEnded(pid: pid, at: logTimestamp(Date())).forEach(report)
                continue
            }
            if let unique, let identity = facts.identity, identity.uniqueID != unique {
                correlator.promptEnded(pid: pid, at: logTimestamp(Date())).forEach(report)
            }
        }
    }

    private func streamStopped(_ why: String, _ detail: String) {
        stream = nil
        buffer = Data()
        if stoppedAt == nil {
            stoppedAt = Date()
            let detail = detail.trimmingCharacters(in: .whitespacesAndNewlines)
            deliver(problemReport("""
                NOT WATCHING: log stream stopped (\(why)).
                Until a window says the watcher is watching again, no dialog gets a chain: deny every dialog.
                It retries every 10 seconds.\(detail.isEmpty ? "" : "\n" + detail)
                """), true)
        }
        queue.asyncAfter(deadline: .now() + 10) { [weak self] in self?.launch() }
    }
}

// MARK: - Windows

final class ReportPanel: NSPanel {
    /// The dialog the window is about, if the watcher can see it close.
    var dialog: DialogKey?
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) { close() }
}

/// One window per report, at the top right of the screen with the mouse, away from the
/// dialog in the middle. The windows never take focus from the dialog. A dialog's window
/// closes when the dialog does.
final class Windows: NSObject, NSWindowDelegate {
    private static let width: CGFloat = 800
    private static let maxOpen = 8
    private var panels: [ReportPanel] = []
    private let exitWhenAllClosed: Bool

    init(exitWhenAllClosed: Bool = false) {
        self.exitWhenAllClosed = exitWhenAllClosed
    }

    func show(_ report: Report) {
        let mouse = NSEvent.mouseLocation
        guard let screen = NSScreen.screens.first(where: { NSMouseInRect(mouse, $0.frame, false) })
            ?? NSScreen.main ?? NSScreen.screens.first
        else { return }
        let area = screen.visibleFrame

        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: Self.width, height: 400))
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.borderType = .noBorder
        let text = NSTextView(frame: NSRect(origin: .zero, size: scroll.contentSize))
        text.isEditable = false
        text.isSelectable = true
        text.isVerticallyResizable = true
        text.isHorizontallyResizable = false
        text.autoresizingMask = [.width]
        text.minSize = NSSize(width: 0, height: 0)
        text.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: .greatestFiniteMagnitude)
        text.textContainerInset = NSSize(width: 10, height: 10)
        text.textContainer?.widthTracksTextView = true
        text.textContainer?.containerSize = NSSize(width: scroll.contentSize.width, height: .greatestFiniteMagnitude)
        text.textStorage?.setAttributedString(attributed(report))
        scroll.documentView = text

        var height: CGFloat = 300
        if let layout = text.layoutManager, let container = text.textContainer {
            layout.ensureLayout(for: container)
            height = layout.usedRect(for: container).height + 2 * text.textContainerInset.height + 4
        }
        height = min(max(height, 100), area.height * 0.8)

        let offset = CGFloat(panels.count % Self.maxOpen) * 28
        let panel = ReportPanel(
            contentRect: NSRect(x: 0, y: 0, width: Self.width, height: height),
            styleMask: [.titled, .closable, .resizable, .utilityWindow, .nonactivatingPanel],
            backing: .buffered, defer: false)
        panel.title = report.title
        panel.dialog = report.dialog
        panel.contentView = scroll
        panel.level = .floating
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.isReleasedWhenClosed = false
        panel.delegate = self
        panel.setFrameTopLeftPoint(NSPoint(x: area.maxX - Self.width - 16 - offset, y: area.maxY - 8 - offset))
        panel.orderFrontRegardless()
        panels.append(panel)
        while panels.count > Self.maxOpen { panels.removeFirst().close() }
    }

    func close(_ dialog: DialogKey) {
        for panel in panels where panel.dialog == dialog { panel.close() }
    }

    func windowWillClose(_ notification: Notification) {
        panels.removeAll { $0 === notification.object as? NSPanel }
        if exitWhenAllClosed, panels.isEmpty { exit(0) }
    }

    private func attributed(_ report: Report) -> NSAttributedString {
        let regular = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        let bold = NSFont.monospacedSystemFont(ofSize: 12, weight: .bold)
        let paragraph = NSMutableParagraphStyle()
        paragraph.headIndent = ("0" as NSString).size(withAttributes: [.font: regular]).width * 9
        let result = NSMutableAttributedString()
        for line in report.lines {
            var attributes: [NSAttributedString.Key: Any] = [
                .font: regular, .foregroundColor: NSColor.labelColor, .paragraphStyle: paragraph,
            ]
            switch line.style {
            case .title:
                attributes[.font] = NSFont.monospacedSystemFont(ofSize: 13, weight: .bold)
            case .plain, .field:
                break
            case .warning:
                attributes[.font] = bold
                attributes[.foregroundColor] = NSColor.systemRed
                attributes[.backgroundColor] = NSColor.systemRed.withAlphaComponent(0.12)
            case .agent:
                attributes[.font] = bold
                attributes[.foregroundColor] = NSColor.systemOrange
                attributes[.backgroundColor] = NSColor.systemOrange.withAlphaComponent(0.15)
            case .quiet:
                attributes[.foregroundColor] = NSColor.secondaryLabelColor
            }
            result.append(NSAttributedString(string: line.text + "\n", attributes: attributes))
        }
        return result
    }
}

// MARK: - Main

#if !TESTING
@main
enum Main {
    static func main() {
        setvbuf(stdout, nil, _IOLBF, 0)
        signal(SIGPIPE, SIG_IGN)
        let arguments = Array(CommandLine.arguments.dropFirst())
        let rest = Array(arguments.dropFirst())
        switch arguments.first {
        case nil: watch(demo: false)
        case "--demo" where rest.isEmpty: watch(demo: true)
        case "--replay" where rest.count <= 1: replay(path: rest.first)
        case "approved" where rest.isEmpty: listApproved()
        case "approve" where !rest.isEmpty: approve(rest)
        case "remove" where !rest.isEmpty: remove(rest)
        case "--version" where rest.isEmpty: print("touchid-watcher \(watcherVersion)")
        case "-h", "--help": usage(0)
        default: usage(1)
        }
    }

    static func watch(demo: Bool) {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let windows = Windows(exitWhenAllClosed: demo)
        let deliver: Watcher.Deliver = { report, window in
            print(plainText(report) + "\n")
            if window { DispatchQueue.main.async { windows.show(report) } }
        }

        if demo {
            let dialog = Dialog(
                timestamp: "", pid: getpid(), name: "touchid-watcher",
                reason: "read DEMO_TOKEN for touchid-watcher-demo", matchedBy: .requestID)
            var report = dialogReport(
                dialog, chain: walkChain(from: getpid(), in: LiveProcesses()),
                approved: loadApprovals(), agents: builtInAgents())
            report.title = "DEMO, no real dialog: " + report.title
            deliver(report, true)
            app.run()
            return
        }

        let watcher = Watcher(deliver: deliver, dismiss: { dialog in DispatchQueue.main.async { windows.close(dialog) } })
        if let problem = LiveProcesses().executable(getpid()).map({ protectionProblem($0) }) ?? "its path is unknown" {
            deliver(problemReport("""
                Programs running as you could change this watcher: \(problem).
                Install it with make install, which makes root its owner.
                """), true)
        }
        let activity = ProcessInfo.processInfo.beginActivity(
            options: [.userInitiatedAllowingIdleSystemSleep, .latencyCritical],
            reason: "Watching for Touch ID, password, keychain and authorization dialogs, sudo prompts and password checks")
        let signals = [SIGTERM, SIGINT, SIGHUP].map { number -> DispatchSourceSignal in
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
            source.setEventHandler {
                watcher.stop()
                exit(0)
            }
            source.resume()
            return source
        }
        watcher.start()
        withExtendedLifetime((activity, signals)) { app.run() }
    }

    static func replay(path: String?) {
        let handle = path.map { FileHandle(forReadingAtPath: $0) } ?? FileHandle.standardInput
        guard let handle else { fail("can't read \(path ?? "")") }
        let text = String(decoding: handle.readDataToEndOfFile(), as: UTF8.self)
        let approved = loadApprovals()
        let agents = builtInAgents()
        let chain = Chain(notes: ["Replay: processes are not looked up, since their pids may belong to other programs by now."])
        for finding in findings(inRecording: text) {
            let report: Report
            switch finding {
            case .dialog(let dialog):
                report = delivery(dialog, chain: chain, approved: approved, agents: agents).report
            case .closed(let dialog, let timestamp):
                report = closedReport(dialog, timestamp: timestamp)
            case .unanswered(let request, let timestamp):
                report = unansweredReport(request, timestamp: timestamp, chain: chain, agents: agents)
            case .problem(_, let text):
                report = problemReport(text)
            }
            print(plainText(report) + "\n")
        }
    }

    static func listApproved() {
        let list = loadApprovals()
        if let problem = list.problem { fail(problem) }
        if list.approvals.isEmpty { print("No build is approved yet.") }
        for approval in list.approvals {
            print("\(approval.cdhash)  \(visible(approval.approved))  \(visible(approval.path))")
        }
    }

    static func approve(_ paths: [String]) {
        var approvals = editableApprovals("approve")
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm"
        for path in paths {
            let file = canonicalPath(path)
            guard FileManager.default.fileExists(atPath: file) else { fail("no file at \(path)") }
            do {
                let hash = try fileCDHash(file)
                approvals = approving(Approval(cdhash: hash, path: file, approved: formatter.string(from: Date())), in: approvals)
                print("approved \(hash)  \(file)")
            } catch {
                fail("\(error)")
            }
        }
        save(approvals)
    }

    static func remove(_ selectors: [String]) {
        var approvals = editableApprovals("remove")
        for selector in selectors {
            let path = canonicalPath(selector)
            let kept = approvals.filter { $0.cdhash != selector.lowercased() && $0.path != path }
            guard kept.count < approvals.count else { fail("no approved build has the path or code hash \(selector)") }
            approvals = kept
            print("removed \(selector)")
        }
        save(approvals)
    }

    /// The approved list, for a command that changes it: only root may.
    static func editableApprovals(_ command: String) -> [Approval] {
        guard geteuid() == 0 else {
            fail("\(command) changes the root-owned approved list: run \(rootCommand) \(command) ...")
        }
        let list = loadApprovals()
        if let problem = list.problem { fail(problem) }
        return list.approvals
    }

    static func save(_ approvals: [Approval]) {
        do { try saveApprovals(approvals) } catch { fail("\(error)") }
    }

    static func usage(_ status: Int32) -> Never {
        let text = """
            usage: touchid-watcher                      watch, with a window per dialog (the LaunchAgent runs this)
                   touchid-watcher --demo               show a sample window, no dialog needed
                   touchid-watcher --replay [FILE]      read recorded ndjson (default: stdin),
                                                        e.g. from log show --style ndjson
                   touchid-watcher approved             list the approved builds
                   touchid-watcher approve PATH...      approve the builds at these paths, as root
                   touchid-watcher remove PATH|HASH...  withdraw approvals, as root
                   touchid-watcher --version            print the version
            Run approve and remove with sudo by the full path:
                \(rootCommand) approve PATH
            The approved list is \(approvedListPath).
            """
        FileHandle.standardError.write(Data((text + "\n").utf8))
        exit(status)
    }

    static func fail(_ message: String) -> Never {
        FileHandle.standardError.write(Data("touchid-watcher: \(message)\n".utf8))
        exit(1)
    }
}
#endif
