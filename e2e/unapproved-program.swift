// A program outside macOS that you never approved, for the end-to-end check. It raises a
// real Touch ID or password dialog the way a command-line tool guarding a Secure Enclave
// key does, so the watcher must flag it. It does nothing with the answer and closes the
// dialog itself after a while.
//
// usage: touchid-watcher-e2e [--timeout SECONDS] [REASON]

import Foundation
import LocalAuthentication
import Security

var timeout: Double = 20
var reason = "show a test dialog for touchid-watcher"
var arguments = CommandLine.arguments.dropFirst()
while let argument = arguments.popFirst() {
    if argument == "--timeout", let value = arguments.popFirst().flatMap(Double.init) {
        timeout = value
    } else {
        reason = argument
    }
}

var error: Unmanaged<CFError>?
guard let access = SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &error)
else {
    print("could not create the access control: \(error!.takeRetainedValue())")
    exit(1)
}

let context = LAContext()
let done = DispatchSemaphore(value: 0)
context.evaluateAccessControl(access, operation: .useKeyKeyExchange, localizedReason: reason) { approved, error in
    print(approved ? "approved (nothing was done with it)" : "not approved: \(error?.localizedDescription ?? "unknown")")
    done.signal()
}
if done.wait(timeout: .now() + timeout) == .timedOut {
    context.invalidate()
    _ = done.wait(timeout: .now() + 2)
    print("closed the dialog after \(Int(timeout)) s")
}
