// AgentSecrets: shows one Touch ID (or login password) prompt and exits 0 if approved.
// Usage: AgentSecrets "<reason>" [timeout-seconds]
// macOS renders the prompt as: "AgentSecrets" is trying to <reason>.
// Exit codes: 0 approved, 1 denied/cancelled, 2 timed out, 3 auth unavailable, 64 usage.
import Foundation
import LocalAuthentication

let args = CommandLine.arguments
guard args.count >= 2, !args[1].isEmpty else {
    FileHandle.standardError.write("usage: AgentSecrets <reason> [timeout-seconds]\n".data(using: .utf8)!)
    exit(64)
}
let reason = args[1]
let timeout = args.count >= 3 ? (Double(args[2]) ?? 60) : 60

let ctx = LAContext()
ctx.localizedCancelTitle = "Deny"
var err: NSError?
// deviceOwnerAuthentication = Touch ID, Apple Watch, or the login password as fallback.
let policy = LAPolicy.deviceOwnerAuthentication
guard ctx.canEvaluatePolicy(policy, error: &err) else {
    FileHandle.standardError.write("unavailable: \(err?.localizedDescription ?? "unknown")\n".data(using: .utf8)!)
    exit(3)
}
ctx.evaluatePolicy(policy, localizedReason: reason) { ok, e in
    if ok { exit(0) }
    FileHandle.standardError.write("denied: \(e?.localizedDescription ?? "unknown")\n".data(using: .utf8)!)
    exit(1)
}
DispatchQueue.main.asyncAfter(deadline: .now() + timeout) {
    ctx.invalidate()
    FileHandle.standardError.write("timeout\n".data(using: .utf8)!)
    exit(2)
}
dispatchMain()
