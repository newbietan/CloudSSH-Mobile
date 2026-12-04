import Foundation

@main
struct MobileChecks {
    static func main() async {
        do {
            try checkLocalConfiguration()
            try checkTerminalDisplay()
            try checkTerminalFilter()
            try await checkTerminalConversation()
            try checkDiscoveryContract()
            try await checkMobileAuthContract()
            try await checkManagedAccess()
            try checkCloudDirectoryContract()
            try await checkWindowsConnectorSetup()
            try checkRDPPeerCredit()
            print("Local configuration, terminal display and filter, cloud discovery, device pairing and SSH/RDP credential contract checks passed.")
            try await checkSSHLoopback()
            try await checkKeyboardInteractive()
            try await checkSSHDualFactor()
            try await checkRSAOpenSSH()
            print("Direct SSH and SFTP loopback checks passed.")
        } catch {
            FileHandle.standardError.write(Data("Check failed: \(error)\n".utf8))
            exit(EXIT_FAILURE)
        }
    }
}

struct CheckFailure: Error, CustomStringConvertible {
    let description: String
}

func require(
    _ predicate: @autoclosure () throws -> Bool, _ label: String,
    file: StaticString = #fileID, line: UInt = #line
) throws {
    if try !predicate() { throw CheckFailure(description: "\(file):\(line): \(label)") }
}

func requireError<T, E: Error & Equatable>(
    _ expected: E, _ perform: () throws -> T,
    file: StaticString = #fileID, line: UInt = #line
) throws {
    do {
        _ = try perform()
    } catch let actual as E {
        try require(actual == expected, "unexpected error: \(actual)", file: file, line: line)
        return
    }
    throw CheckFailure(description: "\(file):\(line): expected rejection")
}
