import Foundation

/// Canonical directory values shared with the CloudSSH Web client.
public enum ServerOperatingSystem: String, Codable, Sendable {
    case ubuntu, debian, centos, rhel, fedora, arch, alpine, rocky, almalinux, opensuse, suse
    case kali, mint, manjaro, popos, oracle, gentoo, nixos, void, raspbian
    case macos, freebsd, openbsd, netbsd, linux, solaris, windows

    public var iconName: String {
        switch self {
        case .suse: "opensuse"
        case .popos, .oracle, .nixos, .void, .netbsd, .solaris: "linux"
        default: rawValue
        }
    }

    package static func detect(_ output: String) -> Self? {
        let release = output.split(whereSeparator: \.isNewline)
        func value(_ key: String) -> Substring? {
            let prefix = key + "="
            return release.first(where: { $0.hasPrefix(prefix) }).map { $0.dropFirst(prefix.count) }
        }
        if let id = value("ID"), let system = fromID(id) { return system }
        if let related = value("ID_LIKE") {
            for id in related.trimmingCharacters(in: CharacterSet(charactersIn: "\"' ")).split(whereSeparator: \.isWhitespace) {
                if let system = fromID(id) { return system }
            }
        }
        let text = output.lowercased()
        let names: [(String, Self)] = [
            ("red hat", .rhel), ("arch linux", .arch), ("linux mint", .mint), ("raspbian", .raspbian),
            ("almalinux", .almalinux), ("rocky", .rocky), ("centos", .centos), ("ubuntu", .ubuntu),
            ("debian", .debian), ("fedora", .fedora), ("opensuse", .opensuse),
            ("darwin", .macos), ("freebsd", .freebsd), ("openbsd", .openbsd), ("netbsd", .netbsd),
            ("sunos", .solaris), ("windows_nt", .windows), ("mingw", .windows), ("cygwin", .windows), ("linux", .linux),
        ]
        return names.first(where: { text.contains($0.0) })?.1
    }

    private static func fromID(_ id: Substring) -> Self? {
        switch id.trimmingCharacters(in: CharacterSet(charactersIn: "\"' ")).lowercased() {
        case "linuxmint": .mint
        case "pop": .popos
        case "opensuse-leap", "opensuse-tumbleweed": .opensuse
        case "ol": .oracle
        case let value: Self(rawValue: value)
        }
    }
}
