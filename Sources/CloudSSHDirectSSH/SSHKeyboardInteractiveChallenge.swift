import CloudSSHMobileCore
import Foundation
import NIOSSH

public struct SSHKeyboardInteractiveChallenge: Equatable, Identifiable, Sendable {
    public struct Prompt: Equatable, Sendable {
        public let text: String
        public let echo: Bool
    }

    public static let maximumPrompts = NIOSSHKeyboardInteractiveChallenge.maximumPrompts
    public static let maximumRounds = NIOSSHKeyboardInteractiveChallenge.maximumRounds
    public static let maximumResponseBytes = NIOSSHKeyboardInteractiveChallenge.maximumResponseBytes
    public static let maximumPacketBytes = NIOSSHKeyboardInteractiveChallenge.maximumPacketBytes

    public let id: UUID
    public let address: SSHAddress
    public let name: String
    public let instruction: String
    public let prompts: [Prompt]

    init(from challenge: NIOSSHKeyboardInteractiveChallenge, address: SSHAddress) {
        id = UUID()
        self.address = address
        name = challenge.name
        instruction = challenge.instruction
        prompts = challenge.prompts.map { .init(text: $0.text, echo: $0.echo) }
    }

    public func validResponses(_ responses: [String]) -> Bool {
        NIOSSHKeyboardInteractiveChallenge.validResponses(responses, promptCount: prompts.count)
    }
}
