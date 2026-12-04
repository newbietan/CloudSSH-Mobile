//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2020 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOCore

// CloudSSH Mobile adds the RFC 4256 client prompt and reply API.
public struct NIOSSHKeyboardInteractiveChallenge: Equatable, Sendable {
    public static let maximumResponseBytes = 64 * 1024
    public static let maximumPacketBytes = 256 * 1024
    public static let maximumPrompts = 32
    public static let maximumRounds = 8

    public struct Prompt: Equatable, Sendable {
        public let text: String
        public let echo: Bool
    }

    public let name: String
    public let instruction: String
    public let prompts: [Prompt]

    public static func validResponses(_ answers: [String], promptCount: Int) -> Bool {
        guard answers.count == promptCount, promptCount <= maximumPrompts else { return false }
        var packetBytes = 1 + 4 + 4 * promptCount
        for answer in answers {
            let size = answer.utf8.count
            guard size <= maximumResponseBytes else { return false }
            packetBytes += size
            guard packetBytes <= maximumPacketBytes else { return false }
        }
        return true
    }
}

/// The authentication method sent on the connection.
public enum NIOSSHClientAuthenticationMethod: Equatable, Sendable {
    case none, password, publicKey, keyboardInteractive
}

/// Distinguishes an initial request, a rejection, and a proven authentication factor.
public enum NIOSSHClientAuthenticationProgress: Equatable, Sendable {
    case initial
    case rejected(NIOSSHClientAuthenticationMethod)
    case partialSuccess(NIOSSHClientAuthenticationMethod)
}

/// A ``NIOSSHClientUserAuthenticationDelegate`` is an object that can provide a sequence of
/// SSH user authentication methods based on the the acceptable list from the server.
///
/// This protocol defines the interface that will be used by the user authentication state
/// machine to move forward with challenges. Implementers of this protocol are free to take
/// time to actually get responses: for example, for password authentication it is possible
/// that the application would like to provide a user-interactive password prompt. This is
/// enabled by allowing implementers to satisfy a promise, rather than requiring that they
/// synchronously provide a response.
public protocol NIOSSHClientUserAuthenticationDelegate {
    /// Called when ``NIOSSH`` would like to attempt to offer a new authentication method.
    ///
    /// The callback is provided the authentication methods that the server is willing to accept in
    /// `availableMethods`. The delegate needs to provide an authentication offer by completing
    /// `nextChallengePromise`. If no further authentication offers are available (perhaps because the server
    /// has rejected them all) then this promise should be failed, which will terminate connection establishment.
    ///
    /// - parameters:
    ///     - availableMethods: The authentication methods the server is willing to accept.
    ///     - nextChallengePromise: An `EventLoopPromise` to be fulfilled with the next authentication offer.
    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    )

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        progress: NIOSSHClientAuthenticationProgress,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    )

    /// Reply with exactly one string per prompt. An empty list acknowledges an informational round.
    func respondToKeyboardInteractive(
        _ challenge: NIOSSHKeyboardInteractiveChallenge,
        responsePromise: EventLoopPromise<[String]>
    )
}

extension NIOSSHClientUserAuthenticationDelegate {
    public func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        progress: NIOSSHClientAuthenticationProgress,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        self.nextAuthenticationType(availableMethods: availableMethods, nextChallengePromise: nextChallengePromise)
    }

    public func respondToKeyboardInteractive(
        _ challenge: NIOSSHKeyboardInteractiveChallenge,
        responsePromise: EventLoopPromise<[String]>
    ) {
        responsePromise.fail(NIOSSHError.protocolViolation(protocolName: "userauth", violation: "interactive response unavailable"))
    }
}
