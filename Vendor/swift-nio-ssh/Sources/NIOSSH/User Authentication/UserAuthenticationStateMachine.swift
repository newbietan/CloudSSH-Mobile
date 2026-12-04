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

struct UserAuthenticationStateMachine {
    private var state: State
    private var delegate: UserAuthDelegate
    private let loop: EventLoop
    private var sessionID: ByteBuffer

    // CloudSSH Mobile limits the RFC 4256 exchange to one pending challenge at a time.
    private(set) var isKeyboardInteractive = false
    private var interactiveRounds = 0
    private var pendingPromptCount: Int?
    private var interactiveResponseSent = false
    private var lastClientMethod: NIOSSHClientAuthenticationMethod?

    // Only an echoed unsigned RSA probe authorizes the one signed request.
    private struct RSAProbe {
        let offer: NIOSSHUserAuthenticationOffer
        let key: NIOSSHPublicKey
        var algorithm: RSASHA2
    }
    private var rsaProbe: RSAProbe?

    enum ClientAuthenticationStep {
        case offer(EventLoopFuture<NIOSSHUserAuthenticationOffer?>)
        case request(SSHMessage.UserAuthRequestMessage)
    }

    /// The maximum number of `SSH_MSG_USERAUTH_REQUEST` messages this server will process before
    /// disconnecting. Taken from `SSHServerConfiguration`; `.max` for clients, which never enforce it.
    private let maxAuthAttempts: Int

    init(role: SSHConnectionRole, loop: EventLoop, sessionID: ByteBuffer) {
        self.state = .idle
        self.delegate = UserAuthDelegate(role: role)
        self.loop = loop
        self.sessionID = sessionID
        switch role {
        case .server(let configuration):
            self.maxAuthAttempts = configuration.maxAuthAttempts ?? Constants.defaultMaxAuthAttempts
        case .client:
            self.maxAuthAttempts = .max
        }
    }

    fileprivate static let serviceName: String = "ssh-userauth"

    fileprivate static let nextServiceName: String = "ssh-connection"

    private static let tooManyTriesDisconnect = SSHMessage.DisconnectMessage(
        reason: 11,  // SSH_DISCONNECT_BY_APPLICATION
        description: "Too many authentication failures",
        tag: ""
    )
}

extension UserAuthenticationStateMachine {
    fileprivate enum State {
        /// In this state, we have not received any user auth messages yet
        case idle
        case awaitingServiceAcceptance
        case awaitingNextRequest(attempts: Int)
        case awaitingResponses(attempts: Int, pending: Int)
        case authenticationSucceeded
        case authenticationFailed
    }
}

extension UserAuthenticationStateMachine {
    fileprivate static let protocolName = "userauth"
}

// MARK: Receiving Messages

extension UserAuthenticationStateMachine {
    /// A ServiceRequest message was received from the remote peer.
    mutating func receiveServiceRequest(
        _ message: SSHMessage.ServiceRequestMessage
    ) throws -> SSHMessage.ServiceAcceptMessage? {
        switch (self.delegate, self.state) {
        case (.server, .idle):
            guard message.service == Self.serviceName else {
                throw NIOSSHError.protocolViolation(
                    protocolName: Self.protocolName,
                    violation: "unexpected service request: \(message)"
                )
            }

            self.state = .awaitingServiceAcceptance
            return .init(service: Self.serviceName)

        case (.server, .awaitingServiceAcceptance),
            (.server, .awaitingNextRequest),
            (.server, .awaitingResponses):
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "unexpected state for service request: \(message)"
            )

        case (.server, .authenticationSucceeded):
            // We ignore messages after authentication succeeded.
            return nil

        case (.server, .authenticationFailed):
            // We have already emitted a disconnect; ignore anything still in flight.
            return nil

        case (.client, _):
            // Clients may never receive user service request messages.
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "server sent service request: \(message)"
            )
        }
    }

    /// A ServiceAccept message was received from the remote peer.
    mutating func receiveServiceAccept(
        _ message: SSHMessage.ServiceAcceptMessage
    ) throws -> ClientAuthenticationStep? {
        switch (self.delegate, self.state) {
        case (.client(let delegate), .awaitingServiceAcceptance):
            guard message.service == Self.serviceName else {
                throw NIOSSHError.protocolViolation(
                    protocolName: Self.protocolName,
                    violation: "unexpected service accept: \(message)"
                )
            }

            // Cool, we can begin the auth dance.
            self.state = .awaitingNextRequest(attempts: 0)
            return .offer(self.requestOffer(methods: .all, progress: .initial, delegate: delegate))
        case (.client, .authenticationSucceeded):
            // We should ignore all further auth messages in this state.
            return nil
        case (.client, .idle):
            // Server sent a service accept but we didn't ask them to!
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "unsolicited service accept message: \(message)"
            )
        case (.client, .awaitingNextRequest),
            (.client, .awaitingResponses),
            (.client, .authenticationFailed):
            // In these states we aren't expecting a service accept message
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "unsolicited service accept message: \(message)"
            )
        case (.server, _):
            // Servers may never receive user auth success messages.
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "client sent user auth success"
            )
        }
    }

    /// A UserAuthRequest message was received from the remote peer.
    mutating func receiveUserAuthRequest(
        _ message: SSHMessage.UserAuthRequestMessage
    ) throws -> EventLoopFuture<NIOSSHUserAuthenticationResponseMessage>? {
        guard message.service == Self.nextServiceName else {
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "requested unsupported service: \(message.service)"
            )
        }

        switch (self.delegate, self.state) {
        case (.server(let delegate), .awaitingNextRequest(let attempts)):
            guard attempts < self.maxAuthAttempts else {
                self.state = .authenticationFailed
                return self.loop.makeSucceededFuture(.disconnect(Self.tooManyTriesDisconnect))
            }
            self.state = .awaitingResponses(attempts: attempts + 1, pending: 1)
            return self.nextAuthResponse(request: message, delegate: delegate)

        case (.server(let delegate), .awaitingResponses(let attempts, let pending)):
            guard attempts < self.maxAuthAttempts else {
                self.state = .authenticationFailed
                return self.loop.makeSucceededFuture(.disconnect(Self.tooManyTriesDisconnect))
            }
            self.state = .awaitingResponses(attempts: attempts + 1, pending: pending + 1)
            return self.nextAuthResponse(request: message, delegate: delegate)

        case (.server, .idle), (.server, .awaitingServiceAcceptance):
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "user auth request before service accepted"
            )

        case (.server, .authenticationSucceeded):
            // We ignore messages after authentication succeeded.
            return nil

        case (.server, .authenticationFailed):
            // We have already emitted a disconnect; ignore anything still in flight.
            return nil

        case (.client, _):
            // Clients may never receive user auth request messages.
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "server sent user auth request"
            )
        }
    }

    /// We've received a user auth success message.
    ///
    /// If this method completes without throwing, user auth has completed.
    mutating func receiveUserAuthSuccess() throws {
        guard self.pendingPromptCount == nil else { throw Self.interactiveViolation }
        guard self.rsaProbe == nil else { throw Self.rsaProbeViolation }
        switch (self.delegate, self.state) {
        case (.client, .awaitingResponses):
            // Great, we got a response, and it's a success! Disregard all future responses
            self.state = .authenticationSucceeded
        case (.client, .authenticationSucceeded):
            // We should ignore all further auth messages in this state.
            break
        case (.client, .idle), (.client, .awaitingServiceAcceptance):
            // Server sent a user auth success but we didn't ask them to!
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "unsolicited auth success message"
            )
        case (.client, .awaitingNextRequest), (.client, .authenticationFailed):
            // In these states we believe we received all our auth responses, so this is wrong.
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "unsolicited auth success message"
            )
        case (.server, _):
            // Servers may never receive user auth success messages.
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "client sent user auth success"
            )
        }
    }

    mutating func receiveUserAuthFailure(
        _ message: SSHMessage.UserAuthFailureMessage
    ) throws -> ClientAuthenticationStep? {
        guard self.pendingPromptCount == nil else { throw Self.interactiveViolation }
        switch (self.delegate, self.state) {
        case (.client(let delegate), .awaitingResponses(let attempts, let responseCount)):
            self.isKeyboardInteractive = false
            // Ok, the server didn't like that much. Let's try another one.
            self.state = .awaitingNextRequest(attempts: attempts)
            precondition(responseCount == 1, "We don't support parallel authentication attempts yet!")
            let methods = NIOSSHAvailableUserAuthenticationMethods(message)
            if var probe = self.rsaProbe {
                self.rsaProbe = nil
                guard !message.partialSuccess else { throw Self.rsaProbeViolation }
                if probe.algorithm == .sha512, methods.contains(.publicKey) {
                    probe.algorithm = .sha256
                    self.rsaProbe = probe
                    return .request(try self.makeRSARequest(probe, unsigned: true))
                }
            }
            guard let method = self.lastClientMethod else { throw Self.partialSuccessViolation }
            let progress: NIOSSHClientAuthenticationProgress
            if message.partialSuccess {
                guard method != .none, method != .keyboardInteractive || self.interactiveResponseSent else {
                    throw Self.partialSuccessViolation
                }
                progress = .partialSuccess(method)
            } else {
                progress = .rejected(method)
            }
            return .offer(self.requestOffer(methods: methods, progress: progress, delegate: delegate))
        case (.client, .authenticationSucceeded):
            // We should ignore all further auth messages in this state.
            return nil
        case (.client, .idle), (.client, .awaitingServiceAcceptance):
            // Server sent a user auth success but we didn't ask them to!
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "server sent user auth failure unprompted"
            )
        case (.client, .awaitingNextRequest), (.client, .authenticationFailed):
            // In these states we believe we received all our auth responses, so this is wrong.
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "unsolicited auth failure message"
            )
        case (.server, _):
            // Servers may never receive user auth failure messages.
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "client sent user auth failure"
            )
        }
    }

    mutating func receiveUserAuthPKOK(_ message: SSHMessage.UserAuthPKOKMessage) throws -> SSHMessage.UserAuthRequestMessage {
        guard case .client = self.delegate, case .awaitingResponses(let attempts, 1) = self.state,
              let probe = self.rsaProbe, probe.key == message.key,
              message.algorithm == probe.algorithm.requestAlgorithm(key: probe.key) else { throw Self.rsaProbeViolation }
        self.rsaProbe = nil
        self.state = .awaitingNextRequest(attempts: attempts)
        return try self.makeRSARequest(probe, unsigned: false)
    }

    private func makeRSARequest(_ probe: RSAProbe, unsigned: Bool) throws -> SSHMessage.UserAuthRequestMessage {
        try .init(request: probe.offer, sessionID: self.sessionID, rsa: probe.algorithm, unsigned: unsigned)
    }

    private static let rsaProbeViolation = NIOSSHError.protocolViolation(
        protocolName: "userauth", violation: "unexpected RSA authentication probe response"
    )

    private static let partialSuccessViolation = NIOSSHError.protocolViolation(
        protocolName: "userauth", violation: "partial success without a submitted authentication factor"
    )

    mutating func receiveUserAuthBanner(_: SSHMessage.UserAuthBannerMessage) throws {
        switch (self.delegate, self.state) {
        case (.client, .idle), (.client, .authenticationSucceeded):
            // Server sent a user auth success but we didn't ask them to!
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "server sent user auth banner at the wrong time"
            )
        case (.server, _):
            // Servers may never receive user auth banner messages.
            throw NIOSSHError.protocolViolation(
                protocolName: Self.protocolName,
                violation: "client sent user auth banner"
            )
        default:
            // In all other instances, receiving user auth banner is legal and must be dealt with by client
            return
        }
    }

    mutating func receiveUserAuthInfoRequest(_ challenge: NIOSSHKeyboardInteractiveChallenge) throws -> EventLoopFuture<[String]> {
        guard self.isKeyboardInteractive, self.pendingPromptCount == nil,
            self.interactiveRounds < NIOSSHKeyboardInteractiveChallenge.maximumRounds,
            case .client(let delegate) = self.delegate, case .awaitingResponses = self.state
        else { throw Self.interactiveViolation }
        self.interactiveRounds += 1
        self.pendingPromptCount = challenge.prompts.count
        let promise = self.loop.makePromise(of: [String].self)
        delegate.respondToKeyboardInteractive(challenge, responsePromise: promise)
        return promise.futureResult
    }

    private static let interactiveViolation = NIOSSHError.protocolViolation(
        protocolName: "userauth", violation: "invalid keyboard-interactive message or sequence"
    )
}

// MARK: Sending Messages

extension UserAuthenticationStateMachine {
    mutating func sendServiceRequest(_ message: SSHMessage.ServiceRequestMessage) {
        switch (self.delegate, self.state) {
        case (.client, .idle):
            precondition(message.service == Self.serviceName)
            self.state = .awaitingServiceAcceptance
        case (.client, .awaitingServiceAcceptance):
            preconditionFailure("Duplicate service request")
        case (.client, .awaitingNextRequest),
            (.client, .awaitingResponses),
            (.client, .authenticationSucceeded),
            (.client, .authenticationFailed):
            preconditionFailure("May not send service request in \(self.state)")
        case (.server, _):
            preconditionFailure("Servers may not send service requests")
        }
    }

    mutating func sendServiceAccept(_ message: SSHMessage.ServiceAcceptMessage) {
        switch (self.delegate, self.state) {
        case (.server, .awaitingServiceAcceptance):
            precondition(message.service == Self.serviceName)
            self.state = .awaitingNextRequest(attempts: 0)
        case (.server, .idle):
            preconditionFailure("Cannot accept a service that hasn't been requested")
        case (.server, .awaitingNextRequest),
            (.server, .awaitingResponses),
            (.server, .authenticationSucceeded),
            (.server, .authenticationFailed):
            preconditionFailure("May not send service request in \(self.state)")
        case (.client, _):
            preconditionFailure("Clients may not send service acceptance")
        }
    }

    mutating func sendUserAuthRequest(_ message: SSHMessage.UserAuthRequestMessage) {
        switch (self.delegate, self.state) {
        case (.client, .awaitingNextRequest(let attempts)):
            self.lastClientMethod = switch message.method {
            case .none: NIOSSHClientAuthenticationMethod.none
            case .password: .password
            case .publicKey: .publicKey
            case .keyboardInteractive: .keyboardInteractive
            }
            self.isKeyboardInteractive = message.method == .keyboardInteractive
            self.interactiveRounds = 0
            self.interactiveResponseSent = false
            self.state = .awaitingResponses(attempts: attempts, pending: 1)
        case (.client, .idle),
            (.client, .awaitingServiceAcceptance):
            preconditionFailure("Sent an auth request without asking us first")
        case (.client, .awaitingResponses):
            // TODO(cory): We could probably support parallel auth attempts if we wanted to.
            preconditionFailure(
                "Attempted to send a user auth request while we were waiting for a response to the last one."
            )
        case (.client, .authenticationSucceeded):
            preconditionFailure("Attempted to send a user auth request after auth succeeded")
        case (.client, .authenticationFailed):
            preconditionFailure("Attempted to send a user auth request after auth failed")
        case (.server, _):
            // Servers may never send user auth request messages.
            preconditionFailure("Servers may not authenticate")
        }
    }

    mutating func sendUserAuthInfoResponse(_ answers: [String]) throws {
        guard self.isKeyboardInteractive, let count = self.pendingPromptCount,
            NIOSSHKeyboardInteractiveChallenge.validResponses(answers, promptCount: count)
        else { throw Self.interactiveViolation }
        self.pendingPromptCount = nil
        self.interactiveResponseSent = true
    }

    mutating func sendUserAuthPKOK(_: SSHMessage.UserAuthPKOKMessage) {
        switch (self.delegate, self.state) {
        case (.server, .idle),
            (.server, .awaitingServiceAcceptance):
            preconditionFailure("Server sent an auth response prior to receiving an auth request")
        case (.server, .awaitingNextRequest):
            preconditionFailure("Too many auth responses sent")
        case (.server, .awaitingResponses(let attempts, let responseCount)):
            if responseCount > 1 {
                self.state = .awaitingResponses(attempts: attempts, pending: responseCount - 1)
            } else {
                self.state = .awaitingNextRequest(attempts: attempts)
            }
        case (.server, .authenticationSucceeded):
            preconditionFailure("Authentication already succeeded, further messages are unnecessary.")
        case (.server, .authenticationFailed):
            preconditionFailure("Servers can never enter authenticationFailed")
        case (.client, _):
            preconditionFailure("Clients never send auth responses")
        }
    }

    mutating func sendUserAuthSuccess() {
        self.sendUserAuthResponseMessage(success: true)
    }

    mutating func sendUserAuthFailure(_: SSHMessage.UserAuthFailureMessage) {
        self.sendUserAuthResponseMessage(success: false)
    }

    mutating func sendUserAuthBanner(_: SSHMessage.UserAuthBannerMessage) {
        // Relevant passage from RFC 4252:
        //
        // The SSH server may send an SSH_MSG_USERAUTH_BANNER message at any
        // time after this authentication protocol starts and before
        // authentication is successful.  This message contains text to be
        // displayed to the client user before authentication is attempted.  The
        // format is as follows:
        switch (self.delegate, self.state) {
        case (.server, .idle):
            preconditionFailure("Banner sent before authentication protocol start")
        case (.server, .authenticationSucceeded):
            preconditionFailure("Banner sent after authentication suceeded")
        case (.server, _):
            break
        case (.client, _):
            preconditionFailure("Clients never send auth responses")
        }
    }

    private mutating func sendUserAuthResponseMessage(success: Bool) {
        switch (self.delegate, self.state) {
        case (.server, .idle),
            (.server, .awaitingServiceAcceptance):
            preconditionFailure("Server sent an auth response prior to receiving an auth request")
        case (.server, .awaitingNextRequest):
            preconditionFailure("Too many auth responses sent")
        case (.server, .awaitingResponses(let attempts, let responseCount)):
            if success {
                self.state = .authenticationSucceeded
            } else if responseCount > 1 {
                self.state = .awaitingResponses(attempts: attempts, pending: responseCount - 1)
            } else {
                self.state = .awaitingNextRequest(attempts: attempts)
            }
        case (.server, .authenticationSucceeded):
            preconditionFailure("Authentication already succeeded, further messages are unnecessary.")
        case (.server, .authenticationFailed):
            preconditionFailure("Servers can never enter authenticationFailed")
        case (.client, _):
            preconditionFailure("Clients never send auth responses")
        }
    }
}

// MARK: Client authentication methods

extension UserAuthenticationStateMachine {
    /// Called to begin authentication in the state machine.
    func beginAuthentication() -> SSHMessage.ServiceRequestMessage? {
        switch (self.delegate, self.state) {
        case (.client, .idle):
            return SSHMessage.ServiceRequestMessage(service: Self.serviceName)
        case (.client, .awaitingServiceAcceptance),
            (.client, .awaitingNextRequest),
            (.client, .awaitingResponses),
            (.client, .authenticationSucceeded),
            (.client, .authenticationFailed):
            // TODO(cory): We could probably support parallel auth attempts if we wanted to.
            preconditionFailure("Cannot start authentication twice, state: \(self.state)")
        case (.server, _):
            return nil
        }
    }

    /// Called when the last call to obtain an authentication request returned nil.
    mutating func noFurtherMethods() {
        switch (self.delegate, self.state) {
        case (.client, .awaitingNextRequest):
            self.state = .authenticationFailed
        case (.client, .idle),
            (.client, .awaitingServiceAcceptance):
            preconditionFailure("Ran out of auth methods before asking for any")
        case (.client, .awaitingResponses),
            (.client, .authenticationSucceeded),
            (.client, .authenticationFailed):
            // TODO(cory): We could probably support parallel auth attempts if we wanted to.
            preconditionFailure("Request for further auth failed when no such request should be outstanding")
        case (.server, _):
            preconditionFailure("Servers may not authenticate")
        }
    }
}

// MARK: Interacting with client delegate

extension UserAuthenticationStateMachine {
    fileprivate func requestOffer(
        methods: NIOSSHAvailableUserAuthenticationMethods,
        progress: NIOSSHClientAuthenticationProgress,
        delegate: NIOSSHClientUserAuthenticationDelegate
    ) -> EventLoopFuture<NIOSSHUserAuthenticationOffer?> {
        let promise = self.loop.makePromise(of: NIOSSHUserAuthenticationOffer?.self)
        delegate.nextAuthenticationType(availableMethods: methods, progress: progress, nextChallengePromise: promise)

        return promise.futureResult
    }

    mutating func acceptOffer(_ offer: NIOSSHUserAuthenticationOffer?) throws -> SSHMessage.UserAuthRequestMessage? {
        guard case .client = self.delegate, case .awaitingNextRequest = self.state else { return nil }
        guard let offer else { return nil }
        if case .privateKey(let privateKey) = offer.offer, privateKey.publicKey.isRSA {
            let probe = RSAProbe(offer: offer, key: privateKey.publicKey, algorithm: .sha512)
            self.rsaProbe = probe
            return try self.makeRSARequest(probe, unsigned: true)
        }
        return try .init(request: offer, sessionID: self.sessionID)
    }
}

// MARK: Interacting with server delegate

extension UserAuthenticationStateMachine {
    fileprivate func nextAuthResponse(
        request: SSHMessage.UserAuthRequestMessage,
        delegate: NIOSSHServerUserAuthenticationDelegate
    ) -> EventLoopFuture<NIOSSHUserAuthenticationResponseMessage> {
        switch request.method {
        case .password(let password):
            let request = NIOSSHUserAuthenticationRequest(
                username: request.username,
                serviceName: request.service,
                request: .password(.init(password: password))
            )
            let promise = self.loop.makePromise(of: NIOSSHUserAuthenticationOutcome.self)
            delegate.requestReceived(request: request, responsePromise: promise)
            let supportedMethods = delegate.supportedAuthenticationMethods

            return promise.futureResult.map { outcome in
                .init(outcome, supportedMethods: supportedMethods)
            }

        case .publicKey(.known(key: let key, signature: .some(let signature), algorithm: let algorithm)):
            // This is a direct request to auth, just pass it through.
            let dataToSign = UserAuthSignablePayload(
                sessionIdentifier: sessionID,
                userName: request.username,
                serviceName: request.service,
                publicKey: key,
                algorithm: algorithm
            )
            let supportedMethods = delegate.supportedAuthenticationMethods

            guard key.isValidSignature(signature, for: dataToSign) else {
                // Whoops, signature not valid.
                return self.loop.makeSucceededFuture(
                    .failure(.init(authentications: supportedMethods.strings, partialSuccess: false))
                )
            }

            // Signature is valid, ask if the delegate is happy.
            let request = NIOSSHUserAuthenticationRequest(
                username: request.username,
                serviceName: request.service,
                request: .publicKey(.init(publicKey: key))
            )
            let promise = self.loop.makePromise(of: NIOSSHUserAuthenticationOutcome.self)
            delegate.requestReceived(request: request, responsePromise: promise)

            return promise.futureResult.map { outcome in
                .init(outcome, supportedMethods: supportedMethods)
            }

        case .publicKey(.known(key: let key, signature: .none, algorithm: let algorithm)):
            // This is a weird wrinkle in public key auth: it's a request to ask whether a given key is valid, but not to validate that key itself.
            // For now we do a shortcut: we just say that all keys are acceptable, rather than ask the delegate.
            return self.loop.makeSucceededFuture(.publicKeyOK(.init(key: key, algorithm: algorithm)))

        case .publicKey(.unknown), .keyboardInteractive:
            // Unknown key algorithms and client-only keyboard-interactive are unsupported on the server.
            return self.loop.makeSucceededFuture(
                .failure(.init(authentications: delegate.supportedAuthenticationMethods.strings, partialSuccess: false))
            )

        case .none:
            let request = NIOSSHUserAuthenticationRequest(
                username: request.username,
                serviceName: request.service,
                request: .none
            )
            let promise = self.loop.makePromise(of: NIOSSHUserAuthenticationOutcome.self)
            delegate.requestReceived(request: request, responsePromise: promise)
            let supportedMethods = delegate.supportedAuthenticationMethods

            return promise.futureResult.map { outcome in
                .init(outcome, supportedMethods: supportedMethods)
            }
        }
    }
}
