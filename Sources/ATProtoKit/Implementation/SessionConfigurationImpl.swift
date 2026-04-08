import Foundation

/// Manages authentication and session operations for the a user account in the AT Protocol.
///
/// This is for handling App Passwords. At this time, an implementation of a
/// ``SessionConfiguration`` instance is required if you need OAuth support.
final public class SessionConfigurationImpl: SessionConfiguration {
    public let instanceUUID: UUID = .init()

    nonisolated(unsafe) public private(set) var sessionDID: String?

    public let pdsURL: String

    public let codeStream: AsyncStream<String>

    public let codeContinuation: AsyncStream<String>.Continuation

    public let keychainProtocol: SecureKeychainProtocol

    /// An instance of `URLSessionConfiguration`.
    public let configuration: URLSessionConfiguration

    /// Determines whether `SessionConfigurationImpl` will automatically resolve the handle.
    public let canResolve: Bool

    /// Protects `_refreshTask` from concurrent mutations.
    ///
    /// `NSLock` is used intentionally: it is available on all platforms ATProtoKit targets
    /// (Apple, Linux, Windows, Android, Wasm), unlike `OSAllocatedUnfairLock` which is
    /// Apple-only.
    private let refreshLock: NSLock = NSLock()

    /// The in-flight refresh task, if one is currently running.
    ///
    /// Multiple concurrent callers share this single `Task` so that only one network
    /// request is sent to refresh the session token at a time.
    private nonisolated(unsafe) var _refreshTask: Task<Void, Error>?

    /// Initializes a new instance of `SessionConfigurationImpl`.
    ///
    /// - Parameters:
    ///   - pdsURL: The URL of the Personal Data Server (PDS). Defaults to `https://bsky.social`.
    ///   - keychainProtocol: An instance of ``SecureKeychainProtocol``. Optional. Defaults to the
    ///   default implementation of ``SecureKeychainProtocol``.
    ///   - configuration: An instance of `URLSessionConfiguration`. Optional.
    ///   - canResolve: Indicates whether `SessionConfigurationImpl` will automatically resolve
    ///   the handle. Defaults to `true`.
    ///   - sessionDID: The DID associated with the account. Default to nil, but will be pass from a restoration of a persisted session.
    public init(
        pdsURL: String = "https://bsky.social",
        keychainProtocol: SecureKeychainProtocol = SecureKeychainImpl.shared,
        configuration: URLSessionConfiguration = .default,
        canResolve: Bool = true,
        sessionDID: String? = nil
    ) {
        self.keychainProtocol = keychainProtocol
        self.pdsURL = pdsURL

        let (stream, continuation) = AsyncStream<String>.makeStream()
        self.codeStream = stream
        self.codeContinuation = continuation

        self.configuration = configuration
        self.canResolve = canResolve
        self.sessionDID = sessionDID
    }

    public func createAccount(
        email: String?,
        handle: String,
        existingDID: String?,
        inviteCode: String?,
        verificationCode: String?,
        verificationPhone: String?,
        password: String?,
        recoveryKey: String?,
        plcOperation: UnknownType?
    ) async throws {
        do {
            let response = try await ATProtoKit(pdsURL: self.pdsURL, canUseBlueskyRecords: false).createAccount(
                email: email,
                handle: handle,
                existingDID: existingDID,
                inviteCode: inviteCode,
                verificationCode: verificationCode,
                verificationPhone: verificationPhone,
                password: password,
                recoveryKey: recoveryKey,
                plcOperation: plcOperation
            )

            guard let didDocument = self.convertDIDDocument(response.didDocument) else {
                throw DIDDocument.DIDDocumentError.emptyArray
            }

            let atService = try didDocument.checkServiceForATProto()
            let serviceEndpoint = atService.serviceEndpoint

            let userSession = UserSession(
                handle: response.handle,
                sessionDID: response.did,
                email: email,
                isEmailConfirmed: nil,
                isEmailAuthenticationFactorEnabled: nil,
                didDocument: nil, // Do not save large data to keychain
                isActive: nil,
                status: nil,
                serviceEndpoint: serviceEndpoint,
                pdsURL: self.pdsURL
            )

            try await keychainProtocol.saveAccessToken(response.accessToken, for: response.did)
            try await keychainProtocol.saveRefreshToken(response.refreshToken, for: response.did)

            if let password {
                try await keychainProtocol.savePassword(password, for: response.did)
            }

            try await keychainProtocol.saveUserSession(userSession, for: response.did)
            try await keychainProtocol.saveActiveAccountDID(response.did)

            self.sessionDID = response.did
        } catch {
            throw error
        }
    }

    public func authenticate(with handle: String, password: String) async throws {
        var response: ComAtprotoLexicon.Server.CreateSessionOutput? = nil
        var userCode: String? = nil
        let maxTwoFactorAuthenticationAttempts = 3
        var twoFactorAuthenticationAttempts = 0

        guard let _pdsURL = URL(string: pdsURL) else {
            throw ATRequestPrepareError.emptyPDSURL
        }

        while response == nil {
            do {
                response = try await ATProtoKit(
                    apiClientConfiguration: .init(urlSessionConfiguration: configuration),
                    pdsURL: self.pdsURL,
                    canUseBlueskyRecords: false
                ).createSession(
                    with: handle,
                    and: password,
                    authenticationFactorToken: userCode
                )
            } catch let error as ATAPIError {
                switch error {
                case .badRequest(error: let responseError):
                    if responseError.error == "AuthFactorTokenRequired" {
                        twoFactorAuthenticationAttempts += 1
                        if twoFactorAuthenticationAttempts > maxTwoFactorAuthenticationAttempts {
                            throw ATAPIError.badRequest(error: APIClientService.ATHTTPResponseError(
                                error: "TooManyTwoFactorAuthenticationAttempts",
                                message: "Too many invalid two-factor authentication codes. Please try again later."
                            ))
                        }
                        
                        userCode = await waitForUserCode()
                        continue
                    } else {
                        throw error
                    }
                case .unauthorized(error: let responseError, wwwAuthenticate: _):
                    if responseError.error == "AuthFactorTokenRequired" {
                        twoFactorAuthenticationAttempts += 1
                        if twoFactorAuthenticationAttempts > maxTwoFactorAuthenticationAttempts {
                            throw ATAPIError.badRequest(error: APIClientService.ATHTTPResponseError(
                                error: "TooManyTwoFactorAuthenticationAttempts",
                                message: "Too many invalid two-factor authentication codes. Please try again later."
                            ))
                        }
                        
                        userCode = await waitForUserCode()
                        continue
                    } else {
                        throw error
                    }
                default:
                    throw error
                }
            } catch {
                throw error
            }
        }

        do {
            guard let response = response else {
                throw DIDDocument.DIDDocumentError.emptyArray
            }

            let convertedDIDDocument = self.convertDIDDocument(response.didDocument)

            var status: UserAccountStatus? = nil

            switch response.status {
                case .suspended:
                    status = .suspended
                case .takedown:
                    status = .takedown
                case .deactivated:
                    status = .deactivated
                default:
                    status = nil
            }

            let serviceEndpoint = try convertedDIDDocument?.checkServiceForATProto().serviceEndpoint ?? _pdsURL

            let userSession = UserSession(
                handle: response.handle,
                sessionDID: response.did,
                email: response.email,
                isEmailConfirmed: response.isEmailConfirmed,
                isEmailAuthenticationFactorEnabled: response.isEmailAuthenticatedFactor,
                didDocument: nil, // Do not save large data to keychain
                isActive: response.isActive,
                status: status,
                serviceEndpoint: serviceEndpoint,
                pdsURL: self.pdsURL
            )

            try await keychainProtocol.saveAccessToken(response.accessToken, for: response.did)
            try await keychainProtocol.saveRefreshToken(response.refreshToken, for: response.did)
            try await keychainProtocol.savePassword(password, for: response.did)

            try await keychainProtocol.saveUserSession(userSession, for: response.did)
            try await keychainProtocol.saveActiveAccountDID(response.did)

            self.sessionDID = response.did
        } catch {
            throw error
        }
    }

    public func getSession() async throws {
        let accessToken: String

        guard let _pdsURL = URL(string: pdsURL) else {
            throw ATRequestPrepareError.emptyPDSURL
        }

        do {
            guard let sessionDID = sessionDID else {
                throw ATProtocolConfigurationError.noSessionToken(message: "The session DID doesn't exist.")
            }
            accessToken = try await keychainProtocol.retrieveAccessToken(for: sessionDID)
        } catch {
            throw ATProtocolConfigurationError.noSessionToken(message: "The access token doesn't exist.")
        }

        do {
            if try SessionToken(sessionToken: accessToken).payload.expiresAt.addingTimeInterval(30) <= Date() {
                try await self.refreshSession()
            }
        } catch {
            throw error
        }

        do {
            let response = try await ATProtoKit(
                apiClientConfiguration: .init(urlSessionConfiguration: configuration),
                pdsURL: self.pdsURL,
                canUseBlueskyRecords: false
            ).getSession(by: accessToken)

            let convertedDIDDocument = self.convertDIDDocument(response.didDocument)
            let didDocument = convertedDIDDocument

            let atService = try didDocument?.checkServiceForATProto()
            let serviceEndpoint = atService?.serviceEndpoint

            var status: UserAccountStatus? = nil

            switch response.status {
                case .suspended:
                    status = .suspended
                case .takedown:
                    status = .takedown
                case .deactivated:
                    status = .deactivated
                default:
                    status = nil
            }

            let updatedUserSession = UserSession(
                handle: response.handle,
                sessionDID: response.did,
                email: response.email,
                isEmailConfirmed: response.isEmailConfirmed,
                isEmailAuthenticationFactorEnabled: response.isEmailAuthenticationFactor,
                didDocument: nil, // Do not save large data to keychain
                isActive: response.isActive,
                status: status,
                serviceEndpoint: serviceEndpoint ?? _pdsURL,
                pdsURL: self.pdsURL
            )

            try await keychainProtocol.saveUserSession(updatedUserSession, for: response.did)

            self.sessionDID = response.did
        } catch {
            throw error
        }
    }

    public func waitForUserCode() async -> String {
        var iterator = codeStream.makeAsyncIterator()
        return await iterator.next() ?? ""
    }

    public func receiveCodeFromUser(_ input: String) {
        codeContinuation.yield(input)
    }

    /// Refreshes the user's session, deduplicating concurrent calls.
    ///
    /// If a refresh is already in flight when this method is called, the caller suspends
    /// and awaits the result of the existing `Task` instead of starting a new network
    /// request. This guarantees that only one refresh round-trip occurs at a time,
    /// regardless of how many callers invoke `refreshSession()` simultaneously.
    ///
    /// - Throws: An ``ATProtoError``-conforming error type, depending on the issue. Go to
    /// ``ATAPIError`` and ``ATRequestPrepareError`` for more details.
    public func refreshSession() async throws {
        let task: Task<Void, Error> = refreshLock.withLock {
            if let existingTask = _refreshTask {
                return existingTask
            }

            let newTask = Task<Void, Error> { [weak self] in
                guard let self else { return }
                defer {
                    self.refreshLock.withLock {
                        self._refreshTask = nil
                    }
                }
                try await self.performRefreshSession()
            }

            _refreshTask = newTask
            return newTask
        }

        try await task.value
    }

    public func resumeSession() async throws {
        guard let sessionDID = sessionDID else {
            throw ATProtocolConfigurationError.noSessionToken(message: "No active session.")
        }

        _ = try await keychainProtocol.saveActiveAccountDID(sessionDID)
        
        do {
            let accessToken = try await keychainProtocol.retrieveAccessToken(for: sessionDID)
            if try SessionToken(sessionToken: accessToken).payload.expiresAt.addingTimeInterval(30) <= Date() {
                try await refreshSession()
            }
        } catch _ as ApplSecureKeychainError {
            try await refreshSession()
        } catch {
            throw error
        }
    }

    public func deleteSession() async throws {
        guard let sessionDID = sessionDID else {
            throw ATProtocolConfigurationError.noSessionToken(message: "No active session.")
        }

        let refreshToken: String

        do {
            refreshToken = try await keychainProtocol.retrieveRefreshToken(for: sessionDID)
        } catch {
            throw ATProtocolConfigurationError.noSessionToken(message: "The refresh token doesn't exist.")
        }

        do {
            if try SessionToken(sessionToken: refreshToken).payload.expiresAt.addingTimeInterval(30) <= Date() {
                guard let handle = (try? await keychainProtocol.retrieveUserSession(for: sessionDID))?.handle else {
                    throw DIDDocument.DIDDocumentError.emptyArray
                }

                try await self.authenticate(
                    with: handle,
                    password: try await keychainProtocol.retrievePassword(for: sessionDID)
                )
            }
        } catch {
            throw error
        }

        do {
            try await ATProtoKit(
                apiClientConfiguration: .init(urlSessionConfiguration: configuration),
                pdsURL: self.pdsURL,
                canUseBlueskyRecords: false
            ).deleteSession(refreshToken: refreshToken)

            try await keychainProtocol.deleteUserSession(for: sessionDID)
            try await keychainProtocol.deleteAccessToken(for: sessionDID)
            try await keychainProtocol.deleteRefreshToken(for: sessionDID)
            try await keychainProtocol.deletePassword(for: sessionDID)

            let activeDID = try await keychainProtocol.retrieveActiveAccountDID()
            if activeDID == sessionDID {
                try await keychainProtocol.clearActiveAccountDID()
            }

            self.sessionDID = nil
        } catch {
            throw error
        }
    }

    public func ensureValidToken() async throws {
        guard let sessionDID = sessionDID else {
            throw ATProtocolConfigurationError.noSessionToken(message: "No active session.")
        }

        let accessToken = try await keychainProtocol.retrieveAccessToken(for: sessionDID)

        do {
            if try SessionToken(sessionToken: accessToken).payload.expiresAt.addingTimeInterval(30) <= Date() {
                try await self.refreshSession()
            }
        } catch {
            // If the token cannot be parsed, allow the call to proceed; the API layer
            // will surface the proper error if the token is truly invalid.
        }
    }

    // MARK: - Private

    /// Contains the actual work performed during a session refresh.
    ///
    /// This is called by ``refreshSession()`` inside the deduplicated `Task`.
    private func performRefreshSession() async throws {
        guard let sessionDID = sessionDID else {
            throw ATProtocolConfigurationError.noSessionToken(message: "No active session.")
        }

        let refreshToken: String

        guard let _pdsURL = URL(string: pdsURL) else {
            throw ATRequestPrepareError.emptyPDSURL
        }

        do {
            refreshToken = try await keychainProtocol.retrieveRefreshToken(for: sessionDID)
        } catch {
            throw ATProtocolConfigurationError.noSessionToken(message: "The refresh token doesn't exist.")
        }
        
        do {
            if try SessionToken(sessionToken: refreshToken).payload.expiresAt.addingTimeInterval(30) <= Date() {
                guard let handle = (try? await keychainProtocol.retrieveUserSession(for: sessionDID))?.handle else {
                    throw DIDDocument.DIDDocumentError.emptyArray
                }
                
                try await self.authenticate(
                    with: handle,
                    password: try await keychainProtocol.retrievePassword(for: sessionDID)
                )
            }
        } catch {
            throw error
        }
        
        do {
            let response = try await ATProtoKit(
                apiClientConfiguration: .init(urlSessionConfiguration: configuration),
                pdsURL: self.pdsURL,
                canUseBlueskyRecords: false
            ).refreshSession(
                refreshToken: refreshToken
            )
            
            let convertedDIDDocument = self.convertDIDDocument(response.didDocument)
            let didDocument = convertedDIDDocument

            let atService = try didDocument?.checkServiceForATProto()
            let serviceEndpoint = atService?.serviceEndpoint

            var status: UserAccountStatus? = nil

            switch response.status {
            case .suspended:
                status = .suspended
            case .takedown:
                status = .takedown
            case .deactivated:
                status = .deactivated
            default:
                status = nil
            }

            let oldUserSession = try? await keychainProtocol.retrieveUserSession(for: sessionDID)

            let updatedUserSession = UserSession(
                handle: response.handle,
                sessionDID: response.did,
                email: oldUserSession?.email,
                isEmailConfirmed: oldUserSession?.isEmailConfirmed,
                isEmailAuthenticationFactorEnabled: oldUserSession?.isEmailAuthenticationFactorEnabled,
                didDocument: nil, // Do not save large data to keychain
                isActive: response.isActive,
                status: status,
                serviceEndpoint: serviceEndpoint ?? _pdsURL,
                pdsURL: self.pdsURL
            )

            try await keychainProtocol.saveAccessToken(response.accessToken, for: response.did)
            try await keychainProtocol.saveRefreshToken(response.refreshToken, for: response.did)

            try await keychainProtocol.saveUserSession(updatedUserSession, for: response.did)

            self.sessionDID = response.did
        } catch {
            throw error
        }
    }

    /// Converts the DID document from an ``UnknownType`` object to a ``DIDDocument`` object.
    ///
    /// - Parameter didDocument: The DID document as an ``UnknownType`` object. Optional.
    /// Defaults to `nil`.
    /// - Returns: A ``DIDDocument`` object (if there's a value) or `nil` (if not).
    private func convertDIDDocument(_ didDocument: UnknownType? = nil) -> DIDDocument? {
        var decodedDidDocument: DIDDocument? = nil

        do {
            if let didDocument = didDocument,
               let jsonData = try didDocument.toJSON() {
                let decoder = JSONDecoder()
                decodedDidDocument = try decoder.decode(DIDDocument.self, from: jsonData)
            }
        } catch {
            return nil
        }

        return decodedDidDocument
    }
}

// MARK: - ATResponseInterceptor

extension SessionConfigurationImpl: ATResponseInterceptor {

    /// Handles a `401 Unauthorized` response by refreshing the session and rebuilding
    /// the request with a new access token.
    ///
    /// - Parameter request: The original request that received the `401`.
    /// - Returns: A new request with updated `Authorization` header, or `nil` if the
    /// refresh fails.
    public func handleUnauthorizedResponse(for request: URLRequest) async throws -> URLRequest? {
        try await refreshSession()

        guard let sessionDID = sessionDID else {
            throw ATProtocolConfigurationError.noSessionToken(message: "No session DID set.")
        }

        let newAccessToken = try await keychainProtocol.retrieveAccessToken(for: sessionDID)
        var retriedRequest = request
        retriedRequest.setValue("Bearer \(newAccessToken)", forHTTPHeaderField: "Authorization")
        return retriedRequest
    }
}
