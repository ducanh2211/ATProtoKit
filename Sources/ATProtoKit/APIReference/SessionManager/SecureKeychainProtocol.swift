//
//  SecureKeychainProtocol.swift
//  ATProtoKit
//
//  Created by Christopher Jr Riley on 2025-04-06.
//


import Foundation

/// A protocol for managing the keychain in an AT Protcol account.
///
/// ATProtoKit contains a `struct` that can be used for managing tokens on iOS, iPadOS,
/// tvOS, visionOS, and watchOS. You can choose to use that, or use your own implementation.
/// Linux and Windows users will need to implement their own `class` or `struct` to manage
/// the tokens.
///
/// This, coupled with `UserSessionRegistry`, is the best way to manage authentication in the
/// AT Protocol.
public protocol SecureKeychainProtocol: Sendable {

    /// A unique identifier for linking the instance of `UserSession` to the credentials.
    var identifier: UUID { get }

    /// Retrieves the access token of the account.
    ///
    /// When implementing this method, please be sure to save the access token in-memory.
    /// This is because the access token expires much more often than the refresh token. You can
    /// achieve this by simply creating a `private` property for the access token, then connecting
    /// the property to the method.
    ///
    /// ```swift
    /// var accessToken: String?
    ///
    /// func retrieveAccessToken(for did: String) -> String? {
    ///     return self.accessToken
    /// }
    /// ```
    ///
    /// - Returns: The access token of the account.
    ///
    /// - Throws: An error if the access token doesn't exist.
    func retrieveAccessToken(for did: String) async throws -> String

    /// Saves the access token of the account.
    ///
    /// When implementing this method, please be sure to save the access token in-memory.
    /// This is because the access token expires much more often than the refresh token. You can
    /// achieve this by simply creating a `private` property for the access token, then connecting
    /// the property to the method.
    ///
    /// ```swift
    /// var accessToken: String?
    ///
    /// func saveAccessToken(_ accessToken: String, for did: String) throws {
    ///     self.accessToken = accessToken
    /// }
    ///```
    ///
    /// - Parameter accessToken: The token used to authenticate to the service.
    /// - Parameter did: The decentralized identifier (DID) of the session.
    func saveAccessToken(_ accessToken: String, for did: String) async throws

    /// Deletes the access token of the account.
    ///
    /// When implementing this method, please be sure to save the access token in-memory.
    /// This is because the access token expires much more often than the refresh token. You can
    /// achieve this by simply creating a `private` property for the access token, then connecting
    /// the property to the method.
    ///
    /// ```swift
    /// var accessToken: String?
    ///
    /// func deleteAccessToken(for did: String) throws {
    ///     self.accessToken = nil
    /// }
    ///```
    /// - Parameter did: The decentralized identifier (DID) of the session.
    func deleteAccessToken(for did: String) async throws

    /// Saves the password of the account to the keychain.
    ///
    /// This can be either the user's real password or the App Password.
    ///
    /// - Parameters:
    ///   - password: The password of the account.
    ///   - did: The decentralized identifier (DID) of the session.
    func savePassword(_ password: String, for did: String) async throws

    /// Retrieves the password of the account from the keychain.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    /// - Returns: The password itself.
    ///
    /// - Throws: An error if the password doesn't exist.
    func retrievePassword(for did: String) async throws -> String

    /// Updates the password of the account into the keychain.
    ///
    /// - Parameters:
    ///   - newPassword: The new account password.
    ///   - did: The decentralized identifier (DID) of the session.
    func updatePassword(_ newPassword: String, for did: String) async throws

    /// Deletes the password of the account from the keychain.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    func deletePassword(for did: String) async throws

    /// Saves the refresh token of the account to the keychain.
    ///
    /// - Parameters:
    ///   - refreshToken: The refresh token of the account.
    ///   - did: The decentralized identifier (DID) of the session.
    func saveRefreshToken(_ refreshToken: String, for did: String) async throws

    /// Retrieves the refresh token of the account to the keychain.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    /// - Returns: The refresh token of the account.
    ///
    /// - Throws: An error if the refresh token doesn't exist.
    func retrieveRefreshToken(for did: String) async throws -> String

    /// Updates the refresh token of the account to the keychain.
    ///
    /// - Parameters:
    ///   - newRefreshToken: The new refresh token.
    ///   - did: The decentralized identifier (DID) of the session.
    func updateRefreshToken(_ newRefreshToken: String, for did: String) async throws

    /// Deletes the refresh token of the account to the keychain.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    func deleteRefreshToken(for did: String) async throws

    // MARK: - Active Account

    /// Saves the decentralized identifier (DID) of the currently active account.
    ///
    /// This allows the library to automatically resume the most recently used session
    /// on app launch.
    ///
    /// - Parameter did: The DID of the active account.
    func saveActiveAccountDID(_ did: String) async throws

    /// Retrieves the decentralized identifier (DID) of the currently active account.
    ///
    /// - Returns: The DID of the active account, or `nil` if no account is set as active.
    func retrieveActiveAccountDID() async throws -> String?

    /// Clears the currently active account.
    func clearActiveAccountDID() async throws

    // MARK: - User Session

    /// Retrieves the user session for a specific account.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    /// - Returns: The ``UserSession`` if it exists.
    ///
    /// - Throws: An error if the session doesn't exist.
    func retrieveUserSession(for did: String) async throws -> UserSession
    
    /// Saves the user session for a specific account.
    ///
    /// - Parameters:
    ///   - session: The ``UserSession`` to persist.
    ///   - did: The decentralized identifier (DID) of the session.
    func saveUserSession(_ session: UserSession, for did: String) async throws

    /// Deletes the user session for a specific account.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    func deleteUserSession(for did: String) async throws

    /// Lists all stored user session entries.
    ///
    /// - Parameter serviceName: The keychain service name to query. Defaults to `"ATProtoKit"`.
    /// - Returns: An array of ``UserSession`` for all persisted accounts.
    func listAllStoredUserSessions() async throws -> [UserSession]
}
