//
//  SecureKeychainImpl.swift
//  ATProtoKit
//
//  Created by Đức Anh Trần on 8/4/26.
//

import Foundation

#if os(iOS) || os(macOS) || os(tvOS) || os(visionOS) || os(watchOS)
import Security

/// Manages the keychains asociated with the sessions for the AT Protocol.
public actor SecureKeychainImpl: SecureKeychainProtocol {

    public let identifier: UUID = .init()

    /// The name of the service.
    ///
    /// This corresponds with the `kSecAttrService` parameter of the keychain.
    public let serviceName: String

    /// A shared instance of `SecureKeychainImpl` for multi-account management.
    public static let shared = SecureKeychainImpl()

    /// Initializes an instance of `SecureKeychainImpl`.
    ///
    /// - Parameter serviceName: The name of the service. Defaults to `"ATProtoKit"`.
    public init(serviceName: String = "ATProtoKit") {
        self.serviceName = serviceName
    }

    /// The access token of the user account. Optional.
    ///
    /// This access token is stored in-memory due to how quickly this token expires.
    private var cachedAccessTokens: [String: String] = [:]

    /// Cached refresh tokens keyed by session DID.
    private var cachedRefreshTokens: [String: String] = [:]
    
    /// Cached user sessions keyed by session DID.
    private var cachedUserSessions: [String: UserSession] = [:]

    /// Cached passwords keyed by session DID.
    private var cachedPasswords: [String: String] = [:]
    
    private var cachedActiveAccountDID: String?

    /// Retrieves the user account's access token.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    /// - Returns: The user account's access token.
    ///
    /// - Throws:
    public func retrieveAccessToken(for did: String) async throws -> String {
        if let cachedAccessToken = cachedAccessTokens[did] {
            return cachedAccessToken
        }

        let key = "\(did).accessToken"
        let token = try await readItem(forKey: key)
        cachedAccessTokens[did] = token
        return token
    }

    /// Saves the user account's access token in-memory and to the keychain.
    ///
    /// - Parameters:
    ///   - accessToken: The user account's access token to save.
    ///   - did: The decentralized identifier (DID) of the session.
    ///
    /// - Throws:
    public func saveAccessToken(_ accessToken: String, for did: String) async throws {
        cachedAccessTokens[did] = accessToken
        let key = "\(did).accessToken"
        try await saveOrUpdateItem(accessToken, forKey: key)
    }

    /// Deletes the access token.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    ///
    /// - Note: Please be sure to delete the instance of the `UserSession` and
    /// `SessionConfiguration` if you're deleting the session.
    ///
    /// - Throws:
    public func deleteAccessToken(for did: String) async throws {
        let key = "\(did).accessToken"
        try await deleteItem(forKey: key)
        cachedAccessTokens[did] = nil
    }

    /// Retrieves the user account's refresh token.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    /// - Throws:
    public func retrieveRefreshToken(for did: String) async throws -> String {
        if let cached = cachedRefreshTokens[did] {
            return cached
        }

        let key = "\(did).refreshToken"
        let token = try await readItem(forKey: key)
        cachedRefreshTokens[did] = token
        return token
    }

    /// Saves the user account's refresh token to the keychain.
    ///
    /// - Parameters:
    ///   - refreshToken: The user account's refresh token.
    ///   - did: The decentralized identifier (DID) of the session.
    ///
    /// - Throws: `ApplSecureKeychainError.unhandledStatus` if the operation failed.
    public func saveRefreshToken(_ refreshToken: String, for did: String) async throws {
        let key = "\(did).refreshToken"
        try await saveOrUpdateItem(refreshToken, forKey: key)
        cachedRefreshTokens[did] = refreshToken
    }

    /// Updates the user account's refresh token.
    ///
    /// - Parameters:
    ///   - newRefreshToken: The user account's updated refresh token.
    ///   - did: The decentralized identifier (DID) of the session.
    ///
    /// - Throws:
    public func updateRefreshToken(_ newRefreshToken: String, for did: String) async throws {
        let key = "\(did).refreshToken"
        try await saveOrUpdateItem(newRefreshToken, forKey: key)
        cachedRefreshTokens[did] = newRefreshToken
    }

    /// Deletes the user account's refresh token.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    ///
    /// - Note: Please be sure to delete the instance of the `UserSession` and
    /// `SessionConfiguration` if you're deleting the session.
    ///
    /// - Throws:
    public func deleteRefreshToken(for did: String) async throws {
        let key = "\(did).refreshToken"
        try await deleteItem(forKey: key)
        cachedRefreshTokens[did] = nil
    }

    /// Retrieves the user account's password from the keychain.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    /// - Returns: The user account's password to save.
    ///
    /// - Throws:
    public func retrievePassword(for did: String) async throws -> String {
        if let cached = cachedPasswords[did] {
            return cached
        }

        let key = "\(did).password"
        let password = try await readItem(forKey: key)
        cachedPasswords[did] = password

        return password
    }

    /// Saves the user account's password to the keychain.
    ///
    /// - Parameters:
    ///   - password: The user account's password to save.
    ///   - did: The decentralized identifier (DID) of the session.
    ///
    /// - Throws: `ApplSecureKeychainError.unhandledStatus` if the operation failed.
    public func savePassword(_ password: String, for did: String) async throws {
        let key = "\(did).password"
        try await saveOrUpdateItem(password, forKey: key)
        cachedPasswords[did] = password
    }

    /// Updates the user account's password.
    ///
    /// - Parameters:
    ///   - newPassword: The updated password.
    ///   - did: The decentralized identifier (DID) of the session.
    ///
    /// - Throws: `ApplSecureKeychainError.unhandledStatus` if the operation failed.
    public func updatePassword(_ newPassword: String, for did: String) async throws {
        let key = "\(did).password"
        try await saveOrUpdateItem(newPassword, forKey: key)
        cachedPasswords[did] = newPassword
    }

    /// Deletes the password from the keychain.
    ///
    /// - Parameter did: The decentralized identifier (DID) of the session.
    ///
    /// - Note: Please be sure to delete the instance of the `UserSession` and
    /// `SessionConfiguration` if you're deleting the session.
    ///
    /// - Throws:
    public func deletePassword(for did: String) async throws {
        let key = "\(did).password"
        try await deleteItem(forKey: key)
        cachedPasswords[did] = nil
    }

    // MARK: - User Session

    public func retrieveUserSession(for did: String) async throws -> UserSession {
        if let cachedSession = cachedUserSessions[did] {
            return cachedSession
        }

        let key = "\(did).userSession"
        let jsonData = try await readDataItem(forKey: key)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let session = try decoder.decode(UserSession.self, from: jsonData)
        cachedUserSessions[did] = session
        return session
    }

    public func saveUserSession(_ session: UserSession, for did: String) async throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let jsonData = try encoder.encode(session)
        let key = "\(did).userSession"
        try await saveOrUpdateItem(jsonData, forKey: key)
        cachedUserSessions[did] = session
    }

    public func deleteUserSession(for did: String) async throws {
        let key = "\(did).userSession"
        try await deleteItem(forKey: key)
        cachedUserSessions[did] = nil
    }

    public func listAllStoredUserSessions() async throws -> [UserSession] {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: serviceName,
            kSecReturnAttributes: true,
            kSecMatchLimit: kSecMatchLimitAll
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw ApplSecureKeychainError.unhandledStatus(status: status)
        }

        guard status == errSecSuccess, let items = result as? [[CFString: Any]] else {
            return []
        }

        var sessionList: [UserSession] = []
        var sessionDict: [String: UserSession] = [:]
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        for item in items {
            guard let account = item[kSecAttrAccount] as? String, account.hasSuffix(".userSession") else {
                continue
            }

            let dataQuery: [CFString: Any] = [
                kSecClass: kSecClassGenericPassword,
                kSecAttrAccount: account,
                kSecAttrService: serviceName,
                kSecReturnData: true,
                kSecMatchLimit: kSecMatchLimitOne
            ]

            var dataResult: AnyObject?
            let dataStatus = SecItemCopyMatching(dataQuery as CFDictionary, &dataResult)

            guard dataStatus == errSecSuccess, let jsonData = dataResult as? Data else {
                continue
            }

            if let session = try? decoder.decode(UserSession.self, from: jsonData) {
                sessionList.append(session)
                sessionDict[account] = session
            }
        }

        cachedUserSessions = sessionDict
        return sessionList
    }

    // MARK: - Active Account

    public func saveActiveAccountDID(_ sessionDID: String) async throws {
        try await saveOrUpdateItem(sessionDID, forKey: Self.activeAccountDIDKey)
        cachedActiveAccountDID = sessionDID
    }

    public func retrieveActiveAccountDID() async throws -> String? {
        if let cachedActiveAccountDID {
            return cachedActiveAccountDID
        }
        
        do {
            return try await readItem(forKey: Self.activeAccountDIDKey)
        } catch ApplSecureKeychainError.itemNotFound {
            return nil
        }
    }

    public func clearActiveAccountDID() async throws {
        try await deleteItem(forKey: Self.activeAccountDIDKey)
        cachedActiveAccountDID = nil
    }

    // MARK: - Helpers

    /// The key for storing the active account DID.
    private static let activeAccountDIDKey = "ATProtoKit.currentActiveAccount"

    /// Saves or updates a keychain item.
    ///
    /// - Parameters:
    ///   - value: The keychain value.
    ///   - key: The keychain key.
    ///
    /// - Throws: `ApplSecureKeychainError.unhandledStatus` if the operation failed.
    public func saveOrUpdateItem(_ value: String, forKey key: String) async throws {
        try await saveOrUpdate(textValue: value, dataValue: nil, key: key)
    }
    
    public func saveOrUpdateItem(_ value: Data, forKey key: String) async throws {
        try await saveOrUpdate(textValue: nil, dataValue: value, key: key)
    }
    
    private func saveOrUpdate(textValue: String?, dataValue: Data?, key: String) async throws {
        let data: Data
        if let textValue {
            data = Data(textValue.utf8)
        } else if let dataValue {
            data = dataValue
        } else {
            data = Data()
        }

        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrAccount: key,
            kSecAttrService: serviceName,
        ]

        let updateAttributes: [CFString: Any] = [
            kSecValueData: data
        ]

        let status = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)

        switch status {
            case errSecSuccess:
                return
            case errSecItemNotFound:
                var newItem = query
                newItem[kSecValueData] = data
                let addStatus = SecItemAdd(newItem as CFDictionary, nil)
                guard addStatus == errSecSuccess else {
                    throw ApplSecureKeychainError.unhandledStatus(status: addStatus)
                }
            default:
                throw ApplSecureKeychainError.unhandledStatus(status: status)
        }
    }

    /// Reads the value of the keychain item.
    ///
    /// - Parameter key: The key of the keychain value to read.
    /// - Returns: The keychain value.
    ///
    /// - Throws: An error if the item wasn't found, the data was invalid, or if there was an
    /// unhandled operation.
    public func readItem(forKey key: String) async throws -> String {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrAccount: key,
            kSecAttrService: serviceName,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne
        ]

        var item: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &item)

        guard status != errSecItemNotFound else {
            throw ApplSecureKeychainError.itemNotFound(key: key)
        }

        guard status == errSecSuccess else {
            throw ApplSecureKeychainError.unhandledStatus(status: status)
        }

        guard let data = item as? Data, let result = String(data: data, encoding: .utf8) else {
            throw ApplSecureKeychainError.invalidData
        }

        return result
    }
    
    private func readDataItem(forKey key: String) async throws -> Data {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrAccount: key,
            kSecAttrService: serviceName,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne
        ]

        var item: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &item)

        guard status != errSecItemNotFound else {
            throw ApplSecureKeychainError.itemNotFound(key: key)
        }

        guard status == errSecSuccess else {
            throw ApplSecureKeychainError.unhandledStatus(status: status)
        }

        guard let data = item as? Data else {
            throw ApplSecureKeychainError.invalidData
        }

        return data
    }

    /// Deletes the item from the keychain.
    ///
    /// - Parameter key: The key of the keychain item to delete.
    ///
    /// - Throws: `ApplSecureKeychainError.unhandledStatus` if there was an unhandled operation.
    public func deleteItem(forKey key: String) async throws {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrAccount: key,
            kSecAttrService: serviceName
        ]

        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw ApplSecureKeychainError.unhandledStatus(status: status)
        }
    }
}
#endif
