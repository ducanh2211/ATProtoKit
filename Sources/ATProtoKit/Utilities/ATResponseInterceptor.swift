//
//  ATResponseInterceptor.swift
//
//
//  Created by Christopher Jr Riley on 2026-04-02.
//

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// A protocol that allows intercepting HTTP responses for custom handling.
///
/// Conforming types can react to specific HTTP status codes — such as `401 Unauthorized` —
/// and optionally return a modified request to retry the original call.
///
/// Use this protocol to implement automatic token refresh, custom error logging,
/// or other cross-cutting concerns without coupling the HTTP client to a specific
/// session management strategy.
///
/// - SeeAlso: ``ATProtocolConfiguration`` for the default conformance that handles
/// token refresh on `401` responses.
public protocol ATResponseInterceptor: Sendable {

    /// Called when a request receives an HTTP `401 Unauthorized` response.
    ///
    /// Implementations should attempt to refresh the session credentials and return
    /// a new `URLRequest` with the updated authorization header. Returning `nil`
    /// signals that the interceptor cannot (or chose not to) handle the failure,
    /// causing the original `401` error to propagate to the caller.
    ///
    /// - Parameter request: The original `URLRequest` that received the `401`.
    /// - Returns: A new `URLRequest` with refreshed credentials, or `nil` to let
    /// the original error propagate.
    /// - Throws: Any error encountered during the refresh process.
    func handleUnauthorizedResponse(for request: URLRequest) async throws -> URLRequest?
}
