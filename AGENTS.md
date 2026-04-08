# AGENTS.md — Guide for Coding Agents

## Project Overview

ATProtoKit is a cross-platform Swift library providing client access to the AT Protocol (Bluesky).
It targets iOS 14+, macOS 13+, tvOS 14+, visionOS 1+, watchOS 9+, Linux, Windows, and Android.
Sole dependency manager: **Swift Package Manager (SPM)**. No Xcode project file.

## Build / Lint / Test Commands

```bash
swift build                  # Build the package
swift build -v               # Build with verbose output
swift test                   # Run all tests
swift test --filter ATProtoKitTests/testExample  # Single test (when target is active)
```

**Note:** The test target is **commented out** in `Package.swift` (lines 43–45).
Uncomment the `.testTarget(name: "ATProtoKitTests", ...)` entry first.
Tests use **XCTest**. The only test file is `Tests/ATProtoKitTests/ATProtoKitTests.swift`.

```bash
make docc                    # Generate docs to ./docs/
make docc-preview            # Preview DocC docs locally
```

**No linter configured.** Plans to adopt `swiftformat` exist but it is not yet set up.

## Code Style

### General Rules (from API_GUIDELINES.md)

- **Max line length:** ~170 chars for code (soft), 100 chars for docs (strict).
- **Language:** American English only.
- **Access modifiers:** Always explicit — use `public`, `internal`, `private`, or `fileprivate`.
- **NO force-unwrapping.** Always use `if let` or `guard` instead.
- **No abbreviated words** in identifiers. Expand lexicon terms: `getRepository()` not `getRepo()`.
  Standard abbreviations (URL, PDS, CID, DID) are acceptable.

### Imports

```swift
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
```
Always add `#if canImport(FoundationNetworking)` guards for Linux.

### File Naming

- PascalCase, no word separators.
- Lexicon model files: named after the NSID, e.g., `AppBskyActorDefs.swift`.
- Lexicon method files: PascalCase of the method name; admin methods get an `-AsAdmin` suffix.
- Folder structure: PascalCase everywhere except `Models/Lexicons/` where TLD/hostname are lowercased.

### Lexicon Model Conventions

- Models are `struct`s. Unions use `enum`.
- Conform to `Codable` (or `Encodable`/`Decodable` as appropriate).
- Suffixes: `-Record`, `-Definition`, `-RequestBody`, `-Output`.
- Date properties: use `@DateFormatting` (non-optional) or `@DateFormattingOptional` (optional) property wrappers.
- Model property order: typealiases, public props, private props, internal props, initializers, methods, enums.

### Lexicon Organization

Each lexicon model lives inside a two-level nesting:
1. A top-level `struct` in `Lexicons.swift` named `<TLD><Domain>Lexicon` (e.g., `AppBskyLexicon`).
2. A subdomain `struct` inside that (e.g., `Actor`), then the specific model in an `extension` of that subdomain struct.

### Method Conventions

- Auth methods: start with `guard let session = ...` to check for a session.
- Query items built as `[(String, String)]` arrays.
- Limit parameters clamped with `max(min, max(...))`.
- All async code uses Swift Concurrency (`async`/`await`, `Sendable`).

### Documentation

- Use `///` triple-slash comments only (never `/** */`).
- Doc line length max: 100 chars (strict).
- Required doc block for models:
  ```swift
  /// One-line summary.
  ///
  /// - Note: According to the AT Protocol specifications: "..."
  ///
  /// - SeeAlso: This is based on the [`app.bsky.feed.post`][github] lexicon.
  ///
  /// [github]: https://github.com/bluesky-social/atproto/blob/main/lexicons/app/bsky/feed/post.json
  ```
- Supported doc keywords: `Bug`, `Important`, `Note`, `Parameter(s)`, `Returns`, `SeeAlso`, `Throws`, `Warning`.
- When referring to protocol terms, spell them out: decentralized identifier (DID), content identifier (CID),
  Namespaced Identifier (NSID), Personal Data Server (PDS).

## Project Structure

```
Sources/ATProtoKit/
  ATProtoKit.swift              — Core protocols and classes
  APIReference/                 — All API method implementations
    SessionManager/             — Auth, sessions, keychain
    ComAtprotoAPI/              — com.atproto.* methods
    AppBskyAPI/                 — app.bsky.* methods
    ChatBskyAPI/                — chat.bsky.* methods
    AdminAndModeratorAPI/       — tools.ozone.* methods
    ATProtoBlueskyAPI/          — Bluesky convenience APIs
  Models/
    Common/                     — Shared models (UserSession, etc.)
    Lexicons/                   — All lexicon type definitions
  Errors/
    ATProtoError.swift          — Error types
  Utilities/
    APIClientService.swift      — HTTP client (XRPC layer)
    ATProtoIdentifiers/         — DID, NSID, Handle, AT-URI managers
    Extensions/                 — Date formatting, encoding helpers
    Logging/                    — ConsoleDebugger, Logging setup
  Implementation/               - Custom implementation for protocol
```

## Dependencies

- `swift-docc-plugin` (>=1.4.0) — DocC generation
- `swift-log` (>=1.6.0) — Apple Logging framework

Swift settings on all targets:
`.enableExperimentalFeature("StrictConcurrency")`, `.enableUpcomingFeature("DisableOutwardActorInference")`,
`.enableUpcomingFeature("GlobalActorIsolatedTypesUsability")`, `.enableUpcomingFeature("InferSendableFromCaptures")`.

## PR Conventions

- Prefix PR titles: `[Feature]`, `[Enhancement]`, `[Documentation]`, `[Bug Fix]`.
- Target `develop` for features/enhancements, `main` for bug fixes.
- Commits should be small and focused.

## Key References

- `API_GUIDELINES.md` — Full 453-line style guide (authoritative source).
- `CONTRIBUTING.md` — Contribution workflow and PR rules.
- Swift API Design Guidelines: https://www.swift.org/documentation/api-design-guidelines/
