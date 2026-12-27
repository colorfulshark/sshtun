import Foundation
import Security

public enum KeychainError: Error, LocalizedError, Sendable {
    case unexpectedStatus(OSStatus, String)
    case invalidUtf8

    public var errorDescription: String? {
        switch self {
        case .unexpectedStatus(let status, let op):
            if let cfMsg = SecCopyErrorMessageString(status, nil) as String? {
                return "macOS Keychain \(op) failed (\(status)): \(cfMsg)"
            }
            return "macOS Keychain \(op) failed with OSStatus \(status)"
        case .invalidUtf8:
            return "Stored macOS Keychain secret is not valid UTF-8"
        }
    }
}

/// Native macOS Keychain storage (`Security.framework`).
/// Shares exact `kSecAttrService` (`io.github.sshtun.SSHTun`), account prefix (`SSHTun:<key>`),
/// and `keyring://<key>` TOML references with Rust `crates/sshtun-core/src/credentials.rs`.
public final class KeychainService: Sendable {
    public static let keyringPrefix = "keyring://"
    public static let accountPrefix = "SSHTun:"
    public static let defaultServiceName = "io.github.sshtun.SSHTun"

    public let serviceName: String
    private let companionDaemonPath: String?

    public init(
        serviceName: String = KeychainService.defaultServiceName,
        companionDaemonPath: String? = nil
    ) {
        self.serviceName = serviceName
        self.companionDaemonPath = companionDaemonPath
    }

    public static func hostPasswordKey(hostId: String) -> String {
        "host/\(hostId)/password"
    }

    public static func hostPassphraseKey(hostId: String) -> String {
        "host/\(hostId)/passphrase"
    }

    public static func tunnelSocksPasswordKey(tunnelId: String) -> String {
        "tunnel/\(tunnelId)/socks5_password"
    }

    public static func toKeyringReference(_ logicalKey: String) -> String {
        logicalKey.hasPrefix(keyringPrefix) ? logicalKey : keyringPrefix + logicalKey
    }

    public static func isKeyringReference(_ value: String?) -> Bool {
        guard let value, !value.isEmpty else { return false }
        return value.hasPrefix(keyringPrefix)
    }

    public static func toAccountName(_ logicalKeyOrRef: String) -> String {
        let stripped = logicalKeyOrRef.hasPrefix(keyringPrefix)
            ? String(logicalKeyOrRef.dropFirst(keyringPrefix.count))
            : logicalKeyOrRef
        return accountPrefix + stripped
    }

    /// Store or overwrite a UTF-8 secret in macOS Keychain.
    public func setSecret(key logicalKeyOrRef: String, secret: String) throws {
        let account = Self.toAccountName(logicalKeyOrRef)
        let data = Data(secret.utf8)

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
            kSecAttrLabel as String: "SSHTun Credential (\(account))",
            kSecValueData as String: data,
        ]

        let status = SecItemAdd(addQuery as CFDictionary, nil)
        if status == errSecSuccess {
            return
        }

        if status == errSecDuplicateItem {
            let matchQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: serviceName,
                kSecAttrAccount as String: account,
            ]
            let updateAttrs: [String: Any] = [
                kSecValueData as String: data,
            ]
            let updStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttrs as CFDictionary)
            guard updStatus == errSecSuccess else {
                throw KeychainError.unexpectedStatus(updStatus, "SecItemUpdate(\(account))")
            }
            return
        }

        throw KeychainError.unexpectedStatus(status, "SecItemAdd(\(account))")
    }

    /// Retrieve a UTF-8 secret from macOS Keychain, or `nil` if not found.
    public func getSecret(key logicalKeyOrRef: String) throws -> String? {
        let account = Self.toAccountName(logicalKeyOrRef)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status, "SecItemCopyMatching(\(account))")
        }
        guard let data = item as? Data else {
            return ""
        }
        guard let decoded = String(data: data, encoding: .utf8) else {
            throw KeychainError.invalidUtf8
        }
        return decoded
    }

    /// Delete a stored secret from macOS Keychain. Returns `true` if an item was removed.
    @discardableResult
    public func deleteSecret(key logicalKeyOrRef: String) throws -> Bool {
        let account = Self.toAccountName(logicalKeyOrRef)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
        ]

        let status = SecItemDelete(query as CFDictionary)
        if status == errSecItemNotFound {
            return false
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status, "SecItemDelete(\(account))")
        }
        return true
    }

    /// List all SSHTun-managed account keys under this Keychain service.
    public func listManagedAccounts() throws -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status, "SecItemCopyMatching(list)")
        }

        let items = (result as? [[String: Any]]) ?? []
        return items
            .compactMap { $0[kSecAttrAccount as String] as? String }
            .filter { $0.hasPrefix(Self.accountPrefix) }
            .sorted()
    }
}
