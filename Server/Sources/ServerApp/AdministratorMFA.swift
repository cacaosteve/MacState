import Crypto
import Fluent
import Foundation
import SQLKit
import Vapor

struct AddAdministratorMFAPersistence: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrators ADD COLUMN IF NOT EXISTS mfa_secret_ciphertext BYTEA").run()
        try await sql.raw("ALTER TABLE administrators ADD COLUMN IF NOT EXISTS mfa_pending_secret_ciphertext BYTEA").run()
        try await sql.raw("ALTER TABLE administrators ADD COLUMN IF NOT EXISTS mfa_enabled_at TIMESTAMPTZ").run()
        try await sql.raw("ALTER TABLE administrators ADD COLUMN IF NOT EXISTS mfa_last_counter BIGINT").run()
        try await sql.raw("""
            DO $$ BEGIN
              ALTER TABLE administrators ADD CONSTRAINT administrators_mfa_state_valid
              CHECK ((mfa_secret_ciphertext IS NULL) = (mfa_enabled_at IS NULL)
                AND (mfa_pending_secret_ciphertext IS NULL OR mfa_enabled_at IS NULL)
                AND (mfa_last_counter IS NULL OR mfa_last_counter >= 0));
            EXCEPTION WHEN duplicate_object THEN NULL;
            END $$
            """).run()
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS administrator_login_challenges (
              token_hash TEXT PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
              admin_id UUID NOT NULL REFERENCES administrators(id) ON DELETE CASCADE,
              expires_at TIMESTAMPTZ NOT NULL,
              attempt_count SMALLINT NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 5),
              csrf_hash TEXT NOT NULL CHECK (csrf_hash ~ '^[0-9a-f]{64}$')
            )
            """).run()
        try await sql.raw("CREATE INDEX IF NOT EXISTS administrator_login_challenges_expiry_idx ON administrator_login_challenges (expires_at)").run()
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS administrator_mfa_recovery_codes (
              admin_id UUID NOT NULL REFERENCES administrators(id) ON DELETE CASCADE,
              code_hash TEXT NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
              created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
              consumed_at TIMESTAMPTZ,
              PRIMARY KEY (admin_id, code_hash)
            )
            """).run()
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS administrator_mfa_key_state (
              singleton SMALLINT PRIMARY KEY CHECK (singleton = 1),
              key_verifier TEXT NOT NULL CHECK (key_verifier ~ '^[0-9a-f]{64}$'),
              initialized_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """).run()
    }

    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE IF EXISTS administrator_mfa_key_state").run()
        try await sql.raw("DROP TABLE IF EXISTS administrator_mfa_recovery_codes").run()
        try await sql.raw("DROP TABLE IF EXISTS administrator_login_challenges").run()
        try await sql.raw("ALTER TABLE administrators DROP CONSTRAINT IF EXISTS administrators_mfa_state_valid").run()
        try await sql.raw("ALTER TABLE administrators DROP COLUMN IF EXISTS mfa_last_counter").run()
        try await sql.raw("ALTER TABLE administrators DROP COLUMN IF EXISTS mfa_enabled_at").run()
        try await sql.raw("ALTER TABLE administrators DROP COLUMN IF EXISTS mfa_pending_secret_ciphertext").run()
        try await sql.raw("ALTER TABLE administrators DROP COLUMN IF EXISTS mfa_secret_ciphertext").run()
    }
}

struct AddAdministratorMFAChallengeCSRF: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        // Challenges from the schema-only release cannot be completed. Remove
        // them before adding a required per-challenge CSRF verifier.
        try await sql.raw("DELETE FROM administrator_login_challenges").run()
        try await sql.raw("ALTER TABLE administrator_login_challenges ADD COLUMN IF NOT EXISTS csrf_hash TEXT").run()
        try await sql.raw("ALTER TABLE administrator_login_challenges ALTER COLUMN csrf_hash SET NOT NULL").run()
        try await sql.raw("ALTER TABLE administrator_login_challenges DROP CONSTRAINT IF EXISTS administrator_login_challenges_csrf_hash_check").run()
        try await sql.raw("ALTER TABLE administrator_login_challenges ADD CONSTRAINT administrator_login_challenges_csrf_hash_check CHECK (csrf_hash ~ '^[0-9a-f]{64}$')").run()
    }

    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrator_login_challenges DROP CONSTRAINT IF EXISTS administrator_login_challenges_csrf_hash_check").run()
        try await sql.raw("ALTER TABLE administrator_login_challenges DROP COLUMN IF EXISTS csrf_hash").run()
    }
}

enum MFABase32 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    static func encode(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        var output = String()
        var buffer: UInt64 = 0
        var bitCount = 0
        for byte in data {
            buffer = (buffer << 8) | UInt64(byte)
            bitCount += 8
            while bitCount >= 5 {
                bitCount -= 5
                output.append(alphabet[Int((buffer >> UInt64(bitCount)) & 31)])
            }
        }
        if bitCount > 0 { output.append(alphabet[Int((buffer << UInt64(5 - bitCount)) & 31)]) }
        while output.utf8.count % 8 != 0 { output.append("=") }
        return output
    }

    static func decode(_ value: String) throws -> Data {
        guard value.utf8.allSatisfy({ $0 < 128 }) else { throw Abort(.badRequest) }
        let bytes = Array(value.utf8)
        let dataCount = bytes.prefix { $0 != 61 }.count
        let paddingCount = bytes.count - dataCount
        guard bytes[dataCount...].allSatisfy({ $0 == 61 }) else { throw Abort(.badRequest) }
        let expectedPadding: Int
        switch dataCount % 8 {
        case 0: expectedPadding = 0
        case 2: expectedPadding = 6
        case 4: expectedPadding = 4
        case 5: expectedPadding = 3
        case 7: expectedPadding = 1
        default: throw Abort(.badRequest)
        }
        guard paddingCount == 0 || (paddingCount == expectedPadding && bytes.count % 8 == 0) else {
            throw Abort(.badRequest)
        }
        var result = Data()
        var buffer: UInt64 = 0
        var bitCount = 0
        for byte in bytes.prefix(dataCount) {
            let value: UInt8
            switch byte {
            case 65...90: value = byte - 65
            case 50...55: value = byte - 50 + 26
            default: throw Abort(.badRequest)
            }
            buffer = (buffer << 5) | UInt64(value)
            bitCount += 5
            if bitCount >= 8 {
                bitCount -= 8
                result.append(UInt8((buffer >> UInt64(bitCount)) & 255))
            }
        }
        if bitCount > 0, buffer & ((UInt64(1) << UInt64(bitCount)) - 1) != 0 {
            throw Abort(.badRequest)
        }
        return result
    }
}

enum MFATOTP {
    static let period: Int64 = 30
    static let digits = 6
    static let minimumSecretLength = 16

    static func randomSecret() -> Data {
        Data((0..<20).map { _ in UInt8.random(in: .min ... .max) })
    }

    static func code(secret: Data, at date: Date) -> String {
        guard secret.count >= minimumSecretLength else { return "" }
        let timestamp = date.timeIntervalSince1970
        guard timestamp.isFinite, timestamp >= 0 else { return "" }
        let counter = UInt64(timestamp / Double(period))
        var bigEndian = counter.bigEndian
        let message = withUnsafeBytes(of: &bigEndian) { Data($0) }
        let key = SymmetricKey(data: secret)
        let digest = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        let offset = Int(digest[digest.count - 1] & 0x0f)
        let binary = (UInt32(digest[offset] & 0x7f) << 24)
            | (UInt32(digest[offset + 1]) << 16)
            | (UInt32(digest[offset + 2]) << 8)
            | UInt32(digest[offset + 3])
        return String(format: "%06u", binary % 1_000_000)
    }

    static func verify(_ candidate: String, secret: Data, at date: Date) -> Bool {
        matchingCounter(candidate, secret: secret, at: date) != nil
    }

    static func matchingCounter(_ candidate: String, secret: Data, at date: Date,
                                after lastAcceptedCounter: Int64? = nil) -> Int64? {
        let timestamp = date.timeIntervalSince1970
        guard candidate.utf8.count == digits, candidate.utf8.allSatisfy({ (48...57).contains($0) }),
              secret.count >= minimumSecretLength, timestamp.isFinite, timestamp >= 0,
              timestamp / Double(period) <= Double(Int64.max - 1) else { return nil }
        let current = Int64(timestamp / Double(period))
        let counters = [current - 1, current, current + 1].filter { $0 >= 0 && ($0 > (lastAcceptedCounter ?? -1)) }
        var match: Int64?
        for counter in counters {
            let expected = code(secret: secret, at: Date(timeIntervalSince1970: Double(counter * period)))
            if constantEqual(candidate, expected) { match = counter }
        }
        return match
    }

    static func provisioningURI(secret: Data, account: String, issuer: String) throws -> String {
        guard secret.count >= minimumSecretLength, !account.isEmpty, !issuer.isEmpty,
              !account.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
              !issuer.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
            throw Abort(.badRequest, reason: "Invalid authenticator setup values")
        }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        guard let encodedIssuer = issuer.addingPercentEncoding(withAllowedCharacters: allowed),
              let encodedAccount = account.addingPercentEncoding(withAllowedCharacters: allowed) else {
            throw Abort(.badRequest, reason: "Invalid authenticator setup values")
        }
        return "otpauth://totp/\(encodedIssuer):\(encodedAccount)?secret=\(MFABase32.encode(secret))&issuer=\(encodedIssuer)&algorithm=SHA1&digits=6&period=30"
    }
}

enum MFASecretEnvelope {
    static func context(forAdministrator id: UUID) -> Data {
        Data("MacState administrator MFA secret v1\0\(id.uuidString.lowercased())".utf8)
    }

    static func seal(_ plaintext: Data, using key: Data, authenticating context: Data = Data()) throws -> Data {
        guard key.count == 32, !plaintext.isEmpty else { throw Abort(.internalServerError) }
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), authenticating: context)
        guard let combined = sealed.combined else { throw Abort(.internalServerError) }
        return combined
    }

    static func open(_ envelope: Data, using key: Data, authenticating context: Data = Data()) throws -> Data {
        guard key.count == 32 else { throw Abort(.internalServerError) }
        let box = try AES.GCM.SealedBox(combined: envelope)
        return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: context)
    }
}

enum MFARecoveryCodes {
    static func generate(count: Int = 10) -> [String] {
        (0..<count).map { _ in
            let raw = (0..<12).map { _ in String(format: "%02X", UInt8.random(in: .min ... .max)) }.joined()
            return stride(from: 0, to: raw.count, by: 4).map { start in
                let lower = raw.index(raw.startIndex, offsetBy: start)
                let upper = raw.index(lower, offsetBy: 4)
                return String(raw[lower..<upper])
            }.joined(separator: "-")
        }
    }

    static func hash(_ value: String) -> String? {
        let normalized = value.filter { $0 != "-" }.uppercased()
        guard normalized.utf8.count == 24,
              normalized.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) }) else { return nil }
        return digest("MacState MFA recovery v1\0" + normalized)
    }
}

enum MFAEncryptionKey {
    static func resolve(direct: String?, file: String?) throws -> Data? {
        guard let value = try SecretConfiguration.resolve(name: "ADMIN_MFA_ENCRYPTION_KEY",
                direct: direct, file: file, limit: 128) else { return nil }
        return try parse(value)
    }

    static func parse(_ value: String) throws -> Data {
        guard let key = Data(base64Encoded: value), key.count == 32,
              key.base64EncodedString() == value else {
            throw Abort(.internalServerError, reason: "MFA encryption key must be canonical base64 for exactly 32 bytes")
        }
        return key
    }

    static func validateAtStartup(_ key: Data?, on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let existing = try await sql.raw("SELECT key_verifier FROM administrator_mfa_key_state WHERE singleton = 1").first()
        guard let key else {
            guard existing == nil else {
                throw Abort(.internalServerError, reason: "Administrator MFA encryption key is missing")
            }
            let active = try await sql.raw("""
                SELECT count(*) AS count FROM administrators
                WHERE mfa_secret_ciphertext IS NOT NULL OR mfa_pending_secret_ciphertext IS NOT NULL
                """).first()?.decode(column: "count", as: Int64.self) ?? 0
            guard active == 0 else { throw Abort(.internalServerError, reason: "Administrator MFA encryption key is missing") }
            return
        }

        let verifier = SHA256.hash(data: Data("MacState administrator MFA key verifier v1\0".utf8) + key)
            .map { String(format: "%02x", $0) }.joined()
        try await db.transaction { transaction in
            guard let transactionSQL = transaction as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await transactionSQL.raw("SELECT pg_advisory_xact_lock(hashtextextended('macstate-administrator-mfa-key', 0))").all()
            if let stored = try await transactionSQL.raw("SELECT key_verifier FROM administrator_mfa_key_state WHERE singleton = 1 FOR UPDATE").first() {
                let expected = try stored.decode(column: "key_verifier", as: String.self)
                guard constantEqual(expected, verifier) else {
                    throw Abort(.internalServerError, reason: "Administrator MFA encryption key does not match the configured key")
                }
                return
            }
            let active = try await transactionSQL.raw("""
                SELECT count(*) AS count FROM administrators
                WHERE mfa_secret_ciphertext IS NOT NULL OR mfa_pending_secret_ciphertext IS NOT NULL
                """).first()?.decode(column: "count", as: Int64.self) ?? 0
            guard active == 0 else {
                throw Abort(.internalServerError, reason: "Administrator MFA key state is missing while encrypted secrets exist")
            }
            try await transactionSQL.raw("INSERT INTO administrator_mfa_key_state (singleton, key_verifier) VALUES (1, \(bind: verifier))").run()
        }
    }
}
