import XCTest
@testable import ServerApp

final class AdministratorMFATests: XCTestCase {
    func testMFARequirementNeedsAnActiveAdministrator() {
        XCTAssertEqual(AdministratorMFAPolicy.enableError(activeAdministrators: 0,
            mfaEnabledAdministrators: 0, activeAdministratorInvites: 0), .noActiveAdministrators)
    }

    func testMFARequirementRejectsAdministratorsWithoutMFA() {
        XCTAssertEqual(AdministratorMFAPolicy.enableError(activeAdministrators: 2,
            mfaEnabledAdministrators: 1, activeAdministratorInvites: 0), .administratorsWithoutMFA(1))
    }

    func testMFARequirementRejectsPendingAdministratorInvites() {
        XCTAssertEqual(AdministratorMFAPolicy.enableError(activeAdministrators: 2,
            mfaEnabledAdministrators: 2, activeAdministratorInvites: 1), .pendingAdministratorInvites(1))
    }

    func testMFARequirementAllowsOnlyFullyPreparedAdministratorSet() {
        XCTAssertNil(AdministratorMFAPolicy.enableError(activeAdministrators: 2,
            mfaEnabledAdministrators: 2, activeAdministratorInvites: 0))
    }

    func testBase32RoundTripsRFC4648Vectors() throws {
        let vectors = [
            ("", ""), ("f", "MY======"), ("fo", "MZXQ===="),
            ("foo", "MZXW6==="), ("foob", "MZXW6YQ="),
            ("fooba", "MZXW6YTB"), ("foobar", "MZXW6YTBOI======")
        ]
        for (plain, encoded) in vectors {
            XCTAssertEqual(MFABase32.encode(Data(plain.utf8)), encoded)
            XCTAssertEqual(try MFABase32.decode(encoded), Data(plain.utf8))
        }
    }

    func testBase32RejectsInvalidCharactersAndNonzeroPaddingBits() {
        XCTAssertThrowsError(try MFABase32.decode("MY!====="))
        XCTAssertThrowsError(try MFABase32.decode("MZ======"))
        XCTAssertThrowsError(try MFABase32.decode("M"))
    }

    func testTOTPMatchesRFC6238SHA1VectorsAtSixDigits() throws {
        let secret = Data("12345678901234567890".utf8)
        let vectors: [(Int64, String)] = [
            (59, "287082"), (1_111_111_109, "081804"), (1_111_111_111, "050471"),
            (1_234_567_890, "005924"), (2_000_000_000, "279037"), (20_000_000_000, "353130")
        ]
        for (seconds, code) in vectors {
            XCTAssertEqual(MFATOTP.code(secret: secret, at: Date(timeIntervalSince1970: TimeInterval(seconds))), code)
        }
    }

    func testTOTPVerificationAllowsOneAdjacentStepAndRejectsMalformedCodes() throws {
        let secret = Data("12345678901234567890".utf8)
        let center = Date(timeIntervalSince1970: 1_700_000_010)
        let current = MFATOTP.code(secret: secret, at: center)
        XCTAssertTrue(MFATOTP.verify(current, secret: secret, at: center))
        XCTAssertTrue(MFATOTP.verify(current, secret: secret, at: center.addingTimeInterval(30)))
        XCTAssertFalse(MFATOTP.verify(current, secret: secret, at: center.addingTimeInterval(60)))
        XCTAssertFalse(MFATOTP.verify("12x456", secret: secret, at: center))
        XCTAssertFalse(MFATOTP.verify("12345", secret: secret, at: center))
    }

    func testTOTPMatchingCounterRejectsReplayAndAcceptsOnlyFreshAdjacentSteps() throws {
        let secret = Data("12345678901234567890".utf8)
        let center = Date(timeIntervalSince1970: 1_700_000_010)
        let centerCounter = Int64(center.timeIntervalSince1970) / MFATOTP.period
        let prior = MFATOTP.code(secret: secret, at: center.addingTimeInterval(-30))
        let current = MFATOTP.code(secret: secret, at: center)
        let next = MFATOTP.code(secret: secret, at: center.addingTimeInterval(30))

        XCTAssertEqual(MFATOTP.matchingCounter(prior, secret: secret, at: center), centerCounter - 1)
        XCTAssertEqual(MFATOTP.matchingCounter(current, secret: secret, at: center), centerCounter)
        XCTAssertEqual(MFATOTP.matchingCounter(next, secret: secret, at: center), centerCounter + 1)
        XCTAssertNil(MFATOTP.matchingCounter("12x456", secret: secret, at: center))
        XCTAssertNil(MFATOTP.matchingCounter(current, secret: secret, at: center, after: centerCounter))
        XCTAssertEqual(MFATOTP.matchingCounter(current, secret: secret, at: center, after: centerCounter - 1), centerCounter)
    }

    func testProvisioningURIEncodesAccountAndIssuer() throws {
        let uri = try MFATOTP.provisioningURI(secret: Data("12345678901234567890".utf8),
            account: "ops+mac@example.test", issuer: "MacState Fleet")
        XCTAssertTrue(uri.hasPrefix("otpauth://totp/MacState%20Fleet:ops%2Bmac%40example.test?"))
        XCTAssertTrue(uri.contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))
        XCTAssertTrue(uri.contains("issuer=MacState%20Fleet"))
        XCTAssertTrue(uri.contains("algorithm=SHA1&digits=6&period=30"))
        XCTAssertThrowsError(try MFATOTP.provisioningURI(secret: Data(), account: "a", issuer: "MacState"))
    }

    func testEncryptedSecretRoundTripsAndRejectsTampering() throws {
        let key = Data(repeating: 0x42, count: 32)
        let secret = Data((0..<20).map(UInt8.init))
        let sealed = try MFASecretEnvelope.seal(secret, using: key)
        XCTAssertNotEqual(sealed, secret)
        XCTAssertEqual(try MFASecretEnvelope.open(sealed, using: key), secret)
        var modified = sealed
        modified[modified.count - 1] ^= 0x01
        XCTAssertThrowsError(try MFASecretEnvelope.open(modified, using: key))
        XCTAssertThrowsError(try MFASecretEnvelope.open(sealed, using: Data(repeating: 0x24, count: 32)))
    }

    func testEncryptedSecretAuthenticatesAdministratorContext() throws {
        let key = Data(repeating: 0x42, count: 32)
        let secret = Data((0..<20).map(UInt8.init))
        let owner = UUID()
        let other = UUID()
        let context = MFASecretEnvelope.context(forAdministrator: owner)
        let sealed = try MFASecretEnvelope.seal(secret, using: key, authenticating: context)
        XCTAssertEqual(try MFASecretEnvelope.open(sealed, using: key, authenticating: context), secret)
        XCTAssertThrowsError(try MFASecretEnvelope.open(sealed, using: key,
            authenticating: MFASecretEnvelope.context(forAdministrator: other)))
    }

    func testRecoveryCodesAreUniqueNormalizedAndStrictlyValidated() throws {
        let codes = MFARecoveryCodes.generate()
        XCTAssertEqual(codes.count, 10)
        XCTAssertEqual(Set(codes).count, 10)
        for code in codes {
            XCTAssertEqual(code.count, 29)
            XCTAssertNotNil(MFARecoveryCodes.hash(code))
            XCTAssertEqual(MFARecoveryCodes.hash(code), MFARecoveryCodes.hash(code.replacingOccurrences(of: "-", with: "").lowercased()))
        }
        XCTAssertNil(MFARecoveryCodes.hash("1234"))
        XCTAssertNil(MFARecoveryCodes.hash("GGGG-GGGG-GGGG-GGGG-GGGG-GGGG"))
    }

    func testMFAKeyRequiresExactly32Base64DecodedBytes() throws {
        let good = Data(repeating: 0x31, count: 32).base64EncodedString()
        XCTAssertEqual(try MFAEncryptionKey.parse(good), Data(repeating: 0x31, count: 32))
        XCTAssertThrowsError(try MFAEncryptionKey.parse("not base64!"))
        XCTAssertThrowsError(try MFAEncryptionKey.parse(Data(repeating: 0, count: 31).base64EncodedString()))
    }

    func testMFAKeyLoadsFromPrivateSecretFileAndRejectsSymlinks() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("mfa-key")
        let expected = Data(repeating: 0x57, count: 32)
        try expected.base64EncodedString().write(to: target, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.path)
        XCTAssertEqual(try MFAEncryptionKey.resolve(direct: nil, file: target.path), expected)

        let link = directory.appendingPathComponent("mfa-key-link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        XCTAssertThrowsError(try MFAEncryptionKey.resolve(direct: nil, file: link.path))
        XCTAssertThrowsError(try MFAEncryptionKey.resolve(direct: "bad", file: target.path))
    }
}
