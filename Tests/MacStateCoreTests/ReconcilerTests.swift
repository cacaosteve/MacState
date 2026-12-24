import XCTest
import Foundation
import Darwin
@testable import MacStateCore

final class ReconcilerTests: XCTestCase {
    var directory: URL!
    var target: URL { directory.appendingPathComponent(Contract.fileName) }
    override func setUpWithError() throws {
        // FileStore requires trusted ancestors. Use the user's cache directory,
        // so tests do not depend on launch services opening the project in Documents.
        let caches = try XCTUnwrap(FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first)
        directory = caches.resolvingSymlinksInPath().appendingPathComponent("MacStateTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                               attributes: [.posixPermissions: 0o700])
    }
    override func tearDownWithError() throws {
        if directory != nil { try FileManager.default.removeItem(at: directory) }
    }
    func make() throws -> Reconciler { Reconciler(store: try FileStore(path: directory.path)) }

    func testMissingFileRepairedThenNoOpPreservesInode() throws {
        let engine = try make()
        XCTAssertEqual(engine.status().observation?.reasons, ["missing"])
        let first = engine.reconcile(trigger: "test")
        XCTAssertNil(first.error); XCTAssertTrue(first.repaired)
        XCTAssertEqual(try Data(contentsOf: target), Contract.desired)
        let inode = try FileManager.default.attributesOfItem(atPath: target.path)[.systemFileNumber] as! NSNumber
        let second = engine.reconcile(trigger: "test")
        XCTAssertFalse(second.repaired); XCTAssertEqual(second.observation?.compliant, true)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: target.path)[.systemFileNumber] as? NSNumber, inode)
    }
    func testContentAndModeDriftRepairAndRestart() throws {
        try Data("drift".utf8).write(to: target)
        XCTAssertEqual(chmod(target.path, 0o644), 0)
        let report = try make().reconcile(trigger: "test")
        XCTAssertNil(report.error); XCTAssertTrue(report.repaired)
        XCTAssertEqual(report.events.last?.details, ["permissions", "contents"])
        XCTAssertEqual(try make().status().observation?.compliant, true)
    }
    func testSymlinkRefusedAndVictimUntouched() throws {
        let victim = directory.appendingPathComponent("victim")
        try Data("keep me".utf8).write(to: victim)
        try FileManager.default.createSymbolicLink(at: target, withDestinationURL: victim)
        XCTAssertNotNil(try make().reconcile(trigger: "test").error)
        XCTAssertEqual(try String(contentsOf: victim), "keep me")
    }
    func testHardLinkRefused() throws {
        let victim = directory.appendingPathComponent("victim")
        try Data("keep me".utf8).write(to: victim)
        XCTAssertEqual(link(victim.path, target.path), 0)
        XCTAssertNotNil(try make().reconcile(trigger: "test").error)
        XCTAssertEqual(try String(contentsOf: victim), "keep me")
    }
    func testFIFORefusedWithoutBlocking() throws {
        XCTAssertEqual(mkfifo(target.path, 0o600), 0)
        XCTAssertNotNil(try make().reconcile(trigger: "test").error)
    }
    func testWritableDirectoryAndSymlinkAncestorRefused() throws {
        XCTAssertEqual(chmod(directory.path, 0o777), 0)
        XCTAssertThrowsError(try make())
        XCTAssertEqual(chmod(directory.path, 0o700), 0)
        let alias = directory.appendingPathComponent("alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: directory)
        XCTAssertThrowsError(try FileStore(path: alias.path))
    }
    func testUnknownProtocolCannotMutateState() throws {
        let engine = try make()
        XCTAssertNotNil(engine.reconcile(version: 999, trigger: "test").error)
        XCTAssertNotNil(engine.status(version: 999).error)
        XCTAssertFalse(FileManager.default.fileExists(atPath: target.path))
    }
    func testOversizedFileIsReplaced() throws {
        try Data(repeating: 42, count: 100_000).write(to: target)
        XCTAssertNil(try make().reconcile(trigger: "test").error)
        XCTAssertEqual(try Data(contentsOf: target), Contract.desired)
    }
    func testHistoryBoundedAndReportRoundTrips() throws {
        let engine = try make()
        for _ in 0..<105 { _ = engine.reconcile(trigger: "test") }
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        let report = try decoder.decode(Report.self, from: engine.status().encoded())
        XCTAssertEqual(report.events.count, 100)
        XCTAssertEqual(report.protocolVersion, 1)
        let ids = try report.events.map { try XCTUnwrap($0.id) }
        XCTAssertEqual(Set(ids).count, 100)
        XCTAssertEqual(engine.status().events.map(\.id), report.events.map(\.id))
        let legacy = #"{"protocolVersion":1,"repaired":false,"events":[{"time":"2020-01-01T00:00:00Z","trigger":"timer","outcome":"repaired","details":[]}]}"#
        XCTAssertNil(try decoder.decode(Report.self, from: Data(legacy.utf8)).events.first?.id)
    }
    func testOnlyConfiguredOperatorAllowed() {
        XCTAssertTrue(Access.allows(uid: 501, configuredUID: 501))
        XCTAssertFalse(Access.allows(uid: 502, configuredUID: 501))
        XCTAssertFalse(Access.allows(uid: 0, configuredUID: 501))
    }
    func testInvalidConfigurationRejected() throws {
        let data = Data(#"{"serviceName":"dev.macstate.test","stateDirectory":"/example","allowedUID":501,"clientRequirement":"true","serverRequirement":"true","intervalSeconds":10}"#.utf8)
        let config = try JSONDecoder().decode(Configuration.self, from: data)
        XCTAssertThrowsError(try config.validate())
    }
    func testMetadataRecordsBeforeAfterAndNoOpModificationTime() throws {
        try Contract.desired.write(to: target)
        XCTAssertEqual(chmod(target.path, 0o644), 0)
        let engine = try make()
        let repaired = engine.reconcile(trigger: "test")
        let event = try XCTUnwrap(repaired.events.last)
        XCTAssertEqual(event.before?.metadata?.mode, "0644")
        XCTAssertEqual(event.after?.metadata?.mode, "0600")
        XCTAssertEqual(event.after?.metadata?.uid, geteuid())
        XCTAssertEqual(event.after?.metadata?.gid, getegid())
        XCTAssertEqual(event.after?.metadata?.linkCount, 1)
        XCTAssertEqual(event.after?.metadata?.kind, "regular")
        XCTAssertEqual(event.details, ["permissions"])
        XCTAssertNil(event.failure)
        let unchanged = try XCTUnwrap(engine.reconcile(trigger: "test").events.last)
        XCTAssertEqual(unchanged.before?.metadata, unchanged.after?.metadata)
        XCTAssertEqual(unchanged.before?.metadata, event.after?.metadata)
    }
    func testEveryRepairStageFailureRecordsActualAfterStateAndCleansTemporaryFile() throws {
        let stages: [OperationStage] = [.preflight, .createTemporary, .setOwnership,
            .setPermissions, .write, .syncFile, .replace, .syncDirectory]
        for stage in stages {
            try Data("original".utf8).write(to: target)
            // Make metadata drift recognizable, including subsecond mtime. A
            // fixed old timestamp avoids sleeps and clock-resolution assumptions.
            XCTAssertEqual(chmod(target.path, 0o640), 0)
            var timestamps = [timespec(tv_sec: 1_600_000_000, tv_nsec: 123_456_789),
                              timespec(tv_sec: 1_600_000_000, tv_nsec: 987_654_321)]
            XCTAssertEqual(utimensat(AT_FDCWD, target.path, &timestamps, AT_SYMLINK_NOFOLLOW), 0)
            let original = try readDiskMetadata(target)
            let store = try FileStore(path: directory.path)
            var preRenameChecks = 0
            store.beforeOperation = { current in
                guard current == stage else { return }
                if current != .syncDirectory {
                    // Observe before throwing: cleanup must not be able to hide
                    // a mutation by restoring the original on the error path.
                    preRenameChecks += 1
                    self.assertOriginalAtFailureHook(original, stage: stage)
                }
                throw StateError.message("injected failure")
            }
            let report = Reconciler(store: store).reconcile(trigger: "test")
            XCTAssertEqual(preRenameChecks, stage == .syncDirectory ? 0 : 1,
                           "\(stage): expected hook-time original-file check")
            let event = try XCTUnwrap(report.events.last)
            XCTAssertEqual(event.failure?.stage, stage)
            XCTAssertEqual(event.failure?.replacementCommitted, stage == .syncDirectory)
            XCTAssertEqual(event.before?.metadata?.size, 8)
            XCTAssertNotNil(event.after)
            XCTAssertNil(event.afterInspectionError)
            XCTAssertFalse(report.repaired)
            XCTAssertNotNil(report.error)
            let expected = stage == .syncDirectory ? Contract.desired : Data("original".utf8)
            XCTAssertEqual(try Data(contentsOf: target), expected)
            // Read stat independently of FileStore and the event report. The
            // assertions must catch a mutation even if reporting is incorrect.
            let visible = try readDiskMetadata(target)
            if stage == .syncDirectory {
                XCTAssertNotEqual(visible.st_ino, original.st_ino, "\(stage): replacement must have a new inode")
                XCTAssertEqual(visible.st_mode & 0o7777, 0o600)
                XCTAssertEqual(visible.st_uid, geteuid())
                XCTAssertEqual(visible.st_gid, getegid())
            } else {
                assertOriginalMetadata(visible, matches: original, context: "\(stage): after reconciliation")
            }
            assertRecordedMetadata(event.before?.metadata, matches: original, stage: stage)
            assertRecordedMetadata(event.after?.metadata, matches: visible, stage: stage)
            XCTAssertEqual(event.after?.compliant, stage == .syncDirectory)
            XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: directory.path)
                .contains { $0.hasPrefix(".managed-") })
        }
    }
    func testHookDetectsOriginalModeMutationEvenWhenCleanupRestoresIt() throws {
        try Data("original".utf8).write(to: target)
        XCTAssertEqual(chmod(target.path, 0o640), 0)
        let original = try readDiskMetadata(target)
        let store = try FileStore(path: directory.path)
        var mutationRan = false
        var checkRan = false
        var cleanupRan = false
        let expectedAssertionFile = URL(fileURLWithPath: #filePath).standardizedFileURL
        var expectedAssertionLine: UInt?
        store.beforeOperation = { stage in
            if stage == .write {
                // Deliberately simulate buggy code touching the ORIGINAL rather
                // than the temporary file, before the selected failure hook.
                XCTAssertEqual(chmod(self.target.path, 0o600), 0)
                mutationRan = true
            }
            if stage == .syncFile {
                defer {
                    XCTAssertEqual(chmod(self.target.path, original.st_mode & 0o7777), 0)
                    cleanupRan = true
                }
                checkRan = true
                // Keep this anchor adjacent to the helper call. Its default
                // #filePath/#line are forwarded to the underlying assertions.
                expectedAssertionLine = #line + 1
                self.assertOriginalAtFailureHook(original, stage: stage)
                throw StateError.message("injected failure after original-file mutation")
            }
        }

        var matchedIssues = 0
        let options = XCTExpectedFailure.Options()
        options.isStrict = true
        options.issueMatcher = { issue in
            // Require the exact call site as well as the assertion type/message.
            // Missing source information or a similar issue elsewhere must fail.
            let matches = Self.matchesExpectedHookIssue(issue, file: expectedAssertionFile,
                                                        line: expectedAssertionLine)
            if matches { matchedIssues += 1 }
            return matches
        }
        let engine = Reconciler(store: store)
        var report: Report?
        XCTExpectFailure("The shared hook check must detect a mutation before cleanup restores it",
                         options: options) {
            report = engine.reconcile(trigger: "regression")
        }
        XCTAssertEqual(matchedIssues, 1, "Removing the hook assertion must fail this regression")
        XCTAssertTrue(mutationRan)
        XCTAssertTrue(checkRan)
        XCTAssertTrue(cleanupRan)
        let result = try XCTUnwrap(report)
        let event = try XCTUnwrap(result.events.last)
        XCTAssertEqual(event.failure?.stage, .syncFile)
        XCTAssertEqual(event.failure?.replacementCommitted, false)
        XCTAssertNotNil(result.error)
        XCTAssertFalse(result.repaired)
        // All final-state checks pass despite the earlier mutation. The expected
        // XCTest issue above is the evidence that the hook caught it in time.
        XCTAssertEqual(try Data(contentsOf: target), Data("original".utf8))
        let restored = try readDiskMetadata(target)
        assertOriginalMetadata(restored, matches: original, context: "after simulated cleanup")
        assertRecordedMetadata(event.before?.metadata, matches: original, stage: .syncFile)
        assertRecordedMetadata(event.after?.metadata, matches: restored, stage: .syncFile)
        XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: directory.path)
            .contains { $0.hasPrefix(".managed-") })
    }
    func testHookIssueMatcherAcceptsIntendedLocation() {
        let file = URL(fileURLWithPath: #filePath)
        let issue = makeHookIssue(file: file, line: 123)
        XCTAssertTrue(Self.matchesExpectedHookIssue(issue, file: file, line: 123))
    }
    func testHookIssueMatcherStandardizesEquivalentURLsButRejectsDifferentFile() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let directory = file.deletingLastPathComponent().absoluteString
        let equivalent = try XCTUnwrap(URL(string: directory + "./unused/../" + file.lastPathComponent))
        XCTAssertNotEqual(equivalent.absoluteString, file.absoluteString)
        XCTAssertEqual(equivalent.standardizedFileURL, file)

        let equivalentIssue = makeHookIssue(file: equivalent, line: 123)
        let reportedURL = try XCTUnwrap(equivalentIssue.sourceCodeContext.location?.fileURL)
        // Ensure the fixture retains nonstandard spelling; otherwise acceptance
        // would not exercise standardization on the issue side of the predicate.
        XCTAssertNotEqual(reportedURL.absoluteString, file.absoluteString)
        XCTAssertTrue(Self.matchesExpectedHookIssue(equivalentIssue, file: file, line: 123))
        let canonicalIssue = makeHookIssue(file: file, line: 123)
        XCTAssertTrue(Self.matchesExpectedHookIssue(canonicalIssue, file: equivalent, line: 123))

        // Normalization must not erase a genuinely different directory, even
        // with the same basename, line, type, and assertion message.
        let different = try XCTUnwrap(URL(string: directory + "./unused/../other/" + file.lastPathComponent))
        XCTAssertNotEqual(different.standardizedFileURL, file)
        let differentIssue = makeHookIssue(file: different, line: 123)
        XCTAssertFalse(Self.matchesExpectedHookIssue(differentIssue, file: equivalent, line: 123))
        XCTAssertFalse(Self.matchesExpectedHookIssue(canonicalIssue, file: different, line: 123))
    }
    func testHookIssueMatcherRejectsWrongLineAfterURLStandardization() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let directory = file.deletingLastPathComponent().absoluteString
        let issueFile = try XCTUnwrap(URL(string: directory + "./unused/../" + file.lastPathComponent))
        let expectedFile = try XCTUnwrap(URL(string: directory + "./" + file.lastPathComponent))
        let issue = makeHookIssue(file: issueFile, line: 124)
        let reportedFile = try XCTUnwrap(issue.sourceCodeContext.location?.fileURL)
        XCTAssertNotEqual(reportedFile.absoluteString, expectedFile.absoluteString)
        XCTAssertEqual(reportedFile.standardizedFileURL, expectedFile.standardizedFileURL)
        XCTAssertEqual(reportedFile.standardizedFileURL, file)
        // Normalized file equality must not bypass the independent line check.
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: expectedFile, line: 123))
        // The identical issue is accepted when only the expected line is corrected.
        XCTAssertTrue(Self.matchesExpectedHookIssue(issue, file: expectedFile, line: 124))
    }
    func testHookIssueMatcherRejectsWrongTypeAfterURLStandardization() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let directory = file.deletingLastPathComponent().absoluteString
        let issueFile = try XCTUnwrap(URL(string: directory + "./unused/../" + file.lastPathComponent))
        let expectedFile = try XCTUnwrap(URL(string: directory + "./" + file.lastPathComponent))
        let issue = makeHookIssue(file: issueFile, line: 123, type: .thrownError)
        let reportedFile = try XCTUnwrap(issue.sourceCodeContext.location?.fileURL)
        XCTAssertNotEqual(reportedFile.absoluteString, expectedFile.absoluteString)
        XCTAssertEqual(reportedFile.standardizedFileURL, expectedFile.standardizedFileURL)
        XCTAssertEqual(issue.sourceCodeContext.location?.lineNumber, 123)
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: expectedFile, line: 123))
        // Correcting only the issue type makes the same normalized location pass.
        let corrected = makeHookIssue(file: issueFile, line: 123)
        XCTAssertTrue(Self.matchesExpectedHookIssue(corrected, file: expectedFile, line: 123))
    }
    func testHookIssueMatcherRejectsWrongMessageAfterURLStandardization() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let directory = file.deletingLastPathComponent().absoluteString
        let issueFile = try XCTUnwrap(URL(string: directory + "./unused/../" + file.lastPathComponent))
        let expectedFile = try XCTUnwrap(URL(string: directory + "./" + file.lastPathComponent))
        let issue = makeHookIssue(file: issueFile, line: 123,
                                 message: "XCTAssertEqual failed - syncFile: at failure hook: original inode changed")
        let reportedFile = try XCTUnwrap(issue.sourceCodeContext.location?.fileURL)
        XCTAssertNotEqual(reportedFile.absoluteString, expectedFile.absoluteString)
        XCTAssertEqual(reportedFile.standardizedFileURL, expectedFile.standardizedFileURL)
        XCTAssertEqual(issue.sourceCodeContext.location?.lineNumber, 123)
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: expectedFile, line: 123))
        // Correcting only the message makes the same normalized location pass.
        let corrected = makeHookIssue(file: issueFile, line: 123)
        XCTAssertTrue(Self.matchesExpectedHookIssue(corrected, file: expectedFile, line: 123))
    }
    func testHookIssueMatcherRequiresLineAnchorAfterURLStandardization() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let directory = file.deletingLastPathComponent().absoluteString
        let issueFile = try XCTUnwrap(URL(string: directory + "./unused/../" + file.lastPathComponent))
        let expectedFile = try XCTUnwrap(URL(string: directory + "./" + file.lastPathComponent))
        let issue = makeHookIssue(file: issueFile, line: 123)
        let reportedFile = try XCTUnwrap(issue.sourceCodeContext.location?.fileURL)
        XCTAssertNotEqual(reportedFile.absoluteString, expectedFile.absoluteString)
        XCTAssertEqual(reportedFile.standardizedFileURL, expectedFile.standardizedFileURL)
        XCTAssertEqual(reportedFile.standardizedFileURL, file)
        XCTAssertEqual(issue.sourceCodeContext.location?.lineNumber, 123)
        var expectedLine: UInt?
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: expectedFile, line: expectedLine))
        // Reuse the same issue and URL; only initialize the expected anchor.
        expectedLine = 123
        XCTAssertTrue(Self.matchesExpectedHookIssue(issue, file: expectedFile, line: expectedLine))
    }
    func testHookIssueMatcherRejectsMissingLocationWithNonstandardExpectedURL() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let directory = file.deletingLastPathComponent().absoluteString
        let expectedFile = try XCTUnwrap(URL(string: directory + "./unused/../" + file.lastPathComponent))
        XCTAssertNotEqual(expectedFile.absoluteString, file.absoluteString)
        XCTAssertEqual(expectedFile.standardizedFileURL, file)
        let expectedLine: UInt = 123
        let issue = makeHookIssue(file: nil)
        XCTAssertNil(issue.sourceCodeContext.location)
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: expectedFile, line: expectedLine))
        // The same expected URL/anchor accept a companion with source location.
        let located = makeHookIssue(file: file, line: Int(expectedLine))
        XCTAssertTrue(Self.matchesExpectedHookIssue(located, file: expectedFile, line: expectedLine))
    }
    func testHookIssueMatcherRejectsLocatedCompanionWithWrongLineAndNonstandardExpectedURL() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let directory = file.deletingLastPathComponent().absoluteString
        let expectedFile = try XCTUnwrap(URL(string: directory + "./unused/../" + file.lastPathComponent))
        let expectedLine: UInt = 123
        let located = makeHookIssue(file: file, line: 124)
        let location = try XCTUnwrap(located.sourceCodeContext.location)
        XCTAssertNotEqual(location.fileURL.absoluteString, expectedFile.absoluteString)
        XCTAssertEqual(location.fileURL.standardizedFileURL, expectedFile.standardizedFileURL)
        XCTAssertEqual(location.lineNumber, 124)
        XCTAssertFalse(Self.matchesExpectedHookIssue(located, file: expectedFile, line: expectedLine))
        // The same expectations accept a companion differing only in source line.
        let corrected = makeHookIssue(file: file, line: Int(expectedLine))
        XCTAssertTrue(Self.matchesExpectedHookIssue(corrected, file: expectedFile, line: expectedLine))
    }
    func testHookIssueMatcherRejectsCorrectedLineCompanionWithWrongType() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let expectedFile = try XCTUnwrap(URL(string: file.deletingLastPathComponent().absoluteString
            + "./unused/../" + file.lastPathComponent))
        let expectedLine: UInt = 123
        let wrongLine = makeHookIssue(file: file, line: 124, type: .thrownError)
        XCTAssertFalse(Self.matchesExpectedHookIssue(wrongLine, file: expectedFile, line: expectedLine))
        let correctedLine = makeHookIssue(file: file, line: Int(expectedLine), type: .thrownError)
        let location = try XCTUnwrap(correctedLine.sourceCodeContext.location)
        XCTAssertNotEqual(location.fileURL.absoluteString, expectedFile.absoluteString)
        XCTAssertEqual(location.fileURL.standardizedFileURL, expectedFile.standardizedFileURL)
        XCTAssertEqual(location.lineNumber, Int(expectedLine))
        XCTAssertFalse(Self.matchesExpectedHookIssue(correctedLine, file: expectedFile, line: expectedLine))
        // Correcting the line alone is insufficient; the type must also match.
        let valid = makeHookIssue(file: file, line: Int(expectedLine))
        XCTAssertTrue(Self.matchesExpectedHookIssue(valid, file: expectedFile, line: expectedLine))
    }
    func testHookIssueMatcherRejectsCorrectedLineCompanionWithWrongMessage() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let expectedFile = try XCTUnwrap(URL(string: file.deletingLastPathComponent().absoluteString
            + "./unused/../" + file.lastPathComponent))
        let expectedLine: UInt = 123
        let wrongMessage = "XCTAssertEqual failed - syncFile: at failure hook: original inode changed"
        let wrongLine = makeHookIssue(file: file, line: 124, message: wrongMessage)
        XCTAssertFalse(Self.matchesExpectedHookIssue(wrongLine, file: expectedFile, line: expectedLine))
        let correctedLine = makeHookIssue(file: file, line: Int(expectedLine), message: wrongMessage)
        let location = try XCTUnwrap(correctedLine.sourceCodeContext.location)
        XCTAssertNotEqual(location.fileURL.absoluteString, expectedFile.absoluteString)
        XCTAssertEqual(location.fileURL.standardizedFileURL, expectedFile.standardizedFileURL)
        XCTAssertEqual(location.lineNumber, Int(expectedLine))
        XCTAssertFalse(Self.matchesExpectedHookIssue(correctedLine, file: expectedFile, line: expectedLine))
        // Correcting the line alone is insufficient; the message must also match.
        let valid = makeHookIssue(file: file, line: Int(expectedLine))
        XCTAssertTrue(Self.matchesExpectedHookIssue(valid, file: expectedFile, line: expectedLine))
    }
    func testHookIssueMatcherRequiresBothTypeAndMessageAfterURLStandardization() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let expectedFile = try XCTUnwrap(URL(string: file.deletingLastPathComponent().absoluteString
            + "./unused/../" + file.lastPathComponent))
        let expectedLine: UInt = 123
        let wrongMessage = "XCTAssertEqual failed - syncFile: at failure hook: original inode changed"
        let cases: [(name: String, issue: XCTIssue, accepted: Bool)] = [
            ("both wrong", makeHookIssue(file: file, line: 123, type: .thrownError,
                                         message: wrongMessage), false),
            ("only type fixed", makeHookIssue(file: file, line: 123,
                                              message: wrongMessage), false),
            ("only message fixed", makeHookIssue(file: file, line: 123,
                                                 type: .thrownError), false),
            ("both fixed", makeHookIssue(file: file, line: 123), true)
        ]
        for entry in cases {
            let location = try XCTUnwrap(entry.issue.sourceCodeContext.location)
            XCTAssertNotEqual(location.fileURL.absoluteString, expectedFile.absoluteString, entry.name)
            XCTAssertEqual(location.fileURL.standardizedFileURL, expectedFile.standardizedFileURL, entry.name)
            XCTAssertEqual(location.lineNumber, Int(expectedLine), entry.name)
            XCTAssertEqual(Self.matchesExpectedHookIssue(entry.issue, file: expectedFile, line: expectedLine),
                           entry.accepted, entry.name)
        }
    }
    func testHookIssueMatcherRejectsEveryTypeMessageCombinationWithWrongLine() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let expectedFile = try XCTUnwrap(URL(string: file.deletingLastPathComponent().absoluteString
            + "./unused/../" + file.lastPathComponent))
        let expectedLine: UInt = 123
        let issueLine = 124
        let wrongMessage = "XCTAssertEqual failed - syncFile: at failure hook: original inode changed"
        let cases: [(name: String, issue: XCTIssue, acceptedWithCorrectAnchor: Bool)] = [
            ("both wrong", makeHookIssue(file: file, line: issueLine, type: .thrownError,
                                         message: wrongMessage), false),
            ("only type fixed", makeHookIssue(file: file, line: issueLine,
                                              message: wrongMessage), false),
            ("only message fixed", makeHookIssue(file: file, line: issueLine,
                                                 type: .thrownError), false),
            ("both fixed", makeHookIssue(file: file, line: issueLine), true)
        ]
        for entry in cases {
            let location = try XCTUnwrap(entry.issue.sourceCodeContext.location)
            XCTAssertNotEqual(location.fileURL.absoluteString, expectedFile.absoluteString, entry.name)
            XCTAssertEqual(location.fileURL.standardizedFileURL, expectedFile.standardizedFileURL, entry.name)
            XCTAssertEqual(location.lineNumber, issueLine, entry.name)
            XCTAssertNotEqual(location.lineNumber, Int(expectedLine), entry.name)
            XCTAssertFalse(Self.matchesExpectedHookIssue(entry.issue, file: expectedFile, line: expectedLine),
                           "\(entry.name): wrong line must reject regardless of type/message")
            // Reuse each issue and correct only the anchor. The usual type/message
            // truth table returns, including acceptance of the fully valid row.
            XCTAssertEqual(Self.matchesExpectedHookIssue(entry.issue, file: expectedFile, line: UInt(issueLine)),
                           entry.acceptedWithCorrectAnchor, "\(entry.name): corrected anchor")
        }
    }
    func testHookIssueMatcherRejectsEveryTypeMessageCombinationUntilAnchorIsSet() throws {
        let file = URL(fileURLWithPath: #filePath).standardizedFileURL
        let expectedFile = try XCTUnwrap(URL(string: file.deletingLastPathComponent().absoluteString
            + "./unused/../" + file.lastPathComponent))
        let issueLine = 123
        let wrongMessage = "XCTAssertEqual failed - syncFile: at failure hook: original inode changed"
        let cases: [(name: String, issue: XCTIssue, acceptedWithAnchor: Bool)] = [
            ("both wrong", makeHookIssue(file: file, line: issueLine, type: .thrownError,
                                         message: wrongMessage), false),
            ("only type fixed", makeHookIssue(file: file, line: issueLine,
                                              message: wrongMessage), false),
            ("only message fixed", makeHookIssue(file: file, line: issueLine,
                                                 type: .thrownError), false),
            ("both fixed", makeHookIssue(file: file, line: issueLine), true)
        ]
        var expectedLine: UInt?
        XCTAssertNil(expectedLine)
        for entry in cases {
            let location = try XCTUnwrap(entry.issue.sourceCodeContext.location)
            XCTAssertNotEqual(location.fileURL.absoluteString, expectedFile.absoluteString, entry.name)
            XCTAssertEqual(location.fileURL.standardizedFileURL, expectedFile.standardizedFileURL, entry.name)
            XCTAssertEqual(location.lineNumber, issueLine, entry.name)
            XCTAssertFalse(Self.matchesExpectedHookIssue(entry.issue, file: expectedFile, line: expectedLine),
                           "\(entry.name): unset anchor must reject regardless of type/message")
        }
        // Change only the anchor; reuse the exact same four issues and expected URL.
        expectedLine = UInt(issueLine)
        for entry in cases {
            XCTAssertEqual(Self.matchesExpectedHookIssue(entry.issue, file: expectedFile, line: expectedLine),
                           entry.acceptedWithAnchor, "\(entry.name): initialized anchor")
        }
    }
    func testHookIssueMatcherRejectsValidIssueBeforeLineAnchorIsSet() {
        let file = URL(fileURLWithPath: #filePath)
        let issue = makeHookIssue(file: file, line: 123)
        // Only the expected anchor is missing; the issue itself is fully valid.
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: file, line: nil))
        XCTAssertTrue(Self.matchesExpectedHookIssue(issue, file: file, line: 123))
    }
    func testHookIssueMatcherRejectsIdenticalMessageFromDifferentFile() {
        let file = URL(fileURLWithPath: #filePath)
        // Same basename and line: matching just the filename must not suffice.
        let otherFile = file.deletingLastPathComponent().appendingPathComponent("other")
            .appendingPathComponent(file.lastPathComponent)
        let issue = makeHookIssue(file: otherFile, line: 123)
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: file, line: 123))
    }
    func testHookIssueMatcherRejectsIdenticalMessageFromDifferentLine() {
        let file = URL(fileURLWithPath: #filePath)
        let issue = makeHookIssue(file: file, line: 124)
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: file, line: 123))
    }
    func testHookIssueMatcherRejectsIdenticalMessageWithoutSourceLocation() {
        let file = URL(fileURLWithPath: #filePath)
        let issue = makeHookIssue(file: nil)
        XCTAssertNil(issue.sourceCodeContext.location)
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: file, line: 123))
    }
    func testHookIssueMatcherRejectsWrongIssueTypeAtIntendedLocation() {
        let file = URL(fileURLWithPath: #filePath)
        // Keep the intended message/location; only the issue type differs.
        let issue = makeHookIssue(file: file, line: 123, type: .thrownError)
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: file, line: 123))
    }
    func testHookIssueMatcherRejectsWrongMessageAtIntendedLocation() {
        let file = URL(fileURLWithPath: #filePath)
        // Another metadata assertion from the same forwarded helper call site.
        let issue = makeHookIssue(file: file, line: 123,
                                 message: "XCTAssertEqual failed - syncFile: at failure hook: original inode changed")
        XCTAssertFalse(Self.matchesExpectedHookIssue(issue, file: file, line: 123))
    }
    private static func matchesExpectedHookIssue(_ issue: XCTIssue, file: URL, line: UInt?) -> Bool {
        guard let location = issue.sourceCodeContext.location,
              let expectedLine = line,
              location.fileURL.standardizedFileURL == file.standardizedFileURL,
              location.lineNumber == Int(expectedLine) else { return false }
        return issue.type == .assertionFailure && issue.compactDescription
            .contains("syncFile: at failure hook: original permissions/type changed")
    }
    private func makeHookIssue(
        file: URL?, line: Int = 123, type: XCTIssue.IssueType = .assertionFailure,
        message: String = "XCTAssertEqual failed - syncFile: at failure hook: original permissions/type changed"
    ) -> XCTIssue {
        let location = file.map { XCTSourceCodeLocation(fileURL: $0, lineNumber: line) }
        // Construct issues without recording them. Defaults describe the intended
        // assertion; each negative case changes just one matching requirement.
        return XCTIssue(type: type,
                        compactDescription: message,
                        detailedDescription: nil,
                        sourceCodeContext: XCTSourceCodeContext(callStack: [], location: location),
                        associatedError: nil, attachments: [])
    }
    private func assertOriginalAtFailureHook(_ original: stat, stage: OperationStage,
                                            file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(try Data(contentsOf: target), Data("original".utf8),
                       "\(stage): contents at failure hook", file: file, line: line)
        do {
            let atFailure = try readDiskMetadata(target)
            assertOriginalMetadata(atFailure, matches: original,
                                   context: "\(stage): at failure hook", file: file, line: line)
        } catch {
            // Throwing alone would become a caught repair error, not an XCTest failure.
            XCTFail("\(stage): cannot inspect original at failure hook: \(error)", file: file, line: line)
        }
    }
    private func assertOriginalMetadata(_ actual: stat, matches original: stat, context: String,
                                        file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(actual.st_ino, original.st_ino, "\(context): original inode changed", file: file, line: line)
        XCTAssertEqual(actual.st_mode, original.st_mode, "\(context): original permissions/type changed", file: file, line: line)
        XCTAssertEqual(actual.st_uid, original.st_uid, "\(context): original owner changed", file: file, line: line)
        XCTAssertEqual(actual.st_gid, original.st_gid, "\(context): original group changed", file: file, line: line)
        XCTAssertEqual(actual.st_mtimespec.tv_sec, original.st_mtimespec.tv_sec,
                       "\(context): original mtime seconds changed", file: file, line: line)
        XCTAssertEqual(actual.st_mtimespec.tv_nsec, original.st_mtimespec.tv_nsec,
                       "\(context): original mtime nanoseconds changed", file: file, line: line)
    }
    private func readDiskMetadata(_ url: URL) throws -> stat {
        var metadata = stat()
        guard lstat(url.path, &metadata) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        return metadata
    }
    private func assertRecordedMetadata(_ recorded: FileMetadata?, matches actual: stat,
                                        stage: OperationStage,
                                        file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(recorded?.inode, UInt64(actual.st_ino), "\(stage): recorded inode", file: file, line: line)
        XCTAssertEqual(recorded?.mode, String(format: "%04o", UInt32(actual.st_mode & 0o7777)),
                       "\(stage): recorded mode", file: file, line: line)
        XCTAssertEqual(recorded?.uid, actual.st_uid, "\(stage): recorded owner", file: file, line: line)
        XCTAssertEqual(recorded?.gid, actual.st_gid, "\(stage): recorded group", file: file, line: line)
        XCTAssertEqual(recorded?.modifiedSeconds, Int64(actual.st_mtimespec.tv_sec),
                       "\(stage): recorded mtime seconds", file: file, line: line)
        XCTAssertEqual(recorded?.modifiedNanoseconds, Int64(actual.st_mtimespec.tv_nsec),
                       "\(stage): recorded mtime nanoseconds", file: file, line: line)
    }
    func testActualCreateFailureReportsStage() throws {
        guard geteuid() != 0 else { throw XCTSkip("Permission denial requires an unprivileged process") }
        let store = try FileStore(path: directory.path)
        XCTAssertEqual(chmod(directory.path, 0o500), 0)
        defer { _ = chmod(directory.path, 0o700) }
        let event = try XCTUnwrap(Reconciler(store: store).reconcile(trigger: "test").events.last)
        XCTAssertEqual(event.failure?.stage, .createTemporary)
        XCTAssertEqual(event.failure?.replacementCommitted, false)
        XCTAssertEqual(event.after?.reasons, ["missing"])
    }
    func testUnsafeInspectionIncludesObjectMetadata() throws {
        let victim = directory.appendingPathComponent("victim")
        try Data("untouched".utf8).write(to: victim)
        try FileManager.default.createSymbolicLink(at: target, withDestinationURL: victim)
        let event = try XCTUnwrap(make().reconcile(trigger: "test").events.last)
        XCTAssertEqual(event.failure?.stage, .inspection)
        XCTAssertEqual(event.failure?.metadata?.kind, "symlink")
        XCTAssertNil(event.before)
        XCTAssertNil(event.after)
        XCTAssertEqual(event.failure?.replacementCommitted, false)
    }
    func testVerificationFailurePreservesBeforeAndAfter() throws {
        let before = Observation(compliant: false, reasons: ["contents"])
        let store = ScriptedStore(observations: [.success(before), .success(before)])
        let report = Reconciler(store: store).reconcile(trigger: "test")
        let event = try XCTUnwrap(report.events.last)
        XCTAssertEqual(event.failure?.stage, .verification)
        XCTAssertEqual(event.failure?.replacementCommitted, true)
        XCTAssertEqual(event.before, before)
        XCTAssertEqual(event.after, before)
        XCTAssertNotNil(report.error)
    }
    func testUnreadableAfterStateDoesNotHideOriginalFailure() throws {
        let before = Observation(compliant: false, reasons: ["contents"])
        let store = ScriptedStore(observations: [.success(before),
            .failure(StateError.message("after inspection unavailable"))])
        store.repairError = OperationFailure(stage: .write, message: "original write error")
        let report = Reconciler(store: store).reconcile(trigger: "test")
        let event = try XCTUnwrap(report.events.last)
        XCTAssertEqual(event.failure?.stage, .write)
        XCTAssertEqual(event.failure?.message, "original write error")
        XCTAssertNil(event.after)
        XCTAssertEqual(event.afterInspectionError, "after inspection unavailable")
    }
    func testVerificationInspectionErrorKeepsVerificationStage() throws {
        let before = Observation(compliant: false, reasons: ["contents"])
        let store = ScriptedStore(observations: [.success(before),
            .failure(OperationFailure(stage: .inspection, message: "unreadable")),
            .failure(StateError.message("still unreadable"))])
        let event = try XCTUnwrap(Reconciler(store: store).reconcile(trigger: "test").events.last)
        XCTAssertEqual(event.failure?.stage, .verification)
        XCTAssertEqual(event.failure?.replacementCommitted, true)
        XCTAssertEqual(event.afterInspectionError, "still unreadable")
    }

}


private final class ScriptedStore: StateStore {
    var observations: [Result<Observation, Error>]
    var repairError: Error?
    init(observations: [Result<Observation, Error>]) { self.observations = observations }
    func inspect() throws -> Observation { try observations.removeFirst().get() }
    func repair() throws { if let repairError { throw repairError } }
}
