import Darwin
import EndpointSecurity
import XCTest
@testable import MacStateMonitor

// Own the backing storage until decode returns, just as ES does for its callback.
// es_message_t has a flexible array and no public Swift initializer.
private final class Fixture {
    private var storage = [UnsafeMutableRawPointer]()
    private func allocate<T>(_ type: T.Type) -> UnsafeMutablePointer<T> {
        let bytes = calloc(1, MemoryLayout<T>.stride)!
        storage.append(bytes)
        return bytes.bindMemory(to: T.self, capacity: 1)
    }
    deinit { storage.forEach { free($0) } }

    func token(_ path: String) -> es_string_token_t {
        let bytes = strdup(path)!
        storage.append(UnsafeMutableRawPointer(bytes))
        return es_string_token_t(length: path.utf8.count, data: UnsafePointer(bytes))
    }
    func file(_ path: String, truncated: Bool = false) -> UnsafeMutablePointer<es_file_t> {
        let file = allocate(es_file_t.self)
        file.pointee.path = token(path)
        file.pointee.path_truncated = truncated
        return file
    }
    lazy var message: UnsafeMutablePointer<es_message_t> = {
        let m = allocate(es_message_t.self)
        m.pointee.action_type = ES_ACTION_TYPE_NOTIFY
        m.pointee.action.notify.result_type = ES_RESULT_TYPE_AUTH
        m.pointee.action.notify.result.auth = ES_AUTH_RESULT_ALLOW
        m.pointee.time = timespec(tv_sec: 1_700_000_000, tv_nsec: 250_000_000)
        let process = allocate(es_process_t.self)
        process.pointee.executable = file("/bin/chmod")
        process.pointee.signing_id = token("com.apple.chmod")
        process.pointee.team_id = token("A1B2C3D4E5")
        process.pointee.audit_token.val.5 = 4242 // PID in the synthetic Darwin audit token
        m.pointee.process = process
        return m
    }()
    func event() -> FileActivity? { EndpointEvents.decode(UnsafePointer(message)) }
}

final class EndpointEventsTests: XCTestCase {
    let directory = "/Library/Application Support/MacState/state"
    var target: String { directory + "/managed.json" }

    func testModeChangeCopiesActorAndTimeAndOnlyExposesExecutableName() throws {
        let f = Fixture()
        f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_SETMODE
        f.message.pointee.event.setmode.target = f.file(target)
        f.message.pointee.event.setmode.mode = 0o644
        let record = try XCTUnwrap(f.event())
        XCTAssertEqual(record.operation, .permissions)
        XCTAssertEqual(record.mode, "0644")
        XCTAssertEqual(record.process, "chmod")
        XCTAssertEqual(record.pid, 4242)
        XCTAssertEqual(record.signingIdentifier, "com.apple.chmod")
        XCTAssertEqual(record.teamIdentifier, "A1B2C3D4E5")
        XCTAssertEqual(record.time.timeIntervalSince1970, 1_700_000_000.25)
        let json = String(decoding: try JSONEncoder().encode(record), as: UTF8.self)
        XCTAssertFalse(json.contains("/bin"))
        XCTAssertFalse(json.contains("managed.json"))
        XCTAssertTrue(json.contains("com.apple.chmod"))
    }

    func testRejectsNonTargetsTruncatedPathsDeniedActionsAndUnsubscribedEvents() throws {
        let f = Fixture()
        f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_WRITE
        for path in [target + ".backup", "/tmp/managed.json", target.uppercased(), directory] {
            f.message.pointee.event.write.target = f.file(path)
            XCTAssertNil(f.event(), path)
        }
        f.message.pointee.event.write.target = f.file(target, truncated: true)
        XCTAssertNil(f.event())
        f.message.pointee.event.write.target = f.file("/System/Volumes/Data" + target)
        XCTAssertEqual(f.event()?.operation, .write)
        f.message.pointee.action.notify.result.auth = ES_AUTH_RESULT_DENY
        XCTAssertNil(f.event())
        f.message.pointee.action_type = ES_ACTION_TYPE_AUTH
        XCTAssertNil(f.event())
        f.message.pointee.action_type = ES_ACTION_TYPE_NOTIFY
        f.message.pointee.action.notify.result.auth = ES_AUTH_RESULT_ALLOW
        f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_OPEN
        XCTAssertNil(f.event())
    }

    func testAtomicReplacementMatchesExistingDestinationAndRenameAwayMatchesSource() {
        let f = Fixture()
        f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_RENAME
        f.message.pointee.process.pointee.executable = f.file("/Library/PrivilegedHelperTools/dev.macstate.macstated")
        f.message.pointee.event.rename.source = f.file(directory + "/.temporary")
        f.message.pointee.event.rename.destination_type = ES_DESTINATION_TYPE_EXISTING_FILE
        f.message.pointee.event.rename.destination.existing_file = f.file(target)
        XCTAssertEqual(f.event()?.operation, .replaced)
        XCTAssertEqual(f.event()?.process, "dev.macstate.macstated")
        f.message.pointee.event.rename.destination.existing_file = f.file(target + ".bak")
        XCTAssertNil(f.event())
        f.message.pointee.event.rename.source = f.file(target)
        XCTAssertEqual(f.event()?.operation, .renamedAway)
    }

    func testRenameIntoMissingTargetMatchesBothDirectoryAndTokenLength() {
        let f = Fixture()
        f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_RENAME
        f.message.pointee.event.rename.source = f.file("/tmp/other")
        f.message.pointee.event.rename.destination_type = ES_DESTINATION_TYPE_NEW_PATH
        f.message.pointee.event.rename.destination.new_path.dir = f.file(directory)
        f.message.pointee.event.rename.destination.new_path.filename = f.token("managed.json.tmp")
        XCTAssertNil(f.event())
        f.message.pointee.event.rename.destination.new_path.filename.length = "managed.json".utf8.count
        XCTAssertEqual(f.event()?.operation, .renamedIn)
        f.message.pointee.event.rename.destination.new_path.dir = f.file(directory, truncated: true)
        XCTAssertNil(f.event())
        f.message.pointee.event.rename.destination.new_path.dir = f.file("/tmp")
        XCTAssertNil(f.event())
    }

    func testCreateTruncateOwnerAndRemovalAndUncertainProcessName() {
        let f = Fixture()
        f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_CREATE
        f.message.pointee.event.create.destination_type = ES_DESTINATION_TYPE_EXISTING_FILE
        f.message.pointee.event.create.destination.existing_file = f.file(target)
        XCTAssertEqual(f.event()?.operation, .created)
        f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_TRUNCATE
        f.message.pointee.event.truncate.target = f.file(target)
        XCTAssertEqual(f.event()?.operation, .truncated)
        f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_SETOWNER
        f.message.pointee.event.setowner.target = f.file(target)
        XCTAssertEqual(f.event()?.operation, .ownership)
        f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_UNLINK
        f.message.pointee.event.unlink.target = f.file(target)
        f.message.pointee.process.pointee.executable = f.file("/bin/unreliable", truncated: true)
        XCTAssertEqual(f.event()?.operation, .removed)
        XCTAssertEqual(f.event()?.process, "Unknown")
        XCTAssertEqual(f.event()?.signingIdentifier, "com.apple.chmod")
        XCTAssertEqual(f.event()?.teamIdentifier, "A1B2C3D4E5")
    }

    func testSnapshotIsBoundedNewestFirstAndRoundTripsWithoutESStorage() throws {
        let history = ActivityHistory()
        for i in 1...103 {
            let f = Fixture()
            f.message.pointee.event_type = ES_EVENT_TYPE_NOTIFY_WRITE
            f.message.pointee.event.write.target = f.file(target)
            f.message.pointee.time.tv_sec = i
            history.append(try XCTUnwrap(f.event()))
        }
        let snapshot = MonitorSnapshot(state: .monitoring, events: history.recent(), historyPersistent: false)
        let decoded = try JSONDecoder().decode(MonitorSnapshot.self, from: JSONEncoder().encode(snapshot))
        XCTAssertEqual(decoded.events.count, 100)
        XCTAssertEqual(decoded.events.first?.time.timeIntervalSince1970, 103.25)
        XCTAssertEqual(decoded.events.last?.time.timeIntervalSince1970, 4.25)
        XCTAssertEqual(decoded.events.first?.process, "chmod")
        XCTAssertEqual(decoded, snapshot)
    }

    func testHistoryFromBeforeCodeIdentityFieldsStillDecodes() throws {
        let data = Data(#"{"id":"00000000-0000-0000-0000-000000000001","time":0,"operation":"write","process":"chmod","pid":4242}"#.utf8)
        let event = try JSONDecoder().decode(FileActivity.self, from: data)
        XCTAssertEqual(event.process, "chmod")
        XCTAssertEqual(event.pid, 4242)
        XCTAssertNil(event.signingIdentifier)
        XCTAssertNil(event.teamIdentifier)
    }
}
