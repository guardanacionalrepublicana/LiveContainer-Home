import Foundation

// The app supplies this localization helper; the portable test uses the keys.
extension String { var loc: String { self } }

@main struct TestProfileStore {
    static func main() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let first = root.appendingPathComponent("First.app")
        let second = root.appendingPathComponent("Second.app")
        try FileManager.default.createDirectory(at: first, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: second, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = LCTestStore(directory: first)
        let initial = try store.read()
        precondition(!initial.isTestApp && !initial.active)

        var classified = initial
        classified.isTestApp = true
        try store.write(classified, replacing: initial)
        do {
            try store.write(initial, replacing: initial)
            preconditionFailure("stale data overwrote a newer change")
        } catch LCTestError.changed { }

        let request = LCTestRequest(id: UUID().uuidString, email: "tester@example.com", reason: "QA",
                                    model: "iPhone19,7", osVersion: "18.1", vendorID: UUID().uuidString,
                                    requestedAt: "2026-12-24T00:00:00Z")
        var pending = classified
        pending.request = request
        try store.write(pending, replacing: classified)
        precondition(!pending.active)
        var approved = pending
        approved.approvedRequestID = request.id
        try store.write(approved, replacing: pending)
        let persisted = try store.read()
        precondition(persisted.active && persisted.request == request)

        let data = try Data(contentsOf: first.appendingPathComponent("LCTestSpoof.plist"))
        let dictionary = try PropertyListSerialization.propertyList(from: data, format: nil) as! [String: Any]
        let requestFields = dictionary["request"] as! [String: Any]
        precondition(dictionary["approvedRequestID"] as? String == request.id)
        precondition(requestFields["model"] as? String == "iPhone19,7")
        precondition(requestFields["osVersion"] as? String == "18.1")

        var changedRequest = approved
        changedRequest.request = LCTestRequest(id: UUID().uuidString, email: request.email, reason: "Different test",
                                               model: request.model, osVersion: request.osVersion,
                                               vendorID: request.vendorID, requestedAt: request.requestedAt)
        precondition(!changedRequest.active) // The old approval cannot approve a new request.
        try store.write(changedRequest, replacing: approved)
        var revoked = changedRequest
        revoked.isTestApp = false
        precondition(!revoked.active)
        try store.write(revoked, replacing: changedRequest)

        try data.write(to: second.appendingPathComponent("LCTestSpoof.plist"))
        do {
            _ = try LCTestStore(directory: second).read()
            preconditionFailure("a record was accepted for a different installation")
        } catch LCTestError.invalidRecord { }
        try Data("broken".utf8).write(to: first.appendingPathComponent("LCTestSpoof.plist"))
        do {
            _ = try store.read()
            preconditionFailure("a corrupt record was accepted")
        } catch LCTestError.invalidRecord { }
        print("OK: test classification, request binding, revocation, conflicts and corrupt records")
    }
}
