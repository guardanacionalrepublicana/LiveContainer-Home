import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

// The approval is a local operating control. Guest apps share the host's
// sandbox, so neither this file nor the Keychain is a boundary against a
// malicious guest. See HomeTests/DEVICE.md and the README.
struct LCTestRequest: Codable, Equatable {
    let id: String
    let email: String
    let reason: String
    let model: String
    let osVersion: String
    let vendorID: String
    let requestedAt: String
}

struct LCTestRecord: Codable, Equatable {
    let formatVersion: Int
    let bundleName: String
    var isTestApp: Bool
    var request: LCTestRequest?
    var approvedRequestID: String?
    var deniedRequestID: String?

    static func empty(bundleName: String) -> Self {
        Self(formatVersion: 1, bundleName: bundleName, isTestApp: false,
             request: nil, approvedRequestID: nil, deniedRequestID: nil)
    }

    var active: Bool {
        guard isTestApp, let request else { return false }
        return request.id == approvedRequestID
    }
}

enum LCTestError: LocalizedError {
    case missingApp, invalidRecord, changed, storage, keychain, invalidCode
    case wrongCode, locked, invalidRequest

    var errorDescription: String? {
        switch self {
        case .missingApp: return "lc.test.errorMissingApp".loc
        case .invalidRecord: return "lc.test.errorInvalidRecord".loc
        case .changed: return "lc.test.errorChanged".loc
        case .storage: return "lc.test.errorStorage".loc
        case .keychain: return "lc.test.errorKeychain".loc
        case .invalidCode: return "lc.test.errorInvalidCode".loc
        case .wrongCode: return "lc.test.errorWrongCode".loc
        case .locked: return "lc.test.errorLocked".loc
        case .invalidRequest: return "lc.test.errorInvalidRequest".loc
        }
    }
}

struct LCTestStore {
    let directory: URL

    private var file: URL { directory.appendingPathComponent("LCTestSpoof.plist") }
    private var lockFile: URL { directory.appendingPathComponent("LCTestSpoof.lock") }

    func read() throws -> LCTestRecord {
        guard FileManager.default.fileExists(atPath: file.path) else {
            return .empty(bundleName: directory.lastPathComponent)
        }
        do {
            let record = try PropertyListDecoder().decode(LCTestRecord.self, from: Data(contentsOf: file))
            guard record.formatVersion == 1, record.bundleName == directory.lastPathComponent else {
                throw LCTestError.invalidRecord
            }
            return record
        } catch {
            throw LCTestError.invalidRecord
        }
    }

    func write(_ record: LCTestRecord, replacing expected: LCTestRecord) throws {
        // A separate lock file serializes writes from multiple LC instances.
        let descriptor = open(lockFile.path, O_CREAT | O_RDWR, mode_t(0o600))
        guard descriptor >= 0 else { throw LCTestError.storage }
        defer { close(descriptor) }
        guard flock(descriptor, LOCK_EX) == 0 else { throw LCTestError.storage }
        defer { _ = flock(descriptor, LOCK_UN) }
        guard try read() == expected else { throw LCTestError.changed }
        guard record.formatVersion == 1, record.bundleName == directory.lastPathComponent else {
            throw LCTestError.invalidRecord
        }
        do {
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            try encoder.encode(record).write(to: file, options: .atomic)
            guard try read() == record else { throw LCTestError.storage }
        } catch let error as LCTestError {
            throw error
        } catch {
            throw LCTestError.storage
        }
    }
}

