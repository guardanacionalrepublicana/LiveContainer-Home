import CommonCrypto
import Darwin
import Foundation
import Security
import SwiftUI

private extension LCTestStore {
    init(model: LCAppModel) throws {
        guard !model.isSigningInProgress, !model.appInfo.autoSaveDisabled,
              let path = model.appInfo.bundlePath(), !path.isEmpty else {
            throw LCTestError.missingApp
        }
        self.init(directory: URL(fileURLWithPath: path, isDirectory: true))
    }
}

private enum LCTestAdminCode {
    private struct Credential: Codable { let salt: Data; let digest: Data }
    private static let service = "org.livecontainer.home.test-admin.v1"
    private static let account = "local-admin"
    private static let failuresKey = "LCTestAdminFailures"
    private static let lockKey = "LCTestAdminLockUntil"
    private static let rounds: UInt32 = 120_000

    private static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    static func valid(_ code: String) -> Bool {
        code.utf8.count == 8 && code.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0)
        }
    }

    private static func stored() throws -> Credential? {
        var attributes = query
        attributes[kSecReturnData as String] = true
        attributes[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let bytes = item as? Data,
              let value = try? PropertyListDecoder().decode(Credential.self, from: bytes),
              value.salt.count == 16, value.digest.count == 32 else { throw LCTestError.keychain }
        return value
    }

    static func configured() throws -> Bool { try stored() != nil }

    private static func derive(_ code: String, salt: Data) throws -> Data {
        var result = Data(count: 32)
        let password = Array(code.utf8CString)
        let status = password.withUnsafeBufferPointer { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                result.withUnsafeMutableBytes { output in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), passwordBytes.baseAddress,
                                         passwordBytes.count - 1,
                                         saltBytes.bindMemory(to: UInt8.self).baseAddress, saltBytes.count,
                                         CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), rounds,
                                         output.bindMemory(to: UInt8.self).baseAddress, output.count)
                }
            }
        }
        guard status == kCCSuccess else { throw LCTestError.keychain }
        return result
    }

    private static func credential(for code: String) throws -> Data {
        guard valid(code) else { throw LCTestError.invalidCode }
        var salt = Data(count: 16)
        let status = salt.withUnsafeMutableBytes { bytes in
            SecRandomCopyBytes(kSecRandomDefault, bytes.count, bytes.baseAddress!)
        }
        guard status == errSecSuccess else { throw LCTestError.keychain }
        return try PropertyListEncoder().encode(Credential(salt: salt, digest: derive(code, salt: salt)))
    }

    static func create(_ code: String) throws {
        let data = try credential(for: code)
        var attributes = query
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess else { throw LCTestError.keychain }
    }

    static func verify(_ code: String) throws {
        let defaults = UserDefaults.standard
        guard Date().timeIntervalSince1970 >= defaults.double(forKey: lockKey) else { throw LCTestError.locked }
        guard let value = try stored() else { throw LCTestError.keychain }
        let candidate = try derive(code, salt: value.salt)
        var difference: UInt8 = 0
        for (a, b) in zip(candidate, value.digest) { difference |= a ^ b }
        guard difference == 0 else {
            let failures = defaults.integer(forKey: failuresKey) + 1
            if failures >= 5 {
                defaults.set(Date().timeIntervalSince1970 + 60, forKey: lockKey)
                defaults.set(0, forKey: failuresKey)
            } else {
                defaults.set(failures, forKey: failuresKey)
            }
            throw LCTestError.wrongCode
        }
        defaults.removeObject(forKey: failuresKey)
        defaults.removeObject(forKey: lockKey)
    }

    static func change(from old: String, to new: String) throws {
        try verify(old)
        let data = try credential(for: new)
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        guard status == errSecSuccess else { throw LCTestError.keychain }
    }
}

struct LCTestSpoofEntry: View {
    @ObservedObject var model: LCAppModel

    var body: some View {
        Section {
            NavigationLink {
                LCTestSpoofView(model: model)
            } label: {
                Label("lc.test.title".loc, systemImage: "iphone.badge.checkmark")
            }
        } footer: {
            Text("lc.test.entryHint".loc)
        }
    }
}

private struct LCTestSpoofView: View {
    @ObservedObject var model: LCAppModel
    @Environment(\.scenePhase) private var phase
    @State private var record: LCTestRecord?
    @State private var configured = false
    @State private var adminCode = ""
    @State private var newCode = ""
    @State private var confirmCode = ""
    @State private var email = ""
    @State private var reason = ""
    @State private var selectedModel: LCDeviceProfile = .proMax18
    @State private var osVersion = ""
    @State private var message = ""
    @State private var showMessage = false

    var body: some View {
        Form {
            Section {
                Text("lc.test.boundary".loc)
                    .font(.footnote)
                Text("lc.test.restart".loc)
                    .font(.footnote)
            } header: {
                Text("lc.test.title".loc)
            }

            Section {
                if configured {
                    SecureField("lc.test.adminCode".loc, text: $adminCode)
                        .textInputAutocapitalization(.never)
                        .disableAutocorrection(true)
                    DisclosureGroup("lc.test.changeCode".loc) {
                        codeFields
                        Button("lc.test.saveNewCode".loc) { changeCode() }
                    }
                } else {
                    Text("lc.test.createCodeHint".loc).font(.footnote)
                    codeFields
                    Button("lc.test.createCode".loc) { createCode() }
                }
            } header: {
                Text("lc.test.admin".loc)
            } footer: {
                Text("lc.test.codeHint".loc)
            }

            if let current = record {
                Section {
                    Label(current.isTestApp ? "lc.test.isTest".loc : "lc.test.notTest".loc,
                          systemImage: current.isTestApp ? "checkmark.shield" : "lock.shield")
                    Button(current.isTestApp ? "lc.test.unmark".loc : "lc.test.mark".loc) {
                        setTestApp(!current.isTestApp)
                    }
                    .disabled(!configured)
                } header: {
                    Text("lc.test.classification".loc)
                } footer: {
                    Text("lc.test.classificationHint".loc)
                }

                if current.isTestApp {
                    requestSection(current)
                    Section {
                        TextField("lc.test.email".loc, text: $email)
                            .keyboardType(.emailAddress)
                            .textInputAutocapitalization(.never)
                            .disableAutocorrection(true)
                        TextField("lc.test.reason".loc, text: $reason)
                        Picker("lc.test.model".loc, selection: $selectedModel) {
                            ForEach(LCDeviceProfile.allCases.filter { $0 != .real }, id: \.self) { item in
                                Text(verbatim: item.menuName ?? item.rawValue).tag(item)
                            }
                        }
                        TextField("lc.test.osVersion".loc, text: $osVersion)
                            .keyboardType(.numbersAndPunctuation)
                        Button("lc.test.request".loc) { submitRequest() }
                    } header: {
                        Text("lc.test.newRequest".loc)
                    } footer: {
                        Text("lc.test.requestHint".loc)
                    }
                }
            } else {
                Text("lc.test.unavailable".loc)
            }
        }
        .navigationTitle("lc.test.title".loc)
        .disabled(model.isSigningInProgress)
        .alert("lc.test.message".loc, isPresented: $showMessage) {
            Button("OK", role: .cancel) { }
        } message: {
            Text(verbatim: message)
        }
        .onAppear { refresh() }
        .onChange(of: phase) { if $0 == .active { refresh() } }
    }

    private var codeFields: some View {
        Group {
            SecureField("lc.test.newCode".loc, text: $newCode)
                .textInputAutocapitalization(.never)
                .disableAutocorrection(true)
            SecureField("lc.test.confirmCode".loc, text: $confirmCode)
                .textInputAutocapitalization(.never)
                .disableAutocorrection(true)
        }
    }

    @ViewBuilder private func requestSection(_ current: LCTestRecord) -> some View {
        if let request = current.request {
            Section {
                Text(current.active ? "lc.test.active".loc :
                     (current.deniedRequestID == request.id ? "lc.test.denied".loc : "lc.test.pending".loc))
                    .fontWeight(.semibold)
                LabeledContentCompat("lc.test.email".loc, value: request.email)
                LabeledContentCompat("lc.test.reason".loc, value: request.reason)
                LabeledContentCompat("lc.test.model".loc, value: LCDeviceProfile(saved: request.model).menuName ?? request.model)
                LabeledContentCompat("lc.test.osVersion".loc, value: request.osVersion)
                LabeledContentCompat("lc.test.vendorID".loc, value: request.vendorID)
                LabeledContentCompat("lc.test.requestedAt".loc, value: request.requestedAt)
                if current.active {
                    Button("lc.test.revoke".loc, role: .destructive) { decide(approve: false) }
                } else if current.deniedRequestID != request.id {
                    Button("lc.test.approve".loc) { decide(approve: true) }
                    Button("lc.test.deny".loc, role: .destructive) { decide(approve: false) }
                }
            } header: {
                Text("lc.test.currentRequest".loc)
            } footer: {
                Text("lc.test.localOnly".loc)
            }
        }
    }

    private func refresh() {
        do {
            configured = try LCTestAdminCode.configured()
            record = try LCTestStore(model: model).read()
        } catch {
            record = nil
            present(error)
        }
    }

    private func present(_ error: Error) {
        message = error.localizedDescription
        showMessage = true
    }

    private func save(_ updated: LCTestRecord, replacing current: LCTestRecord) throws {
        try LCTestStore(model: model).write(updated, replacing: current)
        record = updated
    }

    private func createCode() {
        do {
            guard newCode == confirmCode else { throw LCTestError.invalidCode }
            try LCTestAdminCode.create(newCode)
            newCode = ""; confirmCode = ""; configured = true
        } catch { present(error) }
    }

    private func changeCode() {
        do {
            guard newCode == confirmCode else { throw LCTestError.invalidCode }
            try LCTestAdminCode.change(from: adminCode, to: newCode)
            adminCode = ""; newCode = ""; confirmCode = ""
            message = "lc.test.codeChanged".loc; showMessage = true
        } catch { adminCode = ""; present(error) }
    }

    private func setTestApp(_ value: Bool) {
        do {
            try LCTestAdminCode.verify(adminCode)
            guard let current = record else { throw LCTestError.invalidRecord }
            var updated = current
            updated.isTestApp = value
            // Reclassification always invalidates earlier requests and approvals.
            updated.request = nil; updated.approvedRequestID = nil; updated.deniedRequestID = nil
            try save(updated, replacing: current)
            adminCode = ""
        } catch { adminCode = ""; present(error); refreshAfterConflict(error) }
    }

    private static func validVersion(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard (2...3).contains(parts.count), let first = Int(parts[0]), first >= 10 else { return false }
        return parts.allSatisfy { part in
            (1...2).contains(part.utf8.count) && part.utf8.allSatisfy { (48...57).contains($0) }
        }
    }

    private func submitRequest() {
        do {
            guard let current = record, current.isTestApp else { throw LCTestError.invalidRequest }
            let cleanEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanReason = reason.trimmingCharacters(in: .whitespacesAndNewlines)
            let version = osVersion.trimmingCharacters(in: .whitespacesAndNewlines)
            let emailParts = cleanEmail.split(separator: "@", omittingEmptySubsequences: false)
            guard emailParts.count == 2, !emailParts[0].isEmpty, emailParts[1].contains("."),
                  cleanEmail.count <= 254, !cleanEmail.contains(where: { $0.isWhitespace }),
                  !cleanReason.isEmpty, cleanReason.count <= 500, Self.validVersion(version),
                  selectedModel != .real else { throw LCTestError.invalidRequest }
            let request = LCTestRequest(id: UUID().uuidString, email: cleanEmail, reason: cleanReason,
                                        model: selectedModel.rawValue, osVersion: version,
                                        vendorID: UUID().uuidString,
                                        requestedAt: ISO8601DateFormatter().string(from: Date()))
            var updated = current
            updated.request = request; updated.approvedRequestID = nil; updated.deniedRequestID = nil
            try save(updated, replacing: current)
            email = ""; reason = ""; osVersion = ""
        } catch { present(error); refreshAfterConflict(error) }
    }

    private func decide(approve: Bool) {
        do {
            try LCTestAdminCode.verify(adminCode)
            guard let current = record, current.isTestApp, let request = current.request else {
                throw LCTestError.invalidRequest
            }
            var updated = current
            updated.approvedRequestID = approve ? request.id : nil
            updated.deniedRequestID = approve ? nil : request.id
            try save(updated, replacing: current)
            adminCode = ""
        } catch { adminCode = ""; present(error); refreshAfterConflict(error) }
    }

    private func refreshAfterConflict(_ error: Error) {
        if let testError = error as? LCTestError, case .changed = testError {
            record = try? LCTestStore(model: model).read()
        }
    }
}

// LabeledContent itself is iOS 16+, while LiveContainer supports iOS 15.
private struct LabeledContentCompat: View {
    let title: String
    let value: String
    init(_ title: String, value: String) { self.title = title; self.value = value }
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(verbatim: title).font(.caption).foregroundColor(.secondary)
            Text(verbatim: value).textSelection(.enabled)
        }
    }
}
