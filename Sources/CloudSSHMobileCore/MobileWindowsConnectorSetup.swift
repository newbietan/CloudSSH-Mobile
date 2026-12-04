import Foundation

/// Owns the private source of a personalized setup ZIP while the system exports it.
public final class MobileWindowsConnectorSetup: Sendable {
    public static let maximumBytes = 16 * 1024 * 1024

    public let fileURL: URL
    public let filename: String
    public let byteCount: Int
    public let isUnsignedPreview: Bool
    private let directory: URL

    fileprivate init(directory: URL, metadata: MobileWindowsConnectorSetupContract.Archive) {
        self.directory = directory
        fileURL = directory.appendingPathComponent(metadata.filename, isDirectory: false)
        filename = metadata.filename
        byteCount = metadata.length
        isUnsignedPreview = metadata.preview
    }

    deinit { try? FileManager.default.removeItem(at: directory) }
}

extension CloudMobileAPI {
    public func downloadWindowsConnectorSetup(device: MobileDeviceIdentity, profileID: String,
                                              revision: Int) async throws -> MobileWindowsConnectorSetup {
        let request = try await MobileWindowsConnectorSetupContract.request(
            instance: instance, device: device, profileID: profileID, revision: revision
        )
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        // The Worker first validates a bounded generic installer download before returning the ZIP.
        configuration.timeoutIntervalForRequest = 55
        configuration.timeoutIntervalForResource = 90
        let network = URLSession(configuration: configuration, delegate: RejectRedirects(), delegateQueue: nil)
        defer { network.invalidateAndCancel() }

        do {
            let (bytes, response) = try await network.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.url == request.url else {
                throw MobileCloudError.invalidResponse
            }
            if http.statusCode != 200 {
                if let access = device.access, http.statusCode == 401,
                   (http.mimeType != "application/json" || http.value(forHTTPHeaderField: "WWW-Authenticate") != nil) {
                    await access.reject(request.value(forHTTPHeaderField: "Authorization").map { String($0.dropFirst(7)) })
                    throw MobileCloudError.accessRequired
                }
                throw try await MobileWindowsConnectorSetupContract.responseError(http, bytes: bytes)
            }
            let metadata = try MobileWindowsConnectorSetupContract.archive(http, profileID: profileID)
            return try await MobileWindowsConnectorSetupContract.stage(bytes, metadata: metadata)
        } catch let issue as MobileCloudError { throw issue }
        catch {
            try Task.checkCancellation()
            throw MobileCloudError.network
        }
    }
}

package enum MobileWindowsConnectorSetupContract {
    package struct Archive {
        package let filename: String
        package let length: Int
        package let preview: Bool
    }

    private struct Revision: Encodable { let revision: Int }
    private struct ErrorBody: Decodable { let code: String }

    package static func request(instance: CloudSSHInstanceOrigin, device: MobileDeviceIdentity, profileID: String,
                                revision: Int) async throws -> URLRequest {
        guard device.instance == instance else { throw MobileCloudError.unsupportedServer }
        let unsigned = try request(instance: instance, profileID: profileID, revision: revision)
        guard let url = unsigned.url?.absoluteString, let body = unsigned.httpBody else { throw MobileCloudError.invalidResponse }
        return try await device.authenticate(unsigned, target: String(url.dropFirst(instance.value.count)), body: body)
    }

    package static func request(instance: CloudSSHInstanceOrigin, profileID: String, revision: Int,
                                authorize: ((String, String, Data) throws -> String)? = nil) throws -> URLRequest {
        guard MobileWindowsProfileContract.validID(profileID),
              (1...9_007_199_254_740_991).contains(revision) else { throw MobileCloudError.unsupportedServer }
        let target = "/api/mobile/v1/data/windows-profiles/\(profileID)/connector-setup"
        guard let url = URL(string: instance.value + target) else { throw MobileCloudError.invalidResponse }
        let body = try JSONEncoder().encode(Revision(revision: revision))
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/zip", forHTTPHeaderField: "Accept")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        if let authorize { request.setValue(try authorize("POST", target, body), forHTTPHeaderField: "Authorization") }
        return request
    }

    package static func archive(_ response: HTTPURLResponse, profileID: String) throws -> Archive {
        guard MobileWindowsProfileContract.validID(profileID) else { throw MobileCloudError.invalidResponse }
        let filename = "cloudssh-windows-setup-\(profileID.prefix(8)).zip"
        let build = response.value(forHTTPHeaderField: "X-CloudSSH-Connector-Build")
        let encoding = response.value(forHTTPHeaderField: "Content-Encoding")
        guard response.statusCode == 200, response.mimeType == "application/zip",
              encoding == nil || encoding == "identity",
              build == nil || build == "test-unsigned",
              response.value(forHTTPHeaderField: "Content-Disposition") == "attachment; filename=\"\(filename)\"",
              let lengthHeader = response.value(forHTTPHeaderField: "Content-Length"),
              let length = Int(lengthHeader), String(length) == lengthHeader,
              (1024...MobileWindowsConnectorSetup.maximumBytes).contains(length) else {
            throw MobileCloudError.invalidResponse
        }
        return .init(filename: filename, length: length, preview: build == "test-unsigned")
    }

    fileprivate static func responseError<Bytes: AsyncSequence>(_ response: HTTPURLResponse,
                                                              bytes: Bytes) async throws -> MobileCloudError
    where Bytes.Element == UInt8 {
        guard response.mimeType == "application/json", response.expectedContentLength <= 4096 else {
            return response.statusCode == 404 || response.statusCode == 403 ||
                (300..<400).contains(response.statusCode) ? .unavailable : .invalidResponse
        }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 4096 else { return .invalidResponse }
            data.append(byte)
        }
        let code = (try? JSONDecoder().decode(ErrorBody.self, from: data))?.code
        switch (response.statusCode, code) {
        case (401, "device_unbound"), (403, "device_unbound"), (401, "unauthorized"): return .unauthorized
        case (401, "access_required"): return .accessRequired
        case (403, "invalid_proof"): return .invalidProof
        case (409, _), (404, "not_found"): return .serverChanged
        case (429, _): return .rateLimited
        case (503, _), (404, "mobile_api_unavailable"): return .unavailable
        default: return .rejected
        }
    }

    package static func stage<Bytes: AsyncSequence>(_ bytes: Bytes, metadata: Archive) async throws -> MobileWindowsConnectorSetup
    where Bytes.Element == UInt8 {
        let folder: URL
        do { folder = try makePrivateDirectory() } catch { throw MobileCloudError.rejected }
        let archive = MobileWindowsConnectorSetup(directory: folder, metadata: metadata)
        let file = FileManager.default
        var protection: [FileAttributeKey: Any] = [.posixPermissions: 0o600]
        #if os(iOS)
        protection[.protectionKey] = FileProtectionType.complete
        #endif
        guard file.createFile(atPath: archive.fileURL.path, contents: nil, attributes: protection) else {
            throw MobileCloudError.rejected
        }

        let writer: FileHandle
        do { writer = try FileHandle(forWritingTo: archive.fileURL) } catch { throw MobileCloudError.rejected }
        defer { try? writer.close() }
        var buffer = Data(capacity: 64 * 1024)
        var prefix: [UInt8] = []
        var trailer: [UInt8] = []
        var received = 0
        for try await byte in bytes {
            guard received < metadata.length else { throw MobileCloudError.invalidResponse }
            if received < 4 { prefix.append(byte) }
            if received >= metadata.length - 22 { trailer.append(byte) }
            buffer.append(byte)
            received += 1
            if buffer.count == 64 * 1024 {
                try Task.checkCancellation()
                do { try writer.write(contentsOf: buffer) } catch { throw MobileCloudError.rejected }
                buffer.removeAll(keepingCapacity: true)
            }
        }
        try Task.checkCancellation()
        guard received == metadata.length, prefix == [0x50, 0x4b, 0x03, 0x04], validTrailer(trailer, archiveLength: metadata.length) else {
            throw MobileCloudError.invalidResponse
        }
        do {
            if !buffer.isEmpty { try writer.write(contentsOf: buffer) }
            try writer.close()
        } catch { throw MobileCloudError.rejected }
        return archive
    }

    private static func validTrailer(_ bytes: [UInt8], archiveLength: Int) -> Bool {
        // The Worker emits a one-disk ZIP32 with the three fixed installer members and one binding.
        guard bytes.count == 22, bytes.prefix(12).elementsEqual([0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 4, 0, 4, 0]),
              bytes.suffix(2).elementsEqual([0, 0]) else { return false }
        let length = littleEndianZIPWord(bytes, at: 12)
        let start = littleEndianZIPWord(bytes, at: 16)
        return start >= 30 && length >= 4 * 46 && length + start == archiveLength - 22
    }

    private static func littleEndianZIPWord(_ bytes: [UInt8], at index: Int) -> Int {
        Int(bytes[index]) | (Int(bytes[index + 1]) << 8) | (Int(bytes[index + 2]) << 16) | (Int(bytes[index + 3]) << 24)
    }

    private static let root: Result<URL, any Error> = Result {
        let file = FileManager.default
        var folder = file.temporaryDirectory.appendingPathComponent("CloudSSH-Connector-Setup-v1", isDirectory: true)
        if file.fileExists(atPath: folder.path) { try file.removeItem(at: folder) }
        try file.createDirectory(at: folder, withIntermediateDirectories: false, attributes: directoryProtection)
        var attributes = URLResourceValues()
        attributes.isExcludedFromBackup = true
        try folder.setResourceValues(attributes)
        return folder
    }

    private static func makePrivateDirectory() throws -> URL {
        let result = try root.get().appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: result, withIntermediateDirectories: false, attributes: directoryProtection)
        return result
    }

    private static var directoryProtection: [FileAttributeKey: Any] {
        var attributes: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS)
        attributes[.protectionKey] = FileProtectionType.complete
        #endif
        return attributes
    }
}
