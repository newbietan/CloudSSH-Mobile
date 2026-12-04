import CloudSSHDirectSSH
import SwiftUI
import UniformTypeIdentifiers
import UIKit

struct LocalFilesView: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model: LocalFileBrowser
    @State private var sort: SortField = .name
    @State private var ascending = true
    @State private var selection: Set<SFTPPath> = []
    @State private var selecting = false
    @State private var nameRequest: NameRequest?
    @State private var proposedName = ""
    @State private var deleteRequest: [SFTPDirectoryEntry] = []
    @State private var confirmDelete = false
    @State private var confirmClose = false
    @State private var importing = false
    @State private var export: FileExport?
    // The system picker can dismiss its sheet before reporting the result.
    @State private var activeExportID: UUID?

    init(session: DirectSSHSession) {
        _model = StateObject(wrappedValue: LocalFileBrowser(open: { try await session.openSFTP() }))
    }

    init(openShare: @escaping @MainActor () async throws -> any SFTPBrowserClient) {
        _model = StateObject(wrappedValue: LocalFileBrowser(usesDirectSFTP: false, open: openShare))
    }

    var body: some View {
        NavigationStack {
            List {
                if let directory = model.directory {
                    Section { breadcrumbs(directory.path) }
                    Section {
                        if directory.entries.isEmpty { Text("sftp.empty").foregroundStyle(.secondary) }
                        ForEach(directory.entries.sorted(by: comesBefore)) { entry in fileRow(entry) }
                        if directory.truncated { Text("sftp.truncated").foregroundStyle(.secondary) }
                    }
                }
                if let message = model.message {
                    Section {
                        Text(message).multilineTextAlignment(.center).frame(maxWidth: .infinity)
                    }
                }
            }
            .listStyle(.insetGrouped)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if model.busy || !model.completed.isEmpty || selecting { actionBar }
            }
            .navigationTitle("sftp.title")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("sftp.close") {
                        if model.hasPendingWork { confirmClose = true }
                        else { dismiss() }
                    }
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    if selecting {
                        Button("sftp.done", action: clearSelection)
                    } else {
                        addActions
                        browseActions
                    }
                }
            }
            .alert(model.completed.isEmpty ? "sftp.leaveConfirm" : "sftp.unsavedDownloads", isPresented: $confirmClose) {
                Button("sftp.leaveNow", role: .destructive) { model.stop(); dismiss() }
                Button("common.cancel", role: .cancel) {}
            }
            .alert(nameRequest?.title ?? "sftp.filename", isPresented: Binding(
                get: { nameRequest != nil }, set: { if !$0 { nameRequest = nil } }
            ), presenting: nameRequest) { request in
                TextField("sftp.filename", text: $proposedName).autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("sftp.confirm") { model.applyName(request, name: proposedName) }
                    .disabled(proposedName.isEmpty)
                Button("common.cancel", role: .cancel) {}
            }
            .alert("sftp.deleteConfirm", isPresented: $confirmDelete) {
                Button("sftp.delete", role: .destructive) {
                    model.remove(deleteRequest)
                    clearSelection()
                }
                Button("common.cancel", role: .cancel) {}
            } message: {
                Text(deleteRequest.contains { $0.info.kind == .directory } ? "sftp.deleteContents" : "sftp.deleteFiles")
            }
            .confirmationDialog("sftp.conflict", isPresented: Binding(
                get: { model.conflict != nil }, set: { showing in
                    guard !showing, let current = model.conflict?.id else { return }
                    Task { @MainActor in
                        // Menu actions clear the conflict before a system-driven dismissal is handled.
                        guard model.conflict?.id == current else { return }
                        model.resolveConflict(nil)
                    }
                }
            ), titleVisibility: .visible, presenting: model.conflict) { conflict in
                if conflict.existing.kind == .regular {
                    if conflict.canResume {
                        Button("sftp.resumeUpload") { model.resolveConflict(.resume(existing: conflict.existing)) }
                    }
                    Button("sftp.replace", role: .destructive) {
                        model.resolveConflict(.replace(existing: conflict.existing))
                    }
                }
                Button("sftp.skip", role: .cancel) { model.resolveConflict(nil) }
            } message: { conflict in
                Text(verbatim: conflict.job.path.name)
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.item], allowsMultipleSelection: true) { result in
                switch result {
                case .success(let urls): model.upload(urls)
                case .failure(let error):
                    if (error as? CocoaError)?.code != .userCancelled { model.reportLocalError() }
                }
            }
            .sheet(item: $model.editor, onDismiss: {
                if model.didEdit { model.browse(model.directory?.path) }
            }) { document in
                RemoteTextEditor(document: document.value, save: model.save)
            }
            .sheet(item: $export) { item in
                ExportToFiles(items: item.values) { outcome in
                    guard activeExportID == item.id else { return }
                    activeExportID = nil
                    model.finishExport(outcome, items: item.values)
                    export = nil
                }
            }
        }
        .interactiveDismissDisabled(model.hasPendingWork)
        .task { model.startIfNeeded() }
        .onDisappear {
            if !importing && export == nil && model.editor == nil { model.stop() }
        }
        .onChange(of: model.directory?.path) { _, _ in clearSelection() }
    }

    private var addActions: some View {
        Menu {
            Button("sftp.upload", systemImage: "square.and.arrow.up") { importing = true }
            Button("sftp.newFolder", systemImage: "folder.badge.plus") { askName(.folder) }
            Button("sftp.newFile", systemImage: "doc.badge.plus") { askName(.file) }
        } label: { Label("sftp.add", systemImage: "plus") }
        .disabled(model.busy || model.conflict != nil || model.directory == nil)
    }

    private var browseActions: some View {
        Menu {
            Button("sftp.select", systemImage: "checkmark.circle") { selecting = true }
                .disabled(model.directory?.entries.isEmpty != false)
            Menu {
                Picker("sftp.sort", selection: $sort) {
                    ForEach(SortField.allCases, id: \.self) { field in
                        Text(field.title).tag(field)
                    }
                }
                Button(ascending ? "sftp.descending" : "sftp.ascending",
                       systemImage: ascending ? "arrow.down" : "arrow.up") { ascending.toggle() }
            } label: { Label("sftp.sort", systemImage: "arrow.up.arrow.down") }
            Button("sftp.refresh", systemImage: "arrow.clockwise") { model.browse(model.directory?.path) }
        } label: { Label("sftp.actions", systemImage: "ellipsis.circle") }
        .disabled(model.busy || model.conflict != nil)
    }

    private func breadcrumbs(_ path: SFTPPath) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            if let parent = path.parent {
                ScrollView(.horizontal) {
                    HStack(spacing: 5) {
                        ForEach(ancestors(of: parent), id: \.self) { crumb in
                            Button { model.browse(crumb) } label: {
                                Text(verbatim: crumb.name)
                                    .font(.footnote.monospaced())
                                    .padding(.horizontal, 8)
                                    .frame(minHeight: 44)
                            }
                            .buttonStyle(.borderless)
                            .disabled(model.busy)
                            Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.tertiary)
                                .accessibilityHidden(true)
                        }
                    }
                }
                .scrollIndicators(.hidden)
                .defaultScrollAnchor(.trailing)
                .id(parent)
            }
            Text(verbatim: path.name)
                .font(.subheadline.monospaced().weight(.semibold))
                .lineLimit(1)
                .truncationMode(.middle)
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("sftp-directory")
        }
    }

    private func ancestors(of path: SFTPPath) -> [SFTPPath] {
        var result = [path]
        while let parent = result.last?.parent { result.append(parent) }
        return result.reversed()
    }

    private func fileRow(_ entry: SFTPDirectoryEntry) -> some View {
        Button {
            if selecting {
                if !selection.insert(entry.path).inserted { selection.remove(entry.path) }
            } else {
                model.activate(entry)
            }
        } label: {
            HStack(spacing: 12) {
                if selecting {
                    Image(systemName: selection.contains(entry.path) ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(Color.accentColor)
                        .accessibilityHidden(true)
                }
                Image(systemName: icon(for: entry.info.kind))
                    .font(.body.weight(.medium))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 24)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: entry.path.name).foregroundStyle(.primary).lineLimit(2)
                    entryDetail(entry)
                }
                Spacer(minLength: 0)
                if !selecting && entry.info.kind == .directory {
                    Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
            }
            .frame(minHeight: 44)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selection.contains(entry.path) ? .isSelected : [])
        .disabled(model.busy)
        .contextMenu {
            if entry.info.kind == .regular || entry.info.kind == .symbolicLink {
                Button("sftp.download", systemImage: "arrow.down.to.line") { model.download([entry]) }
                if entry.info.kind == .regular || model.usesDirectSFTP {
                    Button("sftp.editText", systemImage: "pencil.line") { model.openText(entry.path) }
                }
            }
            Button("sftp.rename", systemImage: "pencil") { askName(.rename(entry.path), defaultName: entry.path.name) }
            Button("sftp.delete", systemImage: "trash", role: .destructive) { askDelete([entry]) }
        }
    }

    private func entryDetail(_ entry: SFTPDirectoryEntry) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) {
                if let size = entry.info.size, entry.info.kind == .regular {
                    Text(size.formatted(.byteCount(style: .file)))
                }
                if let modification = entry.info.modifiedAtSeconds {
                    Text(Date(timeIntervalSince1970: TimeInterval(modification)), format: .dateTime.year().month().day())
                }
            }
            if let size = entry.info.size, entry.info.kind == .regular {
                Text(size.formatted(.byteCount(style: .file)))
            }
        }
        .font(.caption)
        .foregroundStyle(.secondary)
    }

    private var actionBar: some View {
        VStack(spacing: 10) {
            if let activity = model.activity {
                if let progress = model.progress, let total = progress.total, total > 0 {
                    ProgressView(value: Double(progress.processed), total: Double(total)) {
                        activityLabel(activity)
                    }
                } else {
                    ProgressView { activityLabel(activity) }
                }
                Button("sftp.cancelTransfer", role: .destructive, action: model.cancel).workspaceAction()
            } else if model.busy {
                CenteredProgress(title: "sftp.loading")
            } else {
                if !model.completed.isEmpty { exportActions }
                if selecting { selectionActions }
            }
        }
        .frame(maxWidth: 480)
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity)
        .background(.bar)
    }

    private func activityLabel(_ activity: LocalFileBrowser.Activity) -> some View {
        HStack {
            Text(activity.title).font(.subheadline.weight(.medium))
            Spacer()
            if let filename = model.activityName {
                Text(verbatim: filename).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }

    private var exportActions: some View {
        HStack(spacing: 10) {
            Button {
                let pendingExport = FileExport(values: model.completed)
                activeExportID = pendingExport.id
                export = pendingExport
            } label: {
                Label("sftp.saveToFiles", systemImage: "square.and.arrow.up")
            }
            .workspaceAction(prominent: true)
            Button("sftp.discardDownloads", systemImage: "xmark") { model.discardCompleted() }
                .labelStyle(.iconOnly)
                .workspaceAction()
        }
    }

    private var selectionActions: some View {
        let entries = model.directory?.entries.filter { selection.contains($0.path) }.sorted(by: comesBefore) ?? []
        let downloadable = entries.filter { $0.info.kind == .regular || $0.info.kind == .symbolicLink }
        return HStack(spacing: 10) {
            Button("sftp.download", systemImage: "arrow.down.to.line") {
                model.download(downloadable)
                clearSelection()
            }.disabled(downloadable.isEmpty)
            Button("sftp.delete", systemImage: "trash", role: .destructive) {
                askDelete(entries)
            }.disabled(entries.isEmpty)
        }
        .buttonStyle(.bordered)
    }

    private func askName(_ request: NameRequest, defaultName: String = "") {
        proposedName = defaultName
        nameRequest = request
    }

    private func askDelete(_ entries: [SFTPDirectoryEntry]) {
        deleteRequest = entries
        confirmDelete = true
    }

    private func clearSelection() { selection.removeAll(); selecting = false }

    private func icon(for kind: SFTPFileInfo.Kind) -> String {
        switch kind {
        case .directory: "folder"
        case .symbolicLink: "link"
        default: "doc"
        }
    }

    private func comesBefore(_ left: SFTPDirectoryEntry, _ right: SFTPDirectoryEntry) -> Bool {
        let lhsDirectory = left.info.kind == .directory
        let rhsDirectory = right.info.kind == .directory
        if lhsDirectory != rhsDirectory { return lhsDirectory }
        let order = switch sort {
        case .name: left.path.name.localizedStandardCompare(right.path.name)
        case .size: compare(left.info.size, right.info.size)
        case .date: compare(left.info.modifiedAtSeconds, right.info.modifiedAtSeconds)
        }
        if order == .orderedSame {
            return left.path.value.utf8.lexicographicallyPrecedes(right.path.value.utf8)
        }
        return ascending ? order == .orderedAscending : order == .orderedDescending
    }

    private func compare<T: Comparable>(_ left: T?, _ right: T?) -> ComparisonResult {
        switch (left, right) {
        case let (left?, right?): left == right ? .orderedSame : (left < right ? .orderedAscending : .orderedDescending)
        case (nil, .some): .orderedAscending
        case (.some, nil): .orderedDescending
        case (nil, nil): .orderedSame
        }
    }

    private enum SortField: CaseIterable {
        case name, size, date
        var title: LocalizedStringKey {
            switch self {
            case .name: "sftp.sortName"
            case .size: "sftp.sortSize"
            case .date: "sftp.sortDate"
            }
        }
    }
}

private enum NameRequest {
    case file, folder, rename(SFTPPath)

    var title: LocalizedStringKey {
        switch self {
        case .file: "sftp.newFile"
        case .folder: "sftp.newFolder"
        case .rename: "sftp.rename"
        }
    }
}

@MainActor
private final class LocalFileBrowser: ObservableObject {
    struct Editor: Identifiable {
        let id = UUID()
        let value: SFTPTextDocument
    }

    struct UploadJob {
        let source: URL
        let path: SFTPPath
    }

    struct UploadConflict {
        let id = UUID()
        let job: UploadJob
        let existing: SFTPFileInfo
        let canResume: Bool
    }

    enum Activity: Equatable {
        case downloading, uploading, checkingPrefix, verifying, deleting

        var title: LocalizedStringKey {
            switch self {
            case .downloading: "sftp.downloading"
            case .uploading: "sftp.uploading"
            case .checkingPrefix: "sftp.verifyingPrefix"
            case .verifying: "sftp.verifying"
            case .deleting: "sftp.deleting"
            }
        }
    }

    struct Progress {
        let processed: UInt64
        let total: UInt64?
    }

    @Published private(set) var directory: SFTPDirectory?
    @Published private(set) var message: LocalizedStringKey?
    @Published private(set) var busy = false
    @Published private(set) var activity: Activity?
    @Published private(set) var activityName: String?
    @Published private(set) var progress: Progress?
    @Published private(set) var completed: [SFTPDownload] = []
    @Published private(set) var conflict: UploadConflict?
    @Published var editor: Editor?
    private(set) var didEdit = false
    var hasPendingWork: Bool { activity != nil || conflict != nil || !completed.isEmpty }

    let usesDirectSFTP: Bool
    private let open: @MainActor () async throws -> any SFTPBrowserClient
    private var client: (any SFTPBrowserClient)?
    private var task: Task<Void, Never>?
    private var generation = UUID()
    private var pendingUploads: [UploadJob] = []
    // The system export queue holds completed private files until exported or discarded.
    private let transferQueueLimit = 20

    init(usesDirectSFTP: Bool = true, open: @escaping @MainActor () async throws -> any SFTPBrowserClient) {
        self.usesDirectSFTP = usesDirectSFTP
        self.open = open
    }

    func startIfNeeded() { if directory == nil && message == nil { browse(nil) } }

    func browse(_ path: SFTPPath?) {
        run { client, attempt in
            let target: SFTPPath
            if let path { target = path } else { target = try await client.homeDirectory() }
            try await self.showDirectory(target, on: client, attempt: attempt)
        }
    }

    func activate(_ entry: SFTPDirectoryEntry) {
        run { client, attempt in
            let kind: SFTPFileInfo.Kind
            if entry.info.kind == .symbolicLink || entry.info.kind == .other {
                kind = (try await client.stat(entry.path)).kind
            } else { kind = entry.info.kind }
            guard self.current(attempt) else { return }
            switch kind {
            case .directory:
                try await self.showDirectory(entry.path, on: client, attempt: attempt)
            case .regular:
                try await self.downloadFiles([entry], from: client, attempt: attempt)
            default: throw DirectSFTPError.unsupportedFile
            }
        }
    }

    func download(_ entries: [SFTPDirectoryEntry]) {
        run(activity: .downloading) { client, attempt in
            try await self.downloadFiles(entries, from: client, attempt: attempt)
        }
    }

    func upload(_ urls: [URL]) {
        guard !urls.isEmpty, let directory else { return }
        guard urls.count <= transferQueueLimit else { message = "sftp.queueLimit"; return }
        do {
            pendingUploads = try urls.map { url in
                UploadJob(source: url, path: try directory.path.child(url.lastPathComponent))
            }
            continueUploads()
        } catch { message = errorText(error) }
    }

    func resolveConflict(_ policy: SFTPUploadPolicy?) {
        guard let conflict else { return }
        self.conflict = nil
        continueUploads(current: policy.map { (conflict.job, $0) })
    }

    func applyName(_ request: NameRequest, name: String) {
        guard let path = directory?.path else { return }
        run { client, attempt in
            switch request {
            case .folder: try await client.createDirectory(path.child(name))
            case .file: try await client.createFile(path.child(name))
            case .rename(let source): try await client.rename(source, to: name)
            }
            try await self.showDirectory(path, on: client, attempt: attempt)
        }
    }

    func remove(_ entries: [SFTPDirectoryEntry]) {
        guard let path = directory?.path else { return }
        run(activity: .deleting) { client, attempt in
            do {
                try await client.remove(entries, recursively: entries.contains { $0.info.kind == .directory })
            } catch {
                try? await self.showDirectory(path, on: client, attempt: attempt)
                throw error
            }
            try await self.showDirectory(path, on: client, attempt: attempt)
        }
    }

    func openText(_ path: SFTPPath) {
        run { client, attempt in
            let value = try await client.openText(path)
            if self.current(attempt) {
                self.didEdit = false
                self.editor = Editor(value: value)
            }
        }
    }

    func save(_ document: SFTPTextDocument, _ text: String, _ force: Bool, _ copy: String?) async throws {
        do {
            let connected = try await connectedClient(attempt: generation)
            if let copy { try await connected.saveTextCopy(document, text: text, named: copy) }
            else { try await connected.saveText(document, text: text, replacingChangedFile: force) }
            didEdit = true
        } catch {
            handleClosedChannel(error)
            throw error
        }
    }

    func discardCompleted() { completed.removeAll() }

    func finishExport(_ outcome: ExportToFiles.Outcome, items: [SFTPDownload]) {
        let exported = Set(items.map(ObjectIdentifier.init))
        guard completed.contains(where: { exported.contains(ObjectIdentifier($0)) }) else { return }
        switch outcome {
        case .saved:
            completed.removeAll { exported.contains(ObjectIdentifier($0)) }
            message = "sftp.exportSaved"
        case .incomplete:
            message = "sftp.exportIncomplete"
        case .cancelled:
            break
        }
    }

    func reportLocalError() { message = "sftp.localError" }

    func cancel() {
        let canLeavePartial = activity == .uploading || activity == .verifying || activity == .deleting
        stopOperation()
        message = canLeavePartial ? "sftp.partialPossible" : nil
    }

    func stop() { stopOperation(); completed.removeAll(); editor = nil }

    private func stopOperation() {
        generation = UUID()
        task?.cancel()
        task = nil
        client?.close()
        client = nil
        busy = false
        activity = nil
        activityName = nil
        progress = nil
        pendingUploads.removeAll()
        conflict = nil
    }

    private func downloadFiles(_ entries: [SFTPDirectoryEntry], from client: any SFTPBrowserClient, attempt: UUID) async throws {
        guard completed.count + entries.count <= transferQueueLimit else {
            message = "sftp.queueLimit"
            return
        }
        var remaining = DirectSFTPClient.maximumDownloadBytes - completed.reduce(0) { $0 + $1.byteCount }
        activity = .downloading
        var failure: Error?
        for entry in entries {
            activityName = entry.path.name
            progress = nil
            do {
                let file = try await client.download(entry.path, maximumBytes: remaining) { update in
                    await self.report(.init(processed: update.receivedBytes, total: update.totalBytes), attempt: attempt)
                }
                guard current(attempt) else { return }
                completed.append(file)
                remaining -= file.byteCount
            } catch {
                if needsNewChannel(after: error) { throw error }
                if failure == nil { failure = error }
            }
        }
        if let failure { throw failure }
    }

    private func continueUploads(current first: (UploadJob, SFTPUploadPolicy)? = nil) {
        guard let folder = directory?.path else { return }
        run(activity: .uploading) { client, attempt in
            do {
                var conflict: UploadConflict?
                if let (job, policy) = first {
                    try await self.sendUpload(job, policy: policy, client: client, attempt: attempt)
                }
                while self.current(attempt), !self.pendingUploads.isEmpty {
                    let next = self.pendingUploads.removeFirst()
                    do {
                        try await self.sendUpload(next, policy: .create, client: client, attempt: attempt)
                    } catch DirectSFTPError.alreadyExists {
                        let info = try await client.entryInfo(next.path)
                        let supportsResume = await client.supportsVerifiedUploadResume
                        conflict = UploadConflict(job: next, existing: info, canResume: supportsResume && self.canResume(next, info))
                        break
                    }
                }
                try await self.showDirectory(folder, on: client, attempt: attempt)
                if self.current(attempt) { self.conflict = conflict }
            } catch {
                try? await self.showDirectory(folder, on: client, attempt: attempt)
                if self.current(attempt) { self.pendingUploads.removeAll() }
                throw error
            }
        }
    }

    private func canResume(_ job: UploadJob, _ remote: SFTPFileInfo) -> Bool {
        guard remote.kind == .regular, let size = remote.size, size > 0,
              usesDirectSFTP || (remote.modifiedAtSeconds != nil) else { return false }
        let accessed = job.source.startAccessingSecurityScopedResource()
        defer { if accessed { job.source.stopAccessingSecurityScopedResource() } }
        guard let bytes = try? job.source.resourceValues(forKeys: [.fileSizeKey]).fileSize, bytes >= 0 else { return false }
        return UInt64(bytes) > size && UInt64(bytes) <= DirectSFTPClient.maximumUploadBytes
    }

    private func sendUpload(_ job: UploadJob, policy: SFTPUploadPolicy, client: any SFTPBrowserClient, attempt: UUID) async throws {
        guard current(attempt) else { throw CancellationError() }
        activity = .uploading
        activityName = job.path.name
        progress = nil
        let accessed = job.source.startAccessingSecurityScopedResource()
        defer { if accessed { job.source.stopAccessingSecurityScopedResource() } }
        try await client.upload(job.source, to: job.path, policy: policy) { update in
            await self.report(update, attempt: attempt)
        }
    }

    private func connectedClient(attempt: UUID) async throws -> any SFTPBrowserClient {
        if let client { return client }
        let opened = try await open()
        guard current(attempt) else { opened.close(); throw CancellationError() }
        client = opened
        return opened
    }

    private func run(activity: Activity? = nil, _ work: @escaping @MainActor (any SFTPBrowserClient, UUID) async throws -> Void) {
        guard !busy else { return }
        let attempt = UUID()
        generation = attempt
        message = nil
        busy = true
        self.activity = activity
        task = Task { [self] in
            do {
                let connected = try await connectedClient(attempt: attempt)
                try await work(connected, attempt)
            } catch {
                if current(attempt) {
                    handleClosedChannel(error)
                    message = errorText(error)
                }
            }
            guard current(attempt) else { return }
            task = nil
            busy = false
            self.activity = nil
            activityName = nil
            progress = nil
        }
    }

    private func current(_ attempt: UUID) -> Bool { generation == attempt && !Task.isCancelled }

    private func showDirectory(_ path: SFTPPath, on client: any SFTPBrowserClient, attempt: UUID) async throws {
        let received = try await client.list(path)
        if current(attempt) { directory = received }
    }

    private func report(_ next: Progress, attempt: UUID) {
        if current(attempt) { progress = next }
    }

    private func report(_ next: SFTPUploadProgress, attempt: UUID) {
        guard current(attempt) else { return }
        activity = switch next.stage {
        case .checkingPrefix: .checkingPrefix
        case .writing: .uploading
        case .verifying: .verifying
        }
        progress = .init(processed: next.processedBytes, total: next.totalBytes)
    }

    private func handleClosedChannel(_ error: Error) {
        if needsNewChannel(after: error) {
            client?.close()
            client = nil
        }
    }

    private func needsNewChannel(after error: Error) -> Bool {
        let issue = error as? DirectSFTPError
        return issue == .closed || issue == .invalidResponse || issue == .timedOut
            || issue == .remoteFailure || error is CancellationError
    }
}

private func errorText(_ error: Error) -> LocalizedStringKey {
    switch error as? DirectSFTPError {
    case .sshNotReady, .closed: "sftp.closed"
    case .tooLarge: "sftp.tooLarge"
    case .notFound: "sftp.notFound"
    case .permissionDenied: "sftp.permission"
    case .unsupportedFile, .invalidPath: "sftp.unsupported"
    case .fileChanged: "sftp.fileChanged"
    case .localIO: "sftp.localError"
    case .alreadyExists: "sftp.conflict"
    case .checksumMismatch: "sftp.checksumMismatch"
    case .unsupportedReplacement: "sftp.noAtomicReplace"
    case .deletionLimit: "sftp.deletionLimit"
    case .binaryFile: "sftp.binary"
    case .unsupportedEncoding: "sftp.unsupportedEncoding"
    default: "sftp.failed"
    }
}

private struct RemoteTextEditor: View {
    @Environment(\.dismiss) private var dismiss
    let document: SFTPTextDocument
    let save: @MainActor (SFTPTextDocument, String, Bool, String?) async throws -> Void
    @State private var text: String
    @State private var error: LocalizedStringKey?
    @State private var savedTask: Task<Void, Never>?
    @State private var confirmClose = false
    @State private var conflict = false
    @State private var choosingCopy = false
    @State private var copyName = ""

    init(document: SFTPTextDocument, save: @escaping @MainActor (SFTPTextDocument, String, Bool, String?) async throws -> Void) {
        self.document = document
        self.save = save
        _text = State(initialValue: document.text)
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 8) {
                if document.encoding == .gb18030 {
                    Label("sftp.gbReadOnly", systemImage: "lock").font(.footnote).foregroundStyle(.secondary)
                    ScrollView {
                        Text(verbatim: document.text).font(.body.monospaced()).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                } else {
                    TextEditor(text: $text).font(.body.monospaced()).autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .accessibilityLabel(Text("sftp.editor"))
                        .disabled(savedTask != nil)
                }
                if let error { Text(error).font(.footnote).foregroundStyle(.secondary) }
                if savedTask != nil { CenteredProgress(title: "sftp.saving") }
            }
            .padding(.horizontal, 16)
            .navigationTitle(Text(verbatim: document.path.name))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("sftp.close") {
                        if text == document.text { dismiss() } else { confirmClose = true }
                    }.disabled(savedTask != nil)
                }
                if document.encoding == .utf8 {
                    ToolbarItem(placement: .topBarTrailing) {
                        Menu {
                            Button("sftp.save", systemImage: "checkmark") { commit() }
                                .disabled(text == document.text)
                            Button("sftp.saveCopy", systemImage: "plus.square.on.square") {
                                copyName = ""
                                choosingCopy = true
                            }
                        } label: { Label("sftp.save", systemImage: "square.and.arrow.down") }
                        .disabled(savedTask != nil)
                    }
                }
            }
            .alert("sftp.discardEdits", isPresented: $confirmClose) {
                Button("sftp.discard", role: .destructive) { dismiss() }
                Button("common.cancel", role: .cancel) {}
            }
            .alert("sftp.editConflict", isPresented: $conflict) {
                Button("sftp.replace", role: .destructive) { commit(force: true) }
                Button("common.cancel", role: .cancel) {}
            } message: { Text("sftp.editConflictMessage") }
            .alert("sftp.saveCopy", isPresented: $choosingCopy) {
                TextField("sftp.filename", text: $copyName).autocorrectionDisabled().textInputAutocapitalization(.never)
                Button("sftp.save") { commit(copy: copyName) }.disabled(copyName.isEmpty)
                Button("common.cancel", role: .cancel) {}
            }
        }
        .interactiveDismissDisabled(text != document.text || savedTask != nil)
        .onDisappear { savedTask?.cancel() }
    }

    private func commit(force: Bool = false, copy: String? = nil) {
        guard savedTask == nil else { return }
        error = nil
        savedTask = Task { @MainActor in
            defer { savedTask = nil }
            do {
                try await save(document, text, force, copy)
                dismiss()
            } catch DirectSFTPError.fileChanged where !force && copy == nil {
                conflict = true
            } catch is CancellationError {
            } catch let failure {
                error = errorText(failure)
            }
        }
    }
}

struct FileExport: Identifiable {
    let id = UUID()
    let values: [SFTPDownload]
}

struct ExportToFiles: UIViewControllerRepresentable {
    enum Outcome { case saved, incomplete, cancelled }

    let items: [SFTPDownload]
    let done: @MainActor (Outcome) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forExporting: items.map(\.fileURL), asCopy: true)
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(items: items, done: done) }

    @MainActor
    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        // Keep the source alive until the picker dismisses, even if the workspace closes during export.
        private let items: [SFTPDownload]
        private let done: @MainActor (Outcome) -> Void
        init(items: [SFTPDownload], done: @escaping @MainActor (Outcome) -> Void) { self.items = items; self.done = done }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            // Destination filenames can change. Retain the batch if the picker only confirms part of it.
            done(Set(urls).count == items.count ? .saved : .incomplete)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { done(.cancelled) }
    }
}
