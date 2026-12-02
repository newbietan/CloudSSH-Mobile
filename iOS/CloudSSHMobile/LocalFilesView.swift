import CloudSSHDirectSSH
import SwiftUI
import UIKit

struct LocalFilesView: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model: LocalFileBrowser
    @State private var confirmClose = false
    @State private var export: FileExport?
    @State private var didExport = false

    init(session: DirectSSHSession) {
        _model = StateObject(wrappedValue: LocalFileBrowser(session: session))
    }

    var body: some View {
        NavigationStack {
            List {
                if let directory = model.directory {
                    Section {
                        HStack(spacing: 12) {
                            if let parent = directory.path.parent {
                                Button { model.browse(parent) } label: {
                                    Image(systemName: "arrow.up").font(.headline).frame(width: 44, height: 44)
                                        .background(Color.accentColor.opacity(0.12), in: .circle)
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel(Text("sftp.parent"))
                                .disabled(model.busy)
                            }
                            Text(verbatim: directory.path.value).font(.footnote.monospaced())
                                .lineLimit(2).accessibilityIdentifier("sftp-directory")
                        }
                    }
                    Section {
                        if directory.entries.isEmpty { Text("sftp.empty").foregroundStyle(.secondary) }
                        ForEach(directory.entries.sorted(by: comesBefore)) { entry in
                            Button { model.activate(entry) } label: {
                                Label { Text(verbatim: entry.path.name) } icon: {
                                    Image(systemName: icon(for: entry.info.kind))
                                }
                            }
                            .disabled(model.busy)
                        }
                        if directory.truncated { Text("sftp.truncated").foregroundStyle(.secondary) }
                    }
                }
                if let message = model.message {
                    Section {
                        Text(message).multilineTextAlignment(.center).frame(maxWidth: .infinity)
                        if !model.busy {
                            Button { model.browse(model.directory?.path) } label: { CenteredActionLabel(title: "common.retry") }
                                .buttonStyle(.borderless)
                        }
                    }
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if model.busy || model.completed != nil { transferBar }
            }
            .navigationTitle("sftp.title")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("sftp.close") {
                        if model.transferring { confirmClose = true }
                        else { dismiss() }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { model.browse(model.directory?.path) } label: {
                        Label("sftp.refresh", systemImage: "arrow.clockwise")
                    }.disabled(model.busy)
                }
            }
            .alert("sftp.leaveConfirm", isPresented: $confirmClose) {
                Button("sftp.leaveNow", role: .destructive) { model.stop(); dismiss() }
                Button("common.cancel", role: .cancel) {}
            }
        }
        .interactiveDismissDisabled(model.transferring)
        .task { model.startIfNeeded() }
        .onDisappear { if export == nil { model.stop() } }
        .sheet(item: $export, onDismiss: {
            if didExport { model.discardCompleted() }
            didExport = false
        }) { item in
            ExportToFiles(item: item.value) { success in
                didExport = success
                export = nil
            }
        }
    }

    private var transferBar: some View {
        VStack(spacing: 10) {
            if model.transferring {
                if let progress = model.progress, let total = progress.totalBytes, total > 0 {
                    Text("sftp.downloading").font(.subheadline.weight(.medium))
                    ProgressView(value: Double(progress.receivedBytes), total: Double(total))
                        .accessibilityLabel(Text("sftp.downloading"))
                } else {
                    CenteredProgress(title: "sftp.downloading")
                }
                Button(role: .destructive, action: model.cancel) { CenteredActionLabel(title: "sftp.cancelDownload") }
                    .workspaceAction()
            } else if model.busy {
                CenteredProgress(title: "sftp.loading")
            } else if let file = model.completed {
                Text("sftp.downloaded").font(.subheadline.weight(.medium))
                Text(verbatim: file.fileURL.lastPathComponent).font(.footnote).foregroundStyle(.secondary).lineLimit(2)
                Button { export = FileExport(value: file) } label: {
                    CenteredActionLabel(title: "sftp.saveToFiles", symbol: "square.and.arrow.up")
                }
                .workspaceAction(prominent: true)
            }
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: 420)
        .padding(.horizontal, 16).padding(.vertical, 10)
        .frame(maxWidth: .infinity)
        .background(.bar)
    }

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
        let order = left.path.name.localizedStandardCompare(right.path.name)
        return order == .orderedSame
            ? left.path.value.utf8.lexicographicallyPrecedes(right.path.value.utf8)
            : order == .orderedAscending
    }

    private struct FileExport: Identifiable {
        let id = UUID()
        let value: SFTPDownload
    }
}

@MainActor
private final class LocalFileBrowser: ObservableObject {
    @Published private(set) var directory: SFTPDirectory?
    @Published private(set) var message: LocalizedStringKey?
    @Published private(set) var busy = false
    @Published private(set) var transferring = false
    @Published private(set) var progress: SFTPDownloadProgress?
    @Published private(set) var completed: SFTPDownload?

    private let session: DirectSSHSession
    private var client: DirectSFTPClient?
    private var task: Task<Void, Never>?
    private var generation = UUID()

    init(session: DirectSSHSession) { self.session = session }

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
                self.transferring = true
                let file = try await client.download(entry.path) { progress in
                    await self.report(progress, attempt: attempt)
                }
                if self.current(attempt) { self.completed = file }
            default:
                throw DirectSFTPError.unsupportedFile
            }
        }
    }

    func discardCompleted() { completed = nil }

    func cancel() { stop(); message = nil }

    func stop() {
        generation = UUID()
        task?.cancel()
        task = nil
        client?.close()
        client = nil
        busy = false
        transferring = false
        progress = nil
        completed = nil
    }

    private func run(_ work: @escaping @MainActor (DirectSFTPClient, UUID) async throws -> Void) {
        guard !busy else { return }
        let attempt = UUID()
        generation = attempt
        message = nil
        busy = true
        task = Task { [self] in
            do {
                let connected: DirectSFTPClient
                if let client { connected = client }
                else {
                    let opened = try await session.openSFTP()
                    guard current(attempt) else { opened.close(); return }
                    client = opened
                    connected = opened
                }
                try await work(connected, attempt)
            } catch {
                if current(attempt) {
                    let issue = error as? DirectSFTPError
                    if issue == .closed || issue == .invalidResponse || issue == .timedOut || issue == .remoteFailure {
                        client?.close()
                        client = nil
                    }
                    message = errorText(issue)
                }
            }
            guard current(attempt) else { return }
            task = nil
            busy = false
            transferring = false
            progress = nil
        }
    }

    private func current(_ attempt: UUID) -> Bool { generation == attempt && !Task.isCancelled }

    private func showDirectory(_ path: SFTPPath, on client: DirectSFTPClient, attempt: UUID) async throws {
        let received = try await client.list(path)
        if current(attempt) { directory = received }
    }

    private func report(_ next: SFTPDownloadProgress, attempt: UUID) {
        if current(attempt) { progress = next }
    }

    private func errorText(_ error: DirectSFTPError?) -> LocalizedStringKey {
        switch error {
        case .sshNotReady, .closed: "sftp.closed"
        case .tooLarge: "sftp.tooLarge"
        case .notFound: "sftp.notFound"
        case .permissionDenied: "sftp.permission"
        case .unsupportedFile, .invalidPath: "sftp.unsupported"
        case .fileChanged: "sftp.fileChanged"
        case .localIO: "sftp.localError"
        default: "sftp.failed"
        }
    }
}

private struct ExportToFiles: UIViewControllerRepresentable {
    let item: SFTPDownload
    let done: @MainActor (Bool) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forExporting: [item.fileURL], asCopy: true)
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(item: item, done: done) }

    @MainActor
    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        // Keep the source alive until the picker dismisses, even if the workspace closes during export.
        private let item: SFTPDownload
        private let done: @MainActor (Bool) -> Void
        init(item: SFTPDownload, done: @escaping @MainActor (Bool) -> Void) { self.item = item; self.done = done }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) { done(!urls.isEmpty) }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { done(false) }
    }
}
