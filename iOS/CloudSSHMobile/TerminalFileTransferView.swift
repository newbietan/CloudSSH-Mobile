import CloudSSHDirectSSH
import SwiftUI
import UniformTypeIdentifiers

@MainActor
final class TerminalFileTransferController: ObservableObject {
    @Published private(set) var busy = false
    @Published private(set) var progress: TerminalFileTransferProgress?
    @Published private(set) var cancelling = false
    @Published private(set) var completed: SFTPDownload?
    @Published private(set) var message: LocalizedStringKey?
    @Published private(set) var shellAvailable = false

    private var input: TerminalFileTransferInput?
    private var task: Task<Void, Never>?
    private var generation = UUID()

    func receive(_ data: Data) -> Bool {
        guard let input else { return false }
        input.feed(data)
        return true
    }

    func start(
        _ request: TerminalFileTransferRequest, session: DirectSSHSession,
        render: @escaping @MainActor (Data) -> Void
    ) {
        guard shellAvailable, !busy, completed == nil else { return }
        let attempt = UUID()
        generation = attempt
        let input = TerminalFileTransferInput()
        self.input = input
        progress = nil
        message = nil
        cancelling = false
        busy = true
        let progress: @Sendable (TerminalFileTransferProgress) async -> Void = { [weak self] current in
            await self?.update(current, attempt: attempt)
        }
        task = Task { [weak self] in
            let access: URL?
            if case .upload(let source) = request, source.startAccessingSecurityScopedResource() {
                access = source
            } else { access = nil }
            defer { access?.stopAccessingSecurityScopedResource() }
            do {
                let report = try await session.withFileDataWriter { writer in
                    try await TerminalFileTransfer.perform(request, input: input, send: { try await writer.send($0) },
                                                           progress: progress)
                }
                guard let self, generation == attempt else { return }
                self.input = nil
                render(report.terminalTail)
                render(input.takeShellTail())
                switch report.outcome {
                case .completed(let file):
                    completed = file
                    message = file == nil ? "trzsz.sent" : nil
                case .cancelled: message = "trzsz.cancelled"
                case .failed(let failure): message = errorMessage(failure)
                }
                end()
            } catch {
                guard let self, generation == attempt else { return }
                message = cancelling ? "trzsz.cancelled" : errorMessage(error as? TerminalFileTransferError)
                end()
            }
        }
    }

    func cancel() {
        guard let input, !cancelling else { return }
        cancelling = true
        input.cancel()
    }

    func shellOpened() { shellAvailable = true }

    func shellClosed() {
        shellAvailable = false
        input?.finish()
    }

    func stop() {
        generation = UUID()
        input?.finish()
        task?.cancel()
        end()
        completed = nil
        message = nil
    }

    func discardCompleted() { completed = nil }
    func reportPickerError() { message = "trzsz.localFileError" }

    func finishExport(_ outcome: ExportToFiles.Outcome, file: SFTPDownload) {
        guard completed === file else { return }
        switch outcome {
        case .saved:
            completed = nil
            message = "sftp.exportSaved"
        case .incomplete:
            message = "sftp.exportIncomplete"
        case .cancelled:
            break
        }
    }

    private func update(_ current: TerminalFileTransferProgress, attempt: UUID) {
        if generation == attempt { progress = current }
    }

    private func end() {
        input = nil
        task = nil
        busy = false
        cancelling = false
        progress = nil
    }

    private func errorMessage(_ error: TerminalFileTransferError?) -> LocalizedStringKey {
        switch error {
        case .invalidFile, .localIO: "trzsz.localFileError"
        case .tooLarge: "trzsz.tooLarge"
        case .timedOut: "trzsz.timedOut"
        case .peerRejected, .protocolMismatch: "trzsz.peerRejected"
        case .checksumMismatch: "sftp.checksumMismatch"
        default: "trzsz.failed"
        }
    }
}

struct TerminalFileTransferView: View {
    let session: DirectSSHSession
    @ObservedObject var model: TerminalFileTransferController
    let isCurrent: @MainActor () -> Bool
    let render: @MainActor (Data) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var remotePath = ""
    @State private var importing = false
    @State private var exporting: FileExport?
    @State private var activeExportID: UUID?
    @State private var confirmClose = false

    var body: some View {
        NavigationStack {
            Form {
                if let file = model.completed {
                    Section {
                        Text(verbatim: file.fileURL.lastPathComponent)
                        Button("sftp.saveToFiles", systemImage: "square.and.arrow.up") {
                            let pendingExport = FileExport(values: [file])
                            activeExportID = pendingExport.id
                            exporting = pendingExport
                        }
                        Button("sftp.discardDownloads", role: .destructive) { model.discardCompleted() }
                    } header: { Text("sftp.downloaded") }
                } else if model.busy {
                    progressSection
                } else {
                    options.disabled(!model.shellAvailable)
                }
                if let message = model.message {
                    Section { Text(message).foregroundStyle(.secondary) }
                }
            }
            .navigationTitle("trzsz.title")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.close") {
                        if model.completed == nil { dismiss() }
                        else { confirmClose = true }
                    }.disabled(model.busy)
                }
            }
            .alert("sftp.unsavedDownloads", isPresented: $confirmClose) {
                Button("sftp.leaveNow", role: .destructive) { model.discardCompleted(); dismiss() }
                Button("common.cancel", role: .cancel) {}
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
                guard isCurrent() else { return }
                switch result {
                case .success(let file): model.start(.upload(file), session: session, render: render)
                case .failure(let error):
                    if (error as? CocoaError)?.code != .userCancelled { model.reportPickerError() }
                }
            }
            .sheet(item: $exporting) { export in
                ExportToFiles(items: export.values) { outcome in
                    guard activeExportID == export.id, let file = export.values.first else { return }
                    activeExportID = nil
                    model.finishExport(outcome, file: file)
                    exporting = nil
                }
            }
        }
        .interactiveDismissDisabled(model.busy || model.completed != nil)
        .onDisappear {
            if !importing && exporting == nil { model.stop() }
        }
    }

    private var options: some View {
        Group {
            Section {
                Button("trzsz.send", systemImage: "square.and.arrow.up") { importing = true }
            } footer: { Text("trzsz.shellPromptNote") }
            Section {
                TextField("trzsz.remoteFile", text: $remotePath)
                    .autocorrectionDisabled().textInputAutocapitalization(.never).privacySensitive()
                Button("trzsz.receive", systemImage: "arrow.down.to.line") {
                    guard isCurrent() else { return }
                    model.start(.download(remotePath: remotePath), session: session, render: render)
                }.disabled(remotePath.isEmpty)
            } footer: { Text("trzsz.receiveNote") }
        }
    }

    private var progressSection: some View {
        Section {
            if let progress = model.progress, progress.total > 0 {
                ProgressView(value: Double(progress.processed), total: Double(progress.total)) {
                    Text("trzsz.transferring")
                }
            } else {
                CenteredProgress(title: "trzsz.waiting")
            }
            Button(model.cancelling ? "trzsz.cancelling" : "sftp.cancelTransfer", role: .destructive, action: model.cancel)
                .disabled(model.cancelling)
        }
    }
}
