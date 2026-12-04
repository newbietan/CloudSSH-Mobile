import CloudSSHMobileCore
import Foundation

@MainActor
func checkTerminalConversation() async throws {
    let provider = try TerminalAnalysisSettings(endpoint: "https://models.example/v1", model: "fixture", key: "fixture-key")
    let otherKey = try provider.replacing(endpoint: provider.endpoint.absoluteString, model: provider.model, key: "new-fixture-key")
    var history = TerminalAnalysisConversation()
    for index in 0..<7 { history.appendCompleted(question: "Question \(index)", answer: "Reply \(index)", settings: provider) }
    try require(history.turns.count == 6 && history.turns.first?.question == "Question 1", "displayed history holds only six completed turns")
    try require(history.context(for: otherKey).isEmpty, "different credentials cannot reuse previous conversation")

    let client = TerminalAnalysisClient(settings: provider)
    let withContext = try client.analysisRequest(question: "Follow up", excerpt: "reviewed output", conversation: history)
    let request = try decodeAnalysisRequest(withContext)
    try require(request.input.map(\.role) == ["developer"] + Array(repeating: ["user", "assistant"], count: 6).flatMap { $0 } + ["user", "user"],
                "prior turns are paired, ordered, and followed by freshly reviewed context")
    try require(request.input[1].content == "Question 1" && request.input.last?.content.hasSuffix("reviewed output") == true && !request.store,
                "wire request stays stateless and includes only the supplied excerpt")
    let withoutContext = try decodeAnalysisRequest(client.analysisRequest(question: "Fresh request", excerpt: "", conversation: nil))
    try require(withoutContext.input.map(\.role) == ["developer", "user"], "history and excerpts are optional")

    history.appendCompleted(question: "Large", answer: String(repeating: "a", count: 24 * 1024), settings: provider)
    try require(history.context(for: provider).isEmpty, "context cannot skip an oversized latest turn and silently include older turns")
    history.appendCompleted(question: "Current", answer: "Small response", settings: provider)
    try require(history.context(for: provider).map(\.question) == ["Current"], "context selects the newest complete turns within budget")
    history.prepare(for: otherKey)
    try require(history.turns.isEmpty, "changing the provider session also clears displayed history")

    let delta = #"data: {"type":"response.output_text.delta","delta":"hello"}"# + "\r\n\r\n"
    let completed = #"data: {"type":"response.completed","response":{"status":"completed"}}"# + "\n\n"
    var output = ""
    try await TerminalAnalysisClient.consume(fixtureEvents(delta + completed)) { output += $0 }
    try require(output == "hello", "completion commits streamed text")
    for (body, expected) in [
        (delta, TerminalAnalysisError.interrupted),
        (delta + #"data: {"type":"response.incomplete"}"# + "\n\n", .refused),
        (delta + "data: {malformed}\n\n" + completed, .invalidResponse),
    ] {
        do {
            try await TerminalAnalysisClient.consume(fixtureEvents(body)) { _ in }
            throw CheckFailure(description: "unfinished or malformed stream was accepted as completed")
        } catch let actual as TerminalAnalysisError { try require(actual == expected, "stream reports the correct failure") }
    }
}

private struct AnalysisRequestFixture: Decodable {
    struct Input: Decodable { let role, content: String }
    let input: [Input]
    let store: Bool
}

private func decodeAnalysisRequest(_ request: URLRequest) throws -> AnalysisRequestFixture {
    try JSONDecoder().decode(AnalysisRequestFixture.self, from: request.httpBody ?? Data())
}

private func fixtureEvents(_ value: String) -> AsyncStream<UInt8> {
    AsyncStream { continuation in
        for byte in value.utf8 { continuation.yield(byte) }
        continuation.finish()
    }
}
