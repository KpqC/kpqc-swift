import Foundation

enum Entropy {
  typealias Source = (Int) -> [UInt8]?

  private final class State: @unchecked Sendable {
    let lock = NSLock()
    var testSource: Source?
  }

  private static let state = State()

  static func bytes(count: Int) throws -> [UInt8] {
    precondition(count >= 0)

    state.lock.lock()
    let source = state.testSource
    state.lock.unlock()

    if let source {
      guard let value = source(count), value.count == count else {
        throw KpqCError.coreFailure(operation: "entropy generation", status: -1)
      }
      return value
    }

    var generator = SystemRandomNumberGenerator()
    return (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
  }

  static func setTestSource(_ source: @escaping Source) {
    state.lock.lock()
    state.testSource = source
    state.lock.unlock()
  }

  static func clearTestSource() {
    state.lock.lock()
    state.testSource = nil
    state.lock.unlock()
  }
}
