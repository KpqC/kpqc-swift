import Foundation
import XCTest

enum KatSupport {
  static var recordLimit: Int? {
    guard let value = ProcessInfo.processInfo.environment["KPQC_KAT_LIMIT"].flatMap(Int.init),
      value > 0
    else { return nil }
    return value
  }

  static func vectors(at relativePath: String) throws -> [[String: String]] {
    guard let configured = ProcessInfo.processInfo.environment["KPQC_TEST_VECTORS"],
      !configured.isEmpty
    else { throw XCTSkip("set KPQC_TEST_VECTORS to run external KATs") }
    let root = URL(fileURLWithPath: configured).standardizedFileURL
    guard FileManager.default.fileExists(atPath: root.path) else {
      throw XCTSkip("KPQC_TEST_VECTORS does not identify an available directory")
    }

    let url = root.appendingPathComponent(relativePath).appendingPathComponent("kat.rsp")
    let contents = try String(contentsOf: url, encoding: .ascii)
    var vectors = [[String: String]]()
    var vector = [String: String]()
    for line in contents.split(whereSeparator: \.isNewline) {
      let parts = line.split(separator: "=", maxSplits: 1).map {
        $0.trimmingCharacters(in: .whitespaces)
      }
      guard parts.count == 2 else { continue }
      if parts[0] == "count", !vector.isEmpty {
        vectors.append(vector)
        vector.removeAll(keepingCapacity: true)
      }
      vector[parts[0]] = parts[1]
    }
    if !vector.isEmpty { vectors.append(vector) }
    return vectors
  }

  static func binary(_ vector: [String: String], _ name: String) throws -> [UInt8] {
    guard let value = vector[name], value.count.isMultiple(of: 2) else {
      throw Error.missingField(name)
    }
    return try stride(from: 0, to: value.count, by: 2).map { offset in
      let start = value.index(value.startIndex, offsetBy: offset)
      let end = value.index(start, offsetBy: 2)
      guard let byte = UInt8(value[start..<end], radix: 16) else {
        throw Error.invalidHex(name)
      }
      return byte
    }
  }

  enum Error: Swift.Error {
    case missingField(String)
    case invalidHex(String)
  }
}
