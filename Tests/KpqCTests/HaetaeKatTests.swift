import Foundation
import XCTest

@testable import KpqC

final class HaetaeKatTests: XCTestCase {
  private let cases: [(SignatureAlgorithm, String)] = [
    (haetae2, "haetae/mode2"), (haetae3, "haetae/mode3"), (haetae5, "haetae/mode5"),
  ]

  override func tearDown() {
    Entropy.clearTestSource()
    super.tearDown()
  }

  func testAllExternalVectors() throws {
    for (algorithm, relativePath) in cases {
      let vectors = try KatSupport.vectors(at: relativePath)
      XCTAssertEqual(vectors.count, 100, "\(algorithm.id) vector count")
      for vector in vectors.prefix(KatSupport.recordLimit ?? vectors.count) {
        let label = "\(algorithm.id) count=\(vector["count"] ?? "?")"
        let random = NistAesCtrDrbg(entropy: try KatSupport.binary(vector, "seed"))
        Entropy.setTestSource { random.generate(count: $0) }
        let message = try KatSupport.binary(vector, "msg")
        let keys = try algorithm.generateKeyPair()
        XCTAssertEqual(
          [UInt8](keys.publicKey), try KatSupport.binary(vector, "pk"), "\(label) public key")
        XCTAssertEqual(
          [UInt8](keys.secretKey), try KatSupport.binary(vector, "sk"), "\(label) secret key")

        let preview = random.copy()
        _ = preview.generate(count: 32)
        let context = preview.generate(count: Int(preview.generate(count: 1)[0]))
        let expected = try KatSupport.binary(vector, "sig")
        XCTAssertTrue(
          try algorithm.verify(
            Data(message), signature: Data(expected), publicKey: keys.publicKey,
            context: Data(context)
          ), "\(label) expected signature")
        let signature = try algorithm.sign(
          Data(message), secretKey: keys.secretKey, context: Data(context))
        XCTAssertEqual([UInt8](signature), expected, "\(label) signature")
        XCTAssertTrue(
          try algorithm.verify(
            Data(message), signature: signature, publicKey: keys.publicKey, context: Data(context)
          ), "\(label) verification")
        keys.dispose()
      }
    }
  }
}
