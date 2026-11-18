import Foundation
import XCTest

@testable import KpqC

final class AimerKatTests: XCTestCase {
  private let cases: [(SignatureAlgorithm, String)] = [
    (aimer128f, "aimer/128f"), (aimer128s, "aimer/128s"),
    (aimer192f, "aimer/192f"), (aimer192s, "aimer/192s"),
    (aimer256f, "aimer/256f"), (aimer256s, "aimer/256s"),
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
        let keys = try algorithm.generateKeyPair()
        XCTAssertEqual(
          [UInt8](keys.publicKey), try KatSupport.binary(vector, "pk"), "\(label) public key")
        XCTAssertEqual(
          [UInt8](keys.secretKey), try KatSupport.binary(vector, "sk"), "\(label) secret key")
        let message = try KatSupport.binary(vector, "msg")
        let signature = try algorithm.sign(Data(message), secretKey: keys.secretKey)
        let signedMessage = try KatSupport.binary(vector, "sm")
        let expected = Array(signedMessage.dropFirst(message.count))
        XCTAssertEqual([UInt8](signature), expected, "\(label) signature")
        XCTAssertTrue(
          try algorithm.verify(Data(message), signature: signature, publicKey: keys.publicKey),
          "\(label) verification")
        keys.dispose()
      }
    }
  }
}
