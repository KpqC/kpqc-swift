import Foundation
import XCTest

@testable import KpqC

final class KemKatTests: XCTestCase {
  private let cases: [(KeyEncapsulationAlgorithm, String)] = [
    (ntruplus768, "ntruplus/768"),
    (ntruplus864, "ntruplus/864"),
    (ntruplus1152, "ntruplus/1152"),
    (smaugt128, "smaugt/mode1"),
    (smaugt192, "smaugt/mode3"),
    (smaugt256, "smaugt/mode5"),
    (timer, "smaugt/modet"),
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
        let result = try algorithm.encapsulate(keys.publicKey)
        XCTAssertEqual(
          [UInt8](result.ciphertext), try KatSupport.binary(vector, "ct"),
          "\(label) ciphertext")
        XCTAssertEqual(
          [UInt8](result.sharedSecret), try KatSupport.binary(vector, "ss"),
          "\(label) shared secret")
        XCTAssertEqual(
          try algorithm.decapsulate(result.ciphertext, secretKey: keys.secretKey),
          result.sharedSecret)
        result.dispose()
        keys.dispose()
      }
    }
  }
}
