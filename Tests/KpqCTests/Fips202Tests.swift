import XCTest

@testable import KpqC

final class Fips202Tests: XCTestCase {
  func testSha3KnownAnswers() {
    XCTAssertEqual(
      hex(Fips202.sha3Digest256([])),
      "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    )
    XCTAssertEqual(
      hex(Fips202.sha3Digest512([])),
      "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
        + "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
    )
  }

  func testShakeKnownAnswers() {
    XCTAssertEqual(
      hex(Fips202.shake128([], count: 32)),
      "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    )
    XCTAssertEqual(
      hex(Fips202.shake256([], count: 64)),
      "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        + "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
    )
  }

  func testIncrementalShakeMatchesOneShot() {
    let input = Array("portable Swift".utf8)
    let stream = Fips202.shake256Stream()
    stream.absorb(Array(input.prefix(5)))
    stream.absorb(Array(input.dropFirst(5)))
    XCTAssertEqual(stream.squeeze(count: 97), Fips202.shake256(input, count: 97))
  }

  func testConstantTimeUtilities() {
    XCTAssertEqual(ConstantTime.equal([1, 2, 3], [1, 2, 3]), 1)
    XCTAssertEqual(ConstantTime.equal([1, 2, 3], [1, 2, 4]), 0)
    XCTAssertEqual(ConstantTime.equal([1], [1, 0]), 0)

    var output = [UInt8](repeating: 0, count: 3)
    ConstantTime.select(into: &output, fallback: [1, 2, 3], valid: [4, 5, 6], chooseValid: 0)
    XCTAssertEqual(output, [1, 2, 3])
    ConstantTime.select(into: &output, fallback: [1, 2, 3], valid: [4, 5, 6], chooseValid: 1)
    XCTAssertEqual(output, [4, 5, 6])
  }

  private func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
  }
}
