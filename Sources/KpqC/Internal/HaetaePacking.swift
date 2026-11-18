enum HaetaePacking {
  struct SecretKey {
    let matrix: [[[Int]]]
    let first: [[Int]]
    let second: [[Int]]
    let key: [UInt8]
  }
  struct Signature {
    let challenge: [Int]
    let lowBits: [[Int]]
    let highBits: [[Int]]
    let hint: [[Int]]
  }

  static func packBits(_ values: [Int], bits: Int) -> [UInt8] {
    var output = [UInt8]()
    output.reserveCapacity(HaetaeParams.n * bits / 8)
    var accumulator: UInt64 = 0
    var available = 0
    for coefficient in values {
      accumulator |= UInt64(UInt32(truncatingIfNeeded: coefficient)) << UInt64(available)
      available += bits
      while available >= 8 {
        output.append(UInt8(truncatingIfNeeded: accumulator))
        accumulator >>= 8
        available -= 8
      }
    }
    return output
  }
  static func unpackBits(_ input: [UInt8], bits: Int) -> [Int] {
    var output = [Int]()
    output.reserveCapacity(HaetaeParams.n)
    var accumulator: UInt64 = 0
    var available = 0
    var offset = 0
    let mask = (UInt64(1) << UInt64(bits)) - 1
    while output.count < HaetaeParams.n {
      while available < bits {
        accumulator |= UInt64(input[offset]) << UInt64(available)
        offset += 1
        available += 8
      }
      output.append(Int(accumulator & mask))
      accumulator >>= UInt64(bits)
      available -= bits
    }
    return output
  }
  static func packPublicKey(_ p: HaetaeParams, seed: [UInt8], publicVector: [[Int]]) -> [UInt8] {
    let bits = p.mode == 5 ? 16 : 15
    return seed + publicVector.flatMap { packBits($0, bits: bits) }
  }
  static func unpackPublicKey(_ p: HaetaeParams, publicKey: [UInt8]) -> [[[Int]]] {
    let seed = Array(publicKey.prefix(HaetaeParams.seedBytes))
    var offset = HaetaeParams.seedBytes
    let bits = p.mode == 5 ? 16 : 15
    var packed = HaetaePoly.zeroVector(p.k)
    for index in packed.indices {
      packed[index] = unpackBits(Array(publicKey[offset..<(offset + p.polyQBytes)]), bits: bits)
      offset += p.polyQBytes
    }
    var matrix = HaetaePoly.expandMatrix(p, seed: seed, includeFirst: true)
    for row in matrix.indices {
      for column in 1..<p.l { for index in 0..<HaetaeParams.n { matrix[row][column][index] *= 2 } }
    }
    if p.mode == 5 {
      for row in matrix.indices { matrix[row][0] = packed[row] }
    } else {
      let random = HaetaePoly.expandPublicVector(p, seed: seed)
      let firstColumn = HaetaePoly.transformVector(
        HaetaePoly.doubleVector(
          HaetaePoly.subtractVectors(random, HaetaePoly.doubleVector(packed))))
      for row in matrix.indices { matrix[row][0] = firstColumn[row] }
    }
    return matrix
  }
  static func packSecretKey(
    _ p: HaetaeParams, publicKey: [UInt8], first: [[Int]], second: [[Int]], key: [UInt8]
  ) -> [UInt8] {
    publicKey + first.flatMap(packEta)
      + second.flatMap { p.mode == 5 ? packEta($0) : packDoubleEta($0) } + key
  }
  static func unpackSecretKey(_ p: HaetaeParams, secretKey: [UInt8]) -> SecretKey {
    let publicKey = Array(secretKey.prefix(p.publicKeyBytes))
    var offset = p.publicKeyBytes
    var first = HaetaePoly.zeroVector(p.m)
    for index in first.indices {
      first[index] = unpackEta(Array(secretKey[offset..<(offset + 64)]))
      offset += 64
    }
    var second = HaetaePoly.zeroVector(p.k)
    for index in second.indices {
      let packed = Array(secretKey[offset..<(offset + p.poly2EtaBytes)])
      second[index] = p.mode == 5 ? unpackEta(packed) : unpackDoubleEta(packed)
      offset += p.poly2EtaBytes
    }
    let key = Array(secretKey[offset..<(offset + HaetaeParams.seedBytes)])
    return SecretKey(
      matrix: unpackPublicKey(p, publicKey: publicKey), first: first, second: second, key: key)
  }
  static func packHighBits(_ p: HaetaeParams, _ value: [[Int]]) -> [UInt8] {
    if p.mode == 5 { return value.flatMap { packBits($0, bits: 9) } }
    return value.flatMap { polynomial in
      polynomial.map { UInt8(truncatingIfNeeded: $0) } + [UInt8](repeating: 0, count: 32)
    }
  }
  static func packSignature(
    _ p: HaetaeParams, challenge: [Int], lowBits: [[Int]], highBits: [[Int]], hint: [[Int]]
  ) -> [UInt8]? {
    guard let encodedHigh = HaetaeEncoding.encodeHighBits(p, highBits),
      let encodedHint = HaetaeEncoding.encodeHint(p, hint),
      (p.baseEncodedHighZ1...(p.baseEncodedHighZ1 + 255)).contains(encodedHigh.count),
      (p.baseEncodedHint...(p.baseEncodedHint + 255)).contains(encodedHint.count)
    else { return nil }
    let used =
      HaetaeParams.seedBytes + p.l * HaetaeParams.n + 2 + encodedHigh.count + encodedHint.count
    guard used <= p.signatureBytes else { return nil }
    var signature = [UInt8](repeating: 0, count: p.signatureBytes)
    for index in challenge.indices {
      signature[index >> 3] |= UInt8(challenge[index] << (index & 7))
    }
    var offset = HaetaeParams.seedBytes
    for polynomial in lowBits {
      for index in polynomial.indices {
        signature[offset + index] = UInt8(truncatingIfNeeded: polynomial[index])
      }
      offset += HaetaeParams.n
    }
    signature[offset] = UInt8(encodedHigh.count - p.baseEncodedHighZ1)
    offset += 1
    signature[offset] = UInt8(encodedHint.count - p.baseEncodedHint)
    offset += 1
    signature.replaceSubrange(offset..<(offset + encodedHigh.count), with: encodedHigh)
    offset += encodedHigh.count
    signature.replaceSubrange(offset..<(offset + encodedHint.count), with: encodedHint)
    return signature
  }
  static func unpackSignature(_ p: HaetaeParams, signature: [UInt8]) -> Signature? {
    guard signature.count == p.signatureBytes else { return nil }
    let challenge = (0..<HaetaeParams.n).map { Int((signature[$0 >> 3] >> UInt8($0 & 7)) & 1) }
    var offset = HaetaeParams.seedBytes
    var lowBits = HaetaePoly.zeroVector(p.l)
    for vector in lowBits.indices {
      for index in 0..<HaetaeParams.n {
        lowBits[vector][index] = Int(Int8(bitPattern: signature[offset + index]))
      }
      offset += HaetaeParams.n
    }
    let highLength = Int(signature[offset]) + p.baseEncodedHighZ1
    offset += 1
    let hintLength = Int(signature[offset]) + p.baseEncodedHint
    offset += 1
    guard offset + highLength + hintLength <= signature.count,
      let highBits = HaetaeEncoding.decodeHighBits(
        p, Array(signature[offset..<(offset + highLength)]))
    else { return nil }
    offset += highLength
    guard let hint = HaetaeEncoding.decodeHint(p, Array(signature[offset..<(offset + hintLength)]))
    else { return nil }
    offset += hintLength
    guard signature[offset...].allSatisfy({ $0 == 0 }) else { return nil }
    return Signature(challenge: challenge, lowBits: lowBits, highBits: highBits, hint: hint)
  }
  private static func packEta(_ value: [Int]) -> [UInt8] { packBits(value.map { 1 - $0 }, bits: 2) }
  private static func unpackEta(_ value: [UInt8]) -> [Int] {
    unpackBits(value, bits: 2).map { 1 - $0 }
  }
  private static func packDoubleEta(_ value: [Int]) -> [UInt8] {
    packBits(value.map { 2 - $0 }, bits: 3)
  }
  private static func unpackDoubleEta(_ value: [UInt8]) -> [Int] {
    unpackBits(value, bits: 3).map { 2 - $0 }
  }
}
