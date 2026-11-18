enum SmaugTCore {
  struct KeyPair {
    let publicKey: [UInt8]
    let secretKey: [UInt8]
  }
  struct Encapsulation {
    let ciphertext: [UInt8]
    let sharedSecret: [UInt8]
  }

  private struct Params {
    let k: Int
    let logQ: Int
    let logP: Int
    let logPPrime: Int
    let cbdSeedBytes: Int
    let messageBytes: Int
    let hammingWeight: Int
    let timer: Bool

    var publicKeyBytes: Int { pkSeedBytes + k * logQ * n / 8 }
    var pkeSecretKeyBytes: Int { k * n / 4 }
    var secretKeyBytes: Int { pkeSecretKeyBytes + tBytes + publicKeyBytes }
    var ciphertextBytes: Int { k * logP * n / 8 + logPPrime * n / 8 }
  }

  private struct PublicParts {
    let matrix: [[[UInt16]]]
    let vector: [[UInt16]]
  }

  private static let n = 256
  private static let cryptoBytes = 32
  private static let tBytes = 32
  private static let pkSeedBytes = 32
  private static let hwtSeedBytes = 616
  private static let mode1 = Params(
    k: 2, logQ: 10, logP: 8, logPPrime: 5, cbdSeedBytes: 96, messageBytes: 32, hammingWeight: 70,
    timer: false)
  private static let mode3 = Params(
    k: 3, logQ: 11, logP: 9, logPPrime: 4, cbdSeedBytes: 64, messageBytes: 32, hammingWeight: 88,
    timer: false)
  private static let mode5 = Params(
    k: 4, logQ: 11, logP: 9, logPPrime: 7, cbdSeedBytes: 128, messageBytes: 32, hammingWeight: 87,
    timer: false)
  private static let modeT = Params(
    k: 2, logQ: 10, logP: 8, logPPrime: 3, cbdSeedBytes: 96, messageBytes: 16, hammingWeight: 70,
    timer: true)

  static func keyPair(algorithm: Int) throws -> KeyPair {
    let p = try params(algorithm)
    var publicKey = [UInt8](repeating: 0, count: p.publicKeyBytes)
    var secretKey = [UInt8](repeating: 0, count: p.secretKeyBytes)
    try keyPairInternal(
      p, publicKey: &publicKey, secretKey: &secretKey,
      rejectionKey: Entropy.bytes(count: 32), seed: Entropy.bytes(count: 32)
    )
    return KeyPair(publicKey: publicKey, secretKey: secretKey)
  }

  static func encapsulate(algorithm: Int, publicKey: [UInt8]) throws -> Encapsulation {
    let p = try params(algorithm)
    guard publicKey.count == p.publicKeyBytes else {
      throw KpqCError.coreFailure(operation: "encapsulation", status: -1)
    }
    let message = try Entropy.bytes(count: p.messageBytes)
    let material = hashG(message, Fips202.sha3Digest256(publicKey))
    var ciphertext = [UInt8](repeating: 0, count: p.ciphertextBytes)
    indcpaEncrypt(
      p, output: &ciphertext, publicKey: publicKey, message: message,
      seed: Array(material.prefix(32)))
    return Encapsulation(ciphertext: ciphertext, sharedSecret: Array(material[32..<64]))
  }

  static func decapsulate(algorithm: Int, ciphertext: [UInt8], secretKey: [UInt8]) throws -> [UInt8]
  {
    let p = try params(algorithm)
    guard ciphertext.count == p.ciphertextBytes, secretKey.count == p.secretKeyBytes else {
      throw KpqCError.coreFailure(operation: "decapsulation", status: -1)
    }
    let pkeBytes = p.pkeSecretKeyBytes
    let publicKey = Array(secretKey[(pkeBytes + tBytes)..<secretKey.count])
    let message = indcpaDecrypt(
      p, secretKey: Array(secretKey.prefix(pkeBytes)), ciphertext: ciphertext)
    let validMaterial = hashG(message, Fips202.sha3Digest256(publicKey))
    var expected = [UInt8](repeating: 0, count: p.ciphertextBytes)
    indcpaEncrypt(
      p, output: &expected, publicKey: publicKey, message: message,
      seed: Array(validMaterial.prefix(32)))
    let fallbackMaterial = hashG(
      Array(secretKey[pkeBytes..<(pkeBytes + tBytes)]), Fips202.sha3Digest256(ciphertext)
    )
    var sharedSecret = [UInt8](repeating: 0, count: cryptoBytes)
    ConstantTime.select(
      into: &sharedSecret,
      fallback: Array(fallbackMaterial[32..<64]),
      valid: Array(validMaterial[32..<64]),
      chooseValid: ConstantTime.equal(ciphertext, expected)
    )
    return sharedSecret
  }

  private static func params(_ algorithm: Int) throws -> Params {
    switch algorithm {
    case 12: mode1
    case 13: mode3
    case 14: mode5
    case 15: modeT
    default: throw KpqCError.coreFailure(operation: "algorithm selection", status: -1)
    }
  }

  private static func zeroVector(_ k: Int) -> [[UInt16]] {
    [[UInt16]](repeating: [UInt16](repeating: 0, count: n), count: k)
  }

  private static func signed(_ value: UInt16) -> Int { Int(Int16(bitPattern: value)) }
  private static func u16(_ value: Int) -> UInt16 { UInt16(truncatingIfNeeded: value) }

  private static func packPoly(
    _ output: inout [UInt8], offset: Int, polynomial: [UInt16], bits: Int, scaled: Bool
  ) {
    let length = bits * n / 8
    output.replaceSubrange(offset..<(offset + length), with: repeatElement(0, count: length))
    let mask = (1 << bits) - 1
    let shift = 16 - bits
    var bitPosition = 0
    for coefficient in polynomial {
      let value = scaled ? Int(coefficient >> shift) & mask : Int(coefficient) & mask
      for bit in 0..<bits {
        output[offset + (bitPosition >> 3)] |= UInt8(((value >> bit) & 1) << (bitPosition & 7))
        bitPosition += 1
      }
    }
  }

  private static func unpackPoly(
    _ polynomial: inout [UInt16], input: [UInt8], offset: Int, bits: Int, scaled: Bool
  ) {
    let shift = 16 - bits
    var bitPosition = 0
    for index in polynomial.indices {
      var value = 0
      for bit in 0..<bits {
        value |= ((Int(input[offset + (bitPosition >> 3)]) >> (bitPosition & 7)) & 1) << bit
        bitPosition += 1
      }
      polynomial[index] = UInt16(scaled ? value << shift : value)
    }
  }

  private static func packSecret(_ output: inout [UInt8], secret: [[UInt16]]) {
    for polynomial in secret.indices {
      let offset = polynomial * (n / 4)
      for index in 0..<(n / 4) {
        var packed = 0
        for item in 0..<4 {
          packed |= ((1 - signed(secret[polynomial][4 * index + item])) & 3) << (2 * item)
        }
        output[offset + index] = UInt8(packed)
      }
    }
  }

  private static func unpackSecret(_ p: Params, input: [UInt8]) -> [[UInt16]] {
    var secret = zeroVector(p.k)
    for polynomial in secret.indices {
      let offset = polynomial * (n / 4)
      for index in 0..<(n / 4) {
        let value = Int(input[offset + index])
        for item in 0..<4 {
          secret[polynomial][4 * index + item] = u16(1 - ((value >> (2 * item)) & 3))
        }
      }
    }
    return secret
  }

  private static func packVector(
    _ output: inout [UInt8], offset: Int, vector: [[UInt16]], bits: Int, scaled: Bool
  ) {
    let polynomialBytes = bits * n / 8
    for index in vector.indices {
      packPoly(
        &output, offset: offset + index * polynomialBytes, polynomial: vector[index], bits: bits,
        scaled: scaled)
    }
  }

  private static func unpackVector(
    _ p: Params, input: [UInt8], offset: Int, bits: Int, scaled: Bool
  ) -> [[UInt16]] {
    let polynomialBytes = bits * n / 8
    var vector = zeroVector(p.k)
    for index in vector.indices {
      unpackPoly(
        &vector[index], input: input, offset: offset + index * polynomialBytes, bits: bits,
        scaled: scaled)
    }
    return vector
  }

  private static func multiplyAccumulate(
    _ output: inout [UInt16], _ left: [UInt16], _ right: [UInt16]
  ) {
    for i in 0..<n {
      let a = UInt32(left[i])
      for j in 0..<n {
        let product = a * UInt32(right[j])
        let index = i + j
        let target = index & (n - 1)
        output[target] =
          index < n
          ? output[target] &+ UInt16(truncatingIfNeeded: product)
          : output[target] &- UInt16(truncatingIfNeeded: product)
      }
    }
  }

  private static func vectorMultiply(_ left: [[UInt16]], _ right: [[UInt16]]) -> [UInt16] {
    var output = [UInt16](repeating: 0, count: n)
    for index in left.indices { multiplyAccumulate(&output, left[index], right[index]) }
    return output
  }

  private static func shiftLeft(_ value: UInt16, _ shift: Int) -> UInt16 {
    UInt16(truncatingIfNeeded: UInt32(value) << UInt32(shift))
  }

  private static func expandA(_ p: Params, seed: [UInt8]) -> [[[UInt16]]] {
    var matrix = [[[UInt16]]](repeating: zeroVector(p.k), count: p.k)
    var extended = seed + [0, 0]
    for row in 0..<p.k {
      for column in 0..<p.k {
        extended[pkSeedBytes] = UInt8(row)
        extended[pkSeedBytes + 1] = UInt8(column)
        let bytes = Fips202.shake128(extended, count: p.logQ * n / 8)
        unpackPoly(&matrix[row][column], input: bytes, offset: 0, bits: p.logQ, scaled: true)
      }
    }
    return matrix
  }

  private static func sparseCbd(_ p: Params, bytes: [UInt8]) -> [UInt16] {
    var output = [UInt16](repeating: 0, count: n)
    switch p.cbdSeedBytes {
    case 96:
      for block in 0..<(bytes.count / 3) {
        let value =
          UInt32(bytes[3 * block]) | UInt32(bytes[3 * block + 1]) << 8 | UInt32(
            bytes[3 * block + 2]) << 16
        var present = value & 0x0024_9249
        present &= (value >> 1) & 0x0024_9249
        let signs = (value >> 2) & 0x0024_9249
        for index in 0..<8 {
          let magnitude = Int((present >> UInt32(3 * index)) & 1)
          output[8 * block + index] = u16(
            ((signs >> UInt32(3 * index)) & 1) == 0 ? magnitude : -magnitude)
        }
      }
    case 64:
      for block in 0..<(bytes.count / 4) {
        let value = littleInt(bytes, 4 * block)
        for index in 0..<16 {
          output[16 * block + index] = u16(
            Int((value >> UInt32(2 * index)) & 1) - Int((value >> UInt32(2 * index + 1)) & 1))
        }
      }
    case 128:
      for block in 0..<(bytes.count / 4) {
        let value = littleInt(bytes, 4 * block)
        var present = value & 0x1111_1111
        present |= (value >> 1) & 0x1111_1111
        present &= (value >> 2) & 0x1111_1111
        let signs = (value >> 3) & 0x1111_1111
        for index in 0..<8 {
          let magnitude = Int((present >> UInt32(4 * index)) & 1)
          output[8 * block + index] = u16(
            ((signs >> UInt32(4 * index)) & 1) == 0 ? magnitude : -magnitude)
        }
      }
    default: preconditionFailure("unsupported CBD size")
    }
    return output
  }

  private static func expandR(_ p: Params, seed: [UInt8]) -> [[UInt16]] {
    var output = zeroVector(p.k)
    var extended = seed + [0]
    for index in output.indices {
      extended[32] = UInt8(index)
      output[index] = sparseCbd(p, bytes: Fips202.shake256(extended, count: p.cbdSeedBytes))
    }
    return output
  }

  private static func gaussianPoly(_ p: Params, seed: [UInt8]) -> [UInt16] {
    let bytes = Fips202.shake256(seed, count: 320)
    var random = [UInt64](repeating: 0, count: 40)
    for block in 0..<4 {
      for column in 0..<10 {
        var lane: UInt64 = 0
        for row in 0..<8 {
          lane |= UInt64(bytes[block * 80 + row * 10 + column]) << UInt64(8 * row)
        }
        random[block * 10 + column] = lane
      }
    }
    var output = [UInt16](repeating: 0, count: n)
    for block in 0..<4 {
      let offset = block * 10
      let x0 = random[offset]
      let x1 = random[offset + 1]
      let x2 = random[offset + 2]
      let x3 = random[offset + 3]
      let x4 = random[offset + 4]
      let x5 = random[offset + 5]
      let x6 = random[offset + 6]
      let x7 = random[offset + 7]
      let x8 = random[offset + 8]
      let low =
        (x0 & x1 & x2 & x3 & x4 & x5 & x7 & ~x8)
        | (x0 & x3 & x4 & x5 & x6 & x8) | (x1 & x3 & x4 & x5 & x6 & x8)
        | (x2 & x3 & x4 & x5 & x6 & x8) | (~x2 & ~x3 & ~x6 & x8)
        | (~x1 & ~x3 & ~x6 & x8) | (x6 & x7 & ~x8) | (~x5 & ~x6 & x8)
        | (~x4 & ~x6 & x8) | (~x7 & x8)
      let high = (x1 & x2 & x4 & x5 & x7 & x8) | (x3 & x4 & x5 & x7 & x8) | (x6 & x7 & x8)
      let signs = random[offset + 9]
      for bit in 0..<64 {
        var magnitude = Int((low >> UInt64(bit)) & 1 | ((high >> UInt64(bit)) & 1) << 1)
        if (signs >> UInt64(bit)) & 1 != 0 { magnitude = -magnitude }
        output[block * 64 + bit] = shiftLeft(u16(magnitude), 16 - p.logQ)
      }
    }
    return output
  }

  private static func gaussianVector(_ p: Params, seed: [UInt8]) -> [[UInt16]] {
    var output = zeroVector(p.k)
    var extended = seed + [0]
    for index in output.indices {
      extended[32] = UInt8(p.k * index)
      output[index] = gaussianPoly(p, seed: extended)
    }
    return output
  }

  private static func hwt(_ p: Params, seed: [UInt8]) -> [UInt16]? {
    let shake = Fips202.shake256Stream()
    shake.absorb(seed)
    let bytes = shake.squeeze(count: hwtSeedBytes)
    var random = [UInt32](repeating: 0, count: hwtSeedBytes / 2)
    for index in random.indices { random[index] = UInt32(littleShort(bytes, 2 * index)) }
    var shuffled = [UInt16](repeating: 0, count: n)
    var extra = n
    for index in shuffled.indices {
      let range = n - index
      let threshold = 0x1_0000 % range
      var product = random[index] * UInt32(range)
      while Int(product & 0xffff) < threshold {
        guard extra < random.count else { return nil }
        product = random[extra] * UInt32(range)
        extra += 1
      }
      shuffled[index] = UInt16(product >> 16)
    }
    let signs = shake.squeeze(count: n / 4)
    var output = [UInt16](repeating: 0, count: n)
    var cutoff = n - p.hammingWeight
    for index in 0..<n {
      let selected = (Int(shuffled[index]) - cutoff) >> 15
      cutoff += selected
      let magnitude = 1 + selected
      let signByte = Int(signs[((index >> 7) << 4) + (index & 0x0f)])
      let sign = (signByte >> ((index >> 4) & 7)) & 1
      output[index] = u16(-magnitude & ((sign << 1) - 1))
    }
    return output
  }

  private static func expandSecret(_ p: Params, seed: [UInt8]) -> [[UInt16]] {
    var output = zeroVector(p.k)
    for index in output.indices {
      var retry = 0
      while true {
        var extended = seed + [UInt8(index * p.k), UInt8(truncatingIfNeeded: retry)]
        if let sample = hwt(p, seed: extended) {
          output[index] = sample
          break
        }
        retry += 1
        extended.removeAll(keepingCapacity: false)
      }
    }
    return output
  }

  private static func matrixVectorSubtract(
    _ p: Params, output: inout [[UInt16]], matrix: [[[UInt16]]], vector: [[UInt16]]
  ) {
    let shift = 16 - p.logQ
    for row in matrix.indices {
      var lowered = zeroVector(p.k)
      for item in matrix[row].indices {
        for index in 0..<n { lowered[item][index] = u16(signed(matrix[row][item][index]) >> shift) }
      }
      let product = vectorMultiply(lowered, vector)
      for index in 0..<n { output[row][index] &-= shiftLeft(product[index], shift) }
    }
  }

  private static func transposeMatrixVector(_ p: Params, matrix: [[[UInt16]]], vector: [[UInt16]])
    -> [[UInt16]]
  {
    let shift = 16 - p.logQ
    var output = zeroVector(p.k)
    for column in 0..<p.k {
      var lowered = zeroVector(p.k)
      for row in 0..<p.k {
        for index in 0..<n {
          lowered[row][index] = u16(signed(matrix[row][column][index]) >> shift)
        }
      }
      let product = vectorMultiply(lowered, vector)
      for index in 0..<n { output[column][index] = shiftLeft(product[index], shift) }
    }
    return output
  }

  private static func vectorMultiplyAdd(
    _ output: inout [UInt16], left: [[UInt16]], right: [[UInt16]], shift: Int
  ) {
    var lowered = zeroVector(left.count)
    for polynomial in left.indices {
      for index in 0..<n {
        lowered[polynomial][index] = u16(signed(left[polynomial][index]) >> shift)
      }
    }
    let product = vectorMultiply(lowered, right)
    for index in 0..<n { output[index] &+= shiftLeft(product[index], shift) }
  }

  private static func keyPairInternal(
    _ p: Params, publicKey: inout [UInt8], secretKey: inout [UInt8], rejectionKey: [UInt8],
    seed: [UInt8]
  ) throws {
    let expanded = Fips202.sha3Digest512(seed)
    let secretSeed = Array(expanded.prefix(32))
    let matrixSeed = Array(expanded[32..<64])
    let secret = expandSecret(p, seed: secretSeed)
    let matrix = expandA(p, seed: matrixSeed)
    var publicVector = gaussianVector(p, seed: secretSeed)
    matrixVectorSubtract(p, output: &publicVector, matrix: matrix, vector: secret)
    publicKey.replaceSubrange(0..<32, with: matrixSeed)
    packVector(&publicKey, offset: 32, vector: publicVector, bits: p.logQ, scaled: true)
    let pkeBytes = p.pkeSecretKeyBytes
    packSecret(&secretKey, secret: secret)
    secretKey.replaceSubrange(pkeBytes..<(pkeBytes + 32), with: rejectionKey)
    secretKey.replaceSubrange((pkeBytes + 32)..<secretKey.count, with: publicKey)
  }

  private static func unpackPublic(_ p: Params, publicKey: [UInt8]) -> PublicParts {
    let matrixSeed = Array(publicKey.prefix(32))
    return PublicParts(
      matrix: expandA(p, seed: matrixSeed),
      vector: unpackVector(p, input: publicKey, offset: 32, bits: p.logQ, scaled: true)
    )
  }

  private static func encodeMessage(_ p: Params, message: [UInt8]) -> [UInt16] {
    var output = [UInt16](repeating: 0, count: n)
    if p.timer {
      for index in 0..<128 {
        let value: UInt16 = (message[index >> 3] >> UInt8(index & 7)) & 1 != 0 ? 32767 : 0
        output[index] = value
        output[index + 128] = value
      }
    } else {
      for index in 0..<n where (message[index >> 3] >> UInt8(index & 7)) & 1 != 0 {
        output[index] = 0x8000
      }
    }
    return output
  }

  private static func indcpaEncrypt(
    _ p: Params, output: inout [UInt8], publicKey: [UInt8], message: [UInt8], seed: [UInt8]
  ) {
    let parts = unpackPublic(p, publicKey: publicKey)
    let ephemeral = expandR(p, seed: seed)
    var c1 = transposeMatrixVector(p, matrix: parts.matrix, vector: ephemeral)
    let shift1 = 16 - p.logP
    let add1 = 1 << (shift1 - 1)
    let mask1 = 0xffff << shift1
    for polynomial in c1.indices {
      for index in 0..<n {
        c1[polynomial][index] = UInt16(((Int(c1[polynomial][index]) + add1) & mask1) >> shift1)
      }
    }
    var c2 = encodeMessage(p, message: message)
    vectorMultiplyAdd(&c2, left: parts.vector, right: ephemeral, shift: 16 - p.logQ)
    let shift2 = 16 - p.logPPrime
    let add2 = 1 << (shift2 - 1)
    let mask2 = 0xffff << shift2
    for index in 0..<n { c2[index] = UInt16(((Int(c2[index]) + add2) & mask2) >> shift2) }
    let c1Bytes = p.k * p.logP * n / 8
    packVector(&output, offset: 0, vector: c1, bits: p.logP, scaled: false)
    packPoly(&output, offset: c1Bytes, polynomial: c2, bits: p.logPPrime, scaled: false)
  }

  private static func flipAbs(_ value: UInt16) -> Int {
    let difference = u16(Int(value) - 32767)
    let mask = signed(difference) >> 15
    return (signed(difference) + mask) ^ mask & 0xffff
  }

  private static func decodeMessage(_ p: Params, polynomial: [UInt16]) -> [UInt8] {
    var message = [UInt8](repeating: 0, count: p.messageBytes)
    if p.timer {
      for index in 0..<128 {
        var value = (flipAbs(polynomial[index]) + flipAbs(polynomial[index + 128]) - 32767) & 0xffff
        value >>= 15
        message[index >> 3] |= UInt8(value << (index & 7))
      }
    } else {
      for index in 0..<n {
        let value = u16(Int(polynomial[index]) + 0x4000)
        message[index >> 3] |= UInt8(((signed(value) >> 15) & 1) << (index & 7))
      }
    }
    return message
  }

  private static func indcpaDecrypt(_ p: Params, secretKey: [UInt8], ciphertext: [UInt8]) -> [UInt8]
  {
    let secret = unpackSecret(p, input: secretKey)
    let c1Bytes = p.k * p.logP * n / 8
    var c1 = unpackVector(p, input: ciphertext, offset: 0, bits: p.logP, scaled: false)
    var delta = [UInt16](repeating: 0, count: n)
    unpackPoly(&delta, input: ciphertext, offset: c1Bytes, bits: p.logPPrime, scaled: false)
    for polynomial in c1.indices {
      for index in 0..<n { c1[polynomial][index] = shiftLeft(c1[polynomial][index], 16 - p.logP) }
    }
    for index in 0..<n { delta[index] = shiftLeft(delta[index], 16 - p.logPPrime) }
    vectorMultiplyAdd(&delta, left: c1, right: secret, shift: 16 - p.logP)
    return decodeMessage(p, polynomial: delta)
  }

  private static func hashG(_ first: [UInt8], _ second: [UInt8]) -> [UInt8] {
    let shake = Fips202.shake256Stream()
    shake.absorb(first)
    shake.absorb(second)
    return shake.squeeze(count: 64)
  }

  private static func littleShort(_ input: [UInt8], _ offset: Int) -> Int {
    Int(input[offset]) | Int(input[offset + 1]) << 8
  }

  private static func littleInt(_ input: [UInt8], _ offset: Int) -> UInt32 {
    UInt32(input[offset]) | UInt32(input[offset + 1]) << 8
      | UInt32(input[offset + 2]) << 16 | UInt32(input[offset + 3]) << 24
  }
}
