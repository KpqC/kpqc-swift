enum HaetaeCore {
  struct KeyPair {
    let publicKey: [UInt8]
    let secretKey: [UInt8]
  }
  private struct VectorDecomposition {
    let high: [[Int]]
    let low: [[Int]]
  }

  static func keyPair(algorithm: Int) throws -> KeyPair {
    let p = try HaetaeParams.forAlgorithm(algorithm)
    let expanded = Fips202.shake256(
      try Entropy.bytes(count: HaetaeParams.seedBytes),
      count: 2 * HaetaeParams.seedBytes + HaetaeParams.crhBytes)
    let matrixSeed = Array(expanded[0..<HaetaeParams.seedBytes])
    let secretSeed = Array(
      expanded[HaetaeParams.seedBytes..<(HaetaeParams.seedBytes + HaetaeParams.crhBytes)])
    let key = Array(expanded[(HaetaeParams.seedBytes + HaetaeParams.crhBytes)...])
    let matrix = HaetaePoly.expandMatrix(p, seed: matrixSeed, includeFirst: false)
    let publicRandom = p.mode == 5 ? nil : HaetaePoly.expandPublicVector(p, seed: matrixSeed)
    var counter = 0
    while true {
      let secret = HaetaePoly.expandSecret(p, seed: secretSeed, nonce: counter)
      let first = secret.first
      var second = secret.second
      counter += p.m + p.k
      if p.mode == 5
        && Double(HaetaeFft.secretSingularValue(p, first, second)) > p.gamma * p.gamma
          * Double(HaetaeParams.n)
      {
        continue
      }
      var publicVector = HaetaePoly.multiplyMatrix(matrix, HaetaePoly.transformVector(first))
      if p.mode == 5 {
        publicVector = HaetaePoly.conditionalAddQ(
          HaetaePoly.doubleNegateMontgomery(
            HaetaePoly.addVectors(
              HaetaePoly.convertFromMontgomery(publicVector), HaetaePoly.transformVector(second))))
      } else {
        publicVector = HaetaePoly.freezeVector(
          HaetaePoly.addVectors(
            HaetaePoly.addVectors(HaetaePoly.inverseTransformVector(publicVector), second),
            publicRandom!))
        let decomposition = HaetaePoly.publicKeyDecompose(publicVector)
        publicVector = decomposition.high
        for vector in second.indices {
          for index in 0..<HaetaeParams.n {
            second[vector][index] -= decomposition.low[vector][index]
          }
        }
        if Double(HaetaeFft.secretSingularValue(p, first, second)) > p.gamma * p.gamma
          * Double(HaetaeParams.n)
        {
          continue
        }
      }
      let publicKey = HaetaePacking.packPublicKey(p, seed: matrixSeed, publicVector: publicVector)
      return KeyPair(
        publicKey: publicKey,
        secretKey: HaetaePacking.packSecretKey(
          p, publicKey: publicKey, first: first, second: second, key: key))
    }
  }

  static func sign(algorithm: Int, message: [UInt8], secretKey: [UInt8], context: [UInt8]) throws
    -> [UInt8]
  {
    let p = try HaetaeParams.forAlgorithm(algorithm)
    guard secretKey.count == p.secretKeyBytes, context.count <= 255 else {
      throw KpqCError.coreFailure(operation: "signing", status: -1)
    }
    let randomness = try Entropy.bytes(count: HaetaeParams.seedBytes)
    let unpacked = HaetaePacking.unpackSecretKey(p, secretKey: secretKey)
    let publicKey = Array(secretKey.prefix(p.publicKeyBytes))
    let messageDigest = digest(publicKey, prefixContext(context), message)
    let seed = digest(unpacked.key, randomness, messageDigest)
    let transformedFirst = HaetaePoly.transformVector(unpacked.first)
    let transformedSecond = HaetaePoly.transformVector(unpacked.second)
    let b0Limit =
      Int64(p.b0Squared) * Int64(HaetaeParams.fixedScale) * Int64(HaetaeParams.fixedScale)
    let b1Limit =
      Int64(p.b1Squared) * Int64(HaetaeParams.fixedScale) * Int64(HaetaeParams.fixedScale)
    var counter = 0
    while true {
      let sampled = HaetaeSampler.sampleHyperball(p, seed: seed, nonce: counter)
      counter = sampled.nextNonce
      let roundedFirst = HaetaeSampler.roundFixed(sampled.first)
      let roundedSecond = HaetaeSampler.roundFixed(sampled.second)
      let roundedFirstZero = roundedFirst[0]
      var product = HaetaePoly.inverseTransformVector(
        HaetaePoly.multiplyMatrix(unpacked.matrix, HaetaePoly.transformVector(roundedFirst)))
      product = HaetaePoly.addVectors(product, HaetaePoly.doubleVector(roundedSecond))
      product = HaetaePoly.freezeVector2Q(
        HaetaePoly.recoverCrtVector(product, firstMod2: roundedFirstZero))
      let highBits = HaetaePoly.hintHighBits(p, product)
      let parity = HaetaePoly.leastSignificantBits(roundedFirstZero)
      let packed = HaetaePacking.packHighBits(p, highBits) + HaetaePacking.packBits(parity, bits: 1)
      let challenge = HaetaePoly.challenge(
        p, packed: packed, digest: Array(messageDigest.prefix(HaetaeParams.seedBytes)))
      let transformedChallenge = HaetaePoly.transform(challenge)
      var challengeFirst = HaetaePoly.zeroVector(p.l)
      challengeFirst[0] = challenge
      for index in 1..<p.l {
        challengeFirst[index] = HaetaePoly.inverseTransform(
          HaetaePoly.pointwise(transformedFirst[index - 1], transformedChallenge))
      }
      let challengeSecond = HaetaePoly.inverseTransformVector(
        HaetaePoly.multiplyPolynomialVector(transformedSecond, transformedChallenge))
      let signBit = Int(sampled.bit & 1)
      let first = HaetaeSampler.addFixedSignedInteger(sampled.first, challengeFirst, sign: signBit)
      let second = HaetaeSampler.addFixedSignedInteger(
        sampled.second, challengeSecond, sign: signBit)
      if HaetaeMath.squaredNorm([first, second]) > b1Limit { continue }
      if sampled.bit & 2 != 0
        && HaetaeMath.squaredNorm([
          HaetaeSampler.doubleMinusFixedVectors(first, sampled.first),
          HaetaeSampler.doubleMinusFixedVectors(second, sampled.second),
        ]) < b0Limit
      {
        continue
      }
      let roundedZ1 = HaetaeSampler.roundFixed(first)
      let roundedZ2 = HaetaeSampler.roundFixed(second)
      var hintBase = HaetaePoly.subtractVectors(product, HaetaePoly.doubleVector(roundedZ2))
      hintBase = HaetaePoly.hintHighBits(p, HaetaePoly.freezeVector2Q(hintBase))
      let hint = addNegativeHintModulus(p, HaetaePoly.subtractVectors(highBits, hintBase))
      let decomposed = decomposeVector(roundedZ1)
      if let signature = HaetaePacking.packSignature(
        p, challenge: challenge, lowBits: decomposed.low, highBits: decomposed.high, hint: hint)
      {
        return signature
      }
    }
  }

  static func verify(
    algorithm: Int, signature: [UInt8], message: [UInt8], publicKey: [UInt8], context: [UInt8]
  ) throws -> Bool {
    let p = try HaetaeParams.forAlgorithm(algorithm)
    guard publicKey.count == p.publicKeyBytes, context.count <= 255,
      let decoded = HaetaePacking.unpackSignature(p, signature: signature)
    else { return false }
    let matrix = HaetaePacking.unpackPublicKey(p, publicKey: publicKey)
    let first = (0..<p.l).map {
      HaetaePoly.composePolynomial(decoded.highBits[$0], decoded.lowBits[$0])
    }
    var norm = HaetaeMath.squaredNorm([first])
    let difference = HaetaePoly.subtract(first[0], decoded.challenge)
    let parity = HaetaePoly.leastSignificantBits(difference)
    var product = HaetaePoly.inverseTransformVector(
      HaetaePoly.multiplyMatrix(matrix, HaetaePoly.transformVector(first)))
    product = HaetaePoly.freezeVector2Q(HaetaePoly.recoverCrtVector(product, firstMod2: parity))
    let recoveredHigh = HaetaePoly.normalizeHint(
      p, HaetaePoly.addVectors(HaetaePoly.hintHighBits(p, product), decoded.hint))
    var second = HaetaePoly.subtractVectors(HaetaePoly.multiplyByAlpha(p, recoveredHigh), product)
    second[0] = HaetaePoly.add(second[0], parity)
    second = HaetaePoly.divideVectorBy2(HaetaePoly.reduceVector2Q(second))
    norm += HaetaeMath.squaredNorm([second])
    guard norm <= Int64(p.b2Squared) else { return false }
    let packed =
      HaetaePacking.packHighBits(p, recoveredHigh) + HaetaePacking.packBits(parity, bits: 1)
    let messageDigest = digest(publicKey, prefixContext(context), message)
    let expected = HaetaePoly.challenge(
      p, packed: packed, digest: Array(messageDigest.prefix(HaetaeParams.seedBytes)))
    return zip(expected, decoded.challenge).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
  }

  private static func digest(_ values: [UInt8]...) -> [UInt8] {
    let shake = Fips202.shake256Stream()
    values.forEach(shake.absorb)
    return shake.squeeze(count: HaetaeParams.crhBytes)
  }
  private static func prefixContext(_ context: [UInt8]) -> [UInt8] {
    [UInt8(context.count)] + context
  }
  private static func decomposeVector(_ value: [[Int]]) -> VectorDecomposition {
    var high = HaetaePoly.zeroVector(value.count)
    var low = high
    for index in value.indices {
      let parts = HaetaePoly.decomposePolynomial(value[index])
      high[index] = parts.high
      low[index] = parts.low
    }
    return VectorDecomposition(high: high, low: low)
  }
  private static func addNegativeHintModulus(_ p: HaetaeParams, _ value: [[Int]]) -> [[Int]] {
    let modulus = (HaetaeParams.doubleQ - 2) / p.alphaHint
    return value.map { $0.map { $0 < 0 ? $0 + modulus : $0 } }
  }
}
