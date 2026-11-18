enum HaetaePoly {
  struct Decomposition {
    let high: [Int]
    let low: [Int]
  }
  struct VectorDecomposition {
    let high: [[Int]]
    let low: [[Int]]
  }
  struct SecretVectors {
    let first: [[Int]]
    let second: [[Int]]
  }

  static func add(_ left: [Int], _ right: [Int]) -> [Int] {
    zip(left, right).map(+)
  }
  static func subtract(_ left: [Int], _ right: [Int]) -> [Int] {
    zip(left, right).map(-)
  }
  static func pointwise(_ left: [Int], _ right: [Int]) -> [Int] {
    zip(left, right).map { HaetaeMath.montgomeryReduce(Int64($0) * Int64($1)) }
  }
  static func pointwiseAccumulate(_ left: [[Int]], _ right: [[Int]]) -> [Int] {
    var output = [Int](repeating: 0, count: HaetaeParams.n)
    for vector in left.indices {
      for index in output.indices {
        output[index] += HaetaeMath.montgomeryReduce(
          Int64(left[vector][index]) * Int64(right[vector][index])
        )
      }
    }
    return output
  }
  static func transform(_ value: [Int]) -> [Int] {
    var output = value
    HaetaeNtt.forward(&output)
    return output
  }
  static func inverseTransform(_ value: [Int]) -> [Int] {
    var output = value
    HaetaeNtt.inverse(&output)
    return output
  }
  static func transformVector(_ value: [[Int]]) -> [[Int]] { value.map(transform) }
  static func inverseTransformVector(_ value: [[Int]]) -> [[Int]] { value.map(inverseTransform) }
  static func freezePolynomial(_ value: [Int]) -> [Int] { value.map(HaetaeMath.freeze) }
  static func freezePolynomial2Q(_ value: [Int]) -> [Int] { value.map(HaetaeMath.freeze2Q) }
  static func centeredPolynomial2Q(_ value: [Int]) -> [Int] { value.map(HaetaeMath.centeredMod2Q) }

  static func decomposePolynomial(_ value: [Int]) -> Decomposition {
    var high = [Int](repeating: 0, count: HaetaeParams.n)
    var low = high
    for index in value.indices {
      let parts = HaetaeMath.decomposeZ1(value[index])
      high[index] = parts.high
      low[index] = parts.low
    }
    return Decomposition(high: high, low: low)
  }
  static func composePolynomial(_ high: [Int], _ low: [Int]) -> [Int] {
    high.indices.map { high[$0] * 256 + low[$0] }
  }
  static func leastSignificantBits(_ value: [Int]) -> [Int] { value.map { $0 & 1 } }
  static func fromCrt(_ modQ: [Int], _ mod2: [Int]? = nil) -> [Int] {
    modQ.indices.map { index in
      let parity = mod2?[index] ?? 0
      return modQ[index] + (HaetaeParams.q & -((modQ[index] ^ parity) & 1))
    }
  }

  static func stream(bits: Int, seed: [UInt8], nonce: Int) -> Fips202.Shake {
    let shake = bits == 128 ? Fips202.shake128Stream() : Fips202.shake256Stream()
    shake.absorb(seed)
    shake.absorb([UInt8(truncatingIfNeeded: nonce), UInt8(truncatingIfNeeded: nonce >> 8)])
    return shake
  }
  static func sampleUniform(seed: [UInt8], nonce: Int) -> [Int] {
    var output = [Int]()
    output.reserveCapacity(HaetaeParams.n)
    let shake = stream(bits: 128, seed: seed, nonce: nonce)
    while output.count < HaetaeParams.n {
      let buffer = shake.squeeze(count: 168)
      for offset in stride(from: 0, to: buffer.count - 1, by: 2) {
        let candidate = Int(buffer[offset]) | Int(buffer[offset + 1]) << 8
        if candidate < HaetaeParams.q { output.append(candidate) }
        if output.count == HaetaeParams.n { break }
      }
    }
    return output
  }
  static func sampleEta(seed: [UInt8], nonce: Int) -> [Int] {
    var output = [Int]()
    output.reserveCapacity(HaetaeParams.n)
    let shake = stream(bits: 256, seed: seed, nonce: nonce)
    while output.count < HaetaeParams.n {
      for item in shake.squeeze(count: 136) {
        var value = Int(item)
        if value >= 243 { continue }
        for _ in 0..<5 {
          let remainder = value % 3
          output.append(remainder == 2 ? -1 : remainder)
          value /= 3
          if output.count == HaetaeParams.n { break }
        }
        if output.count == HaetaeParams.n { break }
      }
    }
    return output
  }
  static func expandMatrix(_ p: HaetaeParams, seed: [UInt8], includeFirst: Bool) -> [[[Int]]] {
    (0..<p.k).map { row in
      let offset = includeFirst ? 1 : 0
      var vector = zeroVector(p.m + offset)
      for column in 0..<p.m {
        vector[column + offset] = sampleUniform(seed: seed, nonce: (row << 8) + column)
      }
      return vector
    }
  }
  static func expandPublicVector(_ p: HaetaeParams, seed: [UInt8]) -> [[Int]] {
    var nonce = (p.k << 8) + p.m
    return (0..<p.k).map { _ in
      defer { nonce += 1 }
      return sampleUniform(seed: seed, nonce: nonce)
    }
  }
  static func expandSecret(_ p: HaetaeParams, seed: [UInt8], nonce: Int) -> SecretVectors {
    var next = nonce
    let first = (0..<p.m).map { _ in
      defer { next += 1 }
      return sampleEta(seed: seed, nonce: next)
    }
    let second = (0..<p.k).map { _ in
      defer { next += 1 }
      return sampleEta(seed: seed, nonce: next)
    }
    return SecretVectors(first: first, second: second)
  }

  static func multiplyMatrix(_ matrix: [[[Int]]], _ input: [[Int]]) -> [[Int]] {
    matrix.map { pointwiseAccumulate($0, input) }
  }
  static func addVectors(_ left: [[Int]], _ right: [[Int]]) -> [[Int]] {
    left.indices.map { add(left[$0], right[$0]) }
  }
  static func subtractVectors(_ left: [[Int]], _ right: [[Int]]) -> [[Int]] {
    left.indices.map { subtract(left[$0], right[$0]) }
  }
  static func doubleVector(_ value: [[Int]]) -> [[Int]] { value.map { $0.map { $0 * 2 } } }
  static func negateVector(_ value: [[Int]], bit: Int) -> [[Int]] {
    let factor = 1 - 2 * bit
    return value.map { $0.map { $0 * factor } }
  }
  static func publicKeyDecompose(_ value: [[Int]]) -> VectorDecomposition {
    var high = zeroVector(value.count)
    var low = high
    for vector in value.indices {
      for index in value[vector].indices {
        let parts = HaetaeMath.decomposePublicKey(value[vector][index])
        high[vector][index] = parts.high
        low[vector][index] = parts.low
      }
    }
    return VectorDecomposition(high: high, low: low)
  }
  static func hintHighBits(_ p: HaetaeParams, _ value: [[Int]]) -> [[Int]] {
    value.map {
      $0.map { HaetaeMath.decomposeHint($0, alpha: p.alphaHint, logAlpha: p.logAlphaHint) }
    }
  }

  static func challenge(_ p: HaetaeParams, packed: [UInt8], digest: [UInt8]) -> [Int] {
    var output = [Int](repeating: 0, count: HaetaeParams.n)
    let shake = Fips202.shake256Stream()
    shake.absorb(packed)
    shake.absorb(digest)
    if p.mode == 5 {
      let random = shake.squeeze(count: HaetaeParams.seedBytes)
      let weight = random.reduce(0) { $0 + $1.nonzeroBitCount }
      let mask = weight < 128 ? 0 : weight > 128 ? 0xff : -(Int(random[0]) & 1) & 0xff
      for index in output.indices {
        output[index] = ((Int(random[index >> 3]) ^ mask) >> (index & 7)) & 1
      }
      return output
    }
    var random = shake.squeeze(count: 136)
    var position = 0
    for index in (HaetaeParams.n - p.tau)..<HaetaeParams.n {
      var selected: Int
      repeat {
        if position == random.count {
          random = shake.squeeze(count: 136)
          position = 0
        }
        selected = Int(random[position])
        position += 1
      } while selected > index
      output[index] = output[selected]
      output[selected] = 1
    }
    return output
  }

  static func recoverCrtVector(_ modQ: [[Int]], firstMod2: [Int]) -> [[Int]] {
    modQ.indices.map { fromCrt(modQ[$0], $0 == 0 ? firstMod2 : nil) }
  }
  static func reduceVector2Q(_ value: [[Int]]) -> [[Int]] { value.map(centeredPolynomial2Q) }
  static func freezeVector(_ value: [[Int]]) -> [[Int]] { value.map(freezePolynomial) }
  static func freezeVector2Q(_ value: [[Int]]) -> [[Int]] { value.map(freezePolynomial2Q) }
  static func multiplyByAlpha(_ p: HaetaeParams, _ value: [[Int]]) -> [[Int]] {
    value.map { $0.map { $0 * p.alphaHint } }
  }
  static func divideVectorBy2(_ value: [[Int]]) -> [[Int]] { value.map { $0.map { $0 >> 1 } } }
  static func normalizeHint(_ p: HaetaeParams, _ value: [[Int]]) -> [[Int]] {
    let modulus = (HaetaeParams.doubleQ - 2) / p.alphaHint
    return value.map { polynomial in
      polynomial.map { item in
        let v = item % modulus
        return v < 0 ? v + modulus : v
      }
    }
  }
  static func multiplyPolynomialVector(_ value: [[Int]], _ factor: [Int]) -> [[Int]] {
    value.map { pointwise($0, factor) }
  }
  static func convertFromMontgomery(_ value: [[Int]]) -> [[Int]] {
    value.map { $0.map { HaetaeMath.montgomeryReduce(Int64($0) * 4_214) } }
  }
  static func doubleNegateMontgomery(_ value: [[Int]]) -> [[Int]] {
    value.map { $0.map { HaetaeMath.montgomeryReduce(Int64($0) * -28_642) } }
  }
  static func conditionalAddQ(_ value: [[Int]]) -> [[Int]] {
    value.map { $0.map { $0 < 0 ? $0 + HaetaeParams.q : $0 } }
  }
  static func zeroVector(_ length: Int) -> [[Int]] {
    [[Int]](repeating: [Int](repeating: 0, count: HaetaeParams.n), count: length)
  }
  static func concatenate(_ values: [UInt8]...) -> [UInt8] { values.flatMap { $0 } }
}
