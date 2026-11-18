enum NtruPlusCore {
  struct KeyPair {
    let publicKey: [UInt8]
    let secretKey: [UInt8]
  }
  struct Encapsulation {
    let ciphertext: [UInt8]
    let sharedSecret: [UInt8]
  }

  private struct Params {
    let n: Int
    let degree: Int
    let polynomialBytes: Int
    let secretKeyBytes: Int
    let binaryStart: Int
    let ternaryEnd: Int
    let inverseN: Int
    let inverseTwoN: Int
    let zetas: [Int]
  }

  private struct Decoded {
    let polynomial: [Int]
    let canonical: Bool
  }
  private struct Generated {
    let polynomial: [Int]
    let inverse: [Int]
  }

  private static let q = 3457
  private static let qInverse = 12929
  private static let r = -147
  private static let rInverse = -682
  private static let rSquared = 867
  private static let omega = -886
  private static let zMinusZ5Inverse = -1665
  private static let barrettMultiplier = ((1 << 26) + q / 2) / q

  private static let zetas768 = [
    -147, -1033, -682, -248, -708, 682, 1, -722, -723, -257, -1124, -867,
    -256, 1484, 1262, -1590, 1611, 222, 1164, -1346, 1716, -1521, -357, 395,
    -455, 639, 502, 655, -699, 541, 95, -1577, -1241, 550, -44, 39, -820,
    -216, -121, -757, -348, 937, 893, 387, -603, 1713, -1105, 1058, 1449,
    837, 901, 1637, -569, -1617, -1530, 1199, 50, -830, -625, 4, 176, -156,
    1257, -1507, -380, -606, 1293, 661, 1428, -1580, -565, -992, 548, -800,
    64, -371, 961, 641, 87, 630, 675, -834, 205, 54, -1081, 1351, 1413,
    -1331, -1673, -1267, -1558, 281, -1464, -588, 1015, 436, 223, 1138,
    -1059, -397, -183, 1655, 559, -1674, 277, 933, 1723, 437, -1514, 242,
    1640, 432, -1583, 696, 774, 1671, 927, 514, 512, 489, 297, 601, 1473,
    1130, 1322, 871, 760, 1212, -312, -352, 443, 943, 8, 1250, -100, 1660,
    -31, 1206, -1341, -1247, 444, 235, 1364, -1209, 361, 230, 673, 582,
    1409, 1501, 1401, 251, 1022, -1063, 1053, 1188, 417, -1391, -27, -1626,
    1685, -315, 1408, -1248, 400, 274, -1543, 32, -1550, 1531, -1367, -124,
    1458, 1379, -940, -1681, 22, 1709, -275, 1108, 354, -1728, -968, 858,
    1221, -218, 294, -732, -1095, 892, 1588, -779,
  ]

  private static let zetasLarge = [
    -147, -1033, -1265, 708, 460, 1265, -467, 727, 556, 1307, -773, -161,
    1200, -1612, 570, 1529, 1135, -556, 1120, 298, -822, -1556, -93, 1463,
    532, -377, -909, 58, -392, -450, 1722, 1236, -486, -491, -1569, -1078,
    36, 1289, -1443, 1628, 1664, -725, -952, 99, -1020, 353, -599, 1119,
    592, 839, 1622, 652, 1244, -783, -1085, -726, 566, -284, -1369, -1292,
    268, -391, 781, -172, 96, -1172, 211, 737, 473, -445, -234, 264, -1536,
    1467, -676, -1542, -170, 635, -705, -1332, -658, 831, -1712, 1311, 1488,
    -881, 1087, -1315, 1245, -75, 791, -6, -875, -697, -70, -1162, 287,
    -767, -945, 1598, -882, 1261, 206, 654, -1421, -81, 716, -1251, 838,
    -1300, 1035, -104, 966, -558, -61, -1704, 404, -899, 862, -1593, -1460,
    -37, 1266, 965, -1584, -1404, -265, -942, 905, 1195, -619, 787, 118,
    576, 286, -1475, -194, 928, 1229, -1032, 1608, 1111, -1669, 642, -1323,
    163, 309, 981, -557, -258, 232, -1680, -1657, -1233, 144, 1699, 311,
    -1060, 578, 1298, -403, 1607, 1074, -148, 447, -1568, 1142, -402, -1412,
    -623, 855, 365, -98, -244, 407, 1225, 416, 683, -105, 1714, -1019,
    1061, 1163, 638, 798, 1493, -351, 396, -542, -9, 1616, -139, -987,
    -482, 889, 238, -1513, 466, -1089, -101, 849, -426, 1589, 1487, 671,
    1459, -776, 255, -1014, 1144, 472, -1153, -325, 1519, -26, -1123, 324,
    1230, 1547, -593, -428, 1192, 1072, -1564, 688, -333, 1023, -1686, 841,
    824, -71, 1587, 522, -323, 1148, 389, 1231, 384, 1343, 169, 628, -1329,
    -1056, -936, 24, -293, 1523, -300, -1654, 891, -962, -67, 179, -1177,
    844, -509, -1677, -1565, -549, -1508, 1191, -280, -43, 669, -746, 753,
    770, -1046, 1711, 1438, 690, 1083, 1062, 1727, -883, 553, 1670, 66,
    825, -133, -1586, 637, -680, -917, 644, -372, -1193, -1136,
  ]

  private static let params768 = Params(
    n: 768, degree: 4, polynomialBytes: 1152, secretKeyBytes: 2336,
    binaryStart: 64, ternaryEnd: 128, inverseN: -811, inverseTwoN: -1622,
    zetas: zetas768
  )
  private static let params864 = Params(
    n: 864, degree: 3, polynomialBytes: 1296, secretKeyBytes: 2624,
    binaryStart: 24, ternaryEnd: 48, inverseN: -1693, inverseTwoN: 71,
    zetas: zetasLarge
  )
  private static let params1152 = Params(
    n: 1152, degree: 4, polynomialBytes: 1728, secretKeyBytes: 3488,
    binaryStart: 32, ternaryEnd: 64, inverseN: -1693, inverseTwoN: 71,
    zetas: zetasLarge
  )

  static func keyPair(algorithm: Int) throws -> KeyPair {
    let p = try params(algorithm)
    var first: Generated?
    repeat {
      first = generateSecret(p, coins: try Entropy.bytes(count: 32), constant: 1)
    } while first == nil
    var second: Generated?
    repeat {
      second = generateSecret(p, coins: try Entropy.bytes(count: 32), constant: 0)
    } while second == nil
    let f = first!
    let g = second!

    let publicPolynomial = multiplyPolynomials(p, g.polynomial, f.inverse, add: nil)
    let inversePublic = multiplyPolynomials(p, f.polynomial, g.inverse, add: nil)
    let publicKey = serialize(p, publicPolynomial)
    var secretKey = [UInt8](repeating: 0, count: p.secretKeyBytes)
    let firstBytes = serialize(p, f.polynomial)
    let inverseBytes = serialize(p, inversePublic)
    secretKey.replaceSubrange(0..<firstBytes.count, with: firstBytes)
    secretKey.replaceSubrange(
      firstBytes.count..<(firstBytes.count + inverseBytes.count), with: inverseBytes)
    let publicHash = domainHash(tag: 0, input: publicKey, count: 32)
    secretKey.replaceSubrange(
      (2 * p.polynomialBytes)..<(2 * p.polynomialBytes + 32), with: publicHash)
    return KeyPair(publicKey: publicKey, secretKey: secretKey)
  }

  static func encapsulate(algorithm: Int, publicKey: [UInt8]) throws -> Encapsulation {
    let p = try params(algorithm)
    let decoded = deserialize(p, publicKey)
    guard decoded.canonical else {
      throw KpqCError.coreFailure(operation: "encapsulation", status: -1)
    }
    let coins = try Entropy.bytes(count: p.n / 8)
    let message = coins + domainHash(tag: 0, input: publicKey, count: 32)
    let expanded = domainHash(tag: 2, input: message, count: 32 + p.n / 4)
    var random = sampleCenteredBinomial(p, Array(expanded.dropFirst(32)))
    ntt(p, &random)
    let encodedRandom = serialize(p, random)
    let pad = domainHash(tag: 1, input: encodedRandom, count: p.n / 4)
    var encodedMessage = encodeSotp(p, message: message, pad: pad)
    ntt(p, &encodedMessage)
    let ciphertext = multiplyPolynomials(p, decoded.polynomial, random, add: encodedMessage)
    return Encapsulation(
      ciphertext: serialize(p, ciphertext), sharedSecret: Array(expanded.prefix(32)))
  }

  static func decapsulate(algorithm: Int, ciphertext: [UInt8], secretKey: [UInt8]) throws -> [UInt8]
  {
    let p = try params(algorithm)
    let bytes = p.polynomialBytes
    guard ciphertext.count == bytes, secretKey.count == p.secretKeyBytes else {
      throw KpqCError.coreFailure(operation: "decapsulation", status: -1)
    }
    let decodedCiphertext = deserialize(p, ciphertext)
    let first = deserialize(p, Array(secretKey[0..<bytes]))
    let inversePublic = deserialize(p, Array(secretKey[bytes..<(2 * bytes)]))
    guard decodedCiphertext.canonical, first.canonical, inversePublic.canonical else {
      throw KpqCError.coreFailure(operation: "decapsulation", status: -1)
    }
    var messagePolynomial = multiplyPolynomials(
      p, decodedCiphertext.polynomial, first.polynomial, add: nil)
    inverseNtt(p, &messagePolynomial)
    for index in messagePolynomial.indices {
      messagePolynomial[index] = centeredModThree(messagePolynomial[index])
    }
    var transformed = messagePolynomial
    ntt(p, &transformed)
    for index in transformed.indices {
      transformed[index] = s16(decodedCiphertext.polynomial[index] - transformed[index])
    }
    let recovered = multiplyPolynomials(p, transformed, inversePublic.polynomial, add: nil)
    let pad = domainHash(tag: 1, input: serialize(p, recovered), count: p.n / 4)
    guard let decodedMessage = decodeSotp(p, polynomial: messagePolynomial, pad: pad) else {
      throw KpqCError.coreFailure(operation: "decapsulation", status: -1)
    }
    let publicHash = Array(secretKey[(2 * bytes)..<(2 * bytes + 32)])
    let expanded = domainHash(tag: 2, input: decodedMessage + publicHash, count: 32 + p.n / 4)
    var expected = sampleCenteredBinomial(p, Array(expanded.dropFirst(32)))
    ntt(p, &expected)
    guard equalPolynomialEncodings(recovered, expected) else {
      throw KpqCError.coreFailure(operation: "decapsulation", status: -1)
    }
    return Array(expanded.prefix(32))
  }

  private static func params(_ algorithm: Int) throws -> Params {
    switch algorithm {
    case 9: params768
    case 10: params864
    case 11: params1152
    default: throw KpqCError.coreFailure(operation: "algorithm selection", status: -1)
    }
  }

  private static func s16(_ value: Int) -> Int { Int(Int16(truncatingIfNeeded: value)) }

  private static func montgomeryReduce(_ value: Int) -> Int {
    let factor = s16(s16(value) * qInverse)
    return s16((value - factor * q) >> 16)
  }

  private static func barrettReduce(_ value: Int) -> Int {
    let input = s16(value)
    let quotient = (barrettMultiplier * input + (1 << 25)) >> 26
    return s16(input - quotient * q)
  }

  private static func multiplyField(_ left: Int, _ right: Int) -> Int {
    montgomeryReduce(left * right)
  }

  private static func invertField(_ value: Int) -> Int {
    var t0 = multiplyField(value, value)
    t0 = multiplyField(t0, t0)
    t0 = multiplyField(t0, t0)
    t0 = multiplyField(t0, t0)
    var t1 = multiplyField(t0, value)
    t0 = multiplyField(t0, t0)
    t0 = multiplyField(t0, t0)
    t0 = multiplyField(t0, t0)
    t1 = multiplyField(t0, t1)
    t0 = multiplyField(t1, t0)
    t1 = multiplyField(t0, t1)
    t1 = multiplyField(t1, t0)
    t0 = multiplyField(t1, t1)
    t0 = multiplyField(t0, t0)
    t0 = multiplyField(t0, t1)
    return multiplyField(rInverse, t0)
  }

  private static func ntt(_ p: Params, _ value: inout [Int]) {
    var twiddle = 1
    var zetaOne = p.zetas[twiddle]
    twiddle += 1
    for index in 0..<(p.n / 2) {
      let product = multiplyField(zetaOne, value[index + p.n / 2])
      let base = value[index]
      value[index + p.n / 2] = s16(base + value[index + p.n / 2] - product)
      value[index] = s16(base + product)
    }
    var step = p.n / 6
    while step >= p.ternaryEnd {
      var start = 0
      while start < p.n {
        zetaOne = p.zetas[twiddle]
        let zetaTwo = p.zetas[twiddle + 1]
        twiddle += 2
        for index in start..<(start + step) {
          let base = value[index]
          let first = multiplyField(zetaOne, value[index + step])
          let second = multiplyField(zetaTwo, value[index + 2 * step])
          let third = multiplyField(omega, first - second)
          value[index + 2 * step] = s16(base - first - third)
          value[index + step] = s16(base - second + third)
          value[index] = s16(base + first + second)
        }
        start += 3 * step
      }
      step /= 3
    }
    step = p.binaryStart
    while step >= p.degree {
      var start = 0
      while start < p.n {
        zetaOne = p.zetas[twiddle]
        twiddle += 1
        for index in start..<(start + step) {
          let base = value[index]
          let product = multiplyField(zetaOne, value[index + step])
          if p.n == 768 {
            value[index + step] = s16(base - product)
            value[index] = s16(base + product)
          } else {
            value[index + step] = barrettReduce(base - product)
            value[index] = barrettReduce(base + product)
          }
        }
        start += 2 * step
      }
      step >>= 1
    }
    if p.n == 768 {
      for index in value.indices { value[index] = barrettReduce(value[index]) }
    }
  }

  private static func inverseNtt(_ p: Params, _ value: inout [Int]) {
    var twiddle = p.zetas.count - 1
    var step = p.degree
    while step <= p.binaryStart {
      var start = 0
      while start < p.n {
        let zeta = p.zetas[twiddle]
        twiddle -= 1
        for index in start..<(start + step) {
          let upper = value[index + step]
          value[index + step] = multiplyField(zeta, upper - value[index])
          value[index] = barrettReduce(value[index] + upper)
        }
        start += 2 * step
      }
      step <<= 1
    }
    step = p.ternaryEnd
    while step <= p.n / 6 {
      var start = 0
      while start < p.n {
        let zetaTwo = p.zetas[twiddle]
        let zetaOne = p.zetas[twiddle - 1]
        twiddle -= 2
        for index in start..<(start + step) {
          let base = value[index]
          let middle = value[index + step]
          let upper = value[index + 2 * step]
          let first = multiplyField(omega, middle - base)
          value[index + step] = multiplyField(zetaOne, upper - base + first)
          value[index + 2 * step] = multiplyField(zetaTwo, upper - middle - first)
          value[index] =
            p.n == 768
            ? s16(base + middle + upper)
            : barrettReduce(base + middle + upper)
        }
        start += 3 * step
      }
      step *= 3
    }
    for index in 0..<(p.n / 2) {
      let lower = value[index]
      let upper = value[index + p.n / 2]
      let sum = s16(lower + upper)
      let difference = multiplyField(zMinusZ5Inverse, lower - upper)
      value[index] = multiplyField(p.inverseN, sum - difference)
      value[index + p.n / 2] = multiplyField(p.inverseTwoN, difference)
    }
  }

  private static func prepareBase3(
    _ numerators: inout [Int], _ input: [Int], _ offset: Int, _ zeta: Int
  ) -> Int {
    var first = montgomeryReduce(input[offset + 1] * input[offset + 2])
    var second = montgomeryReduce(input[offset + 2] * input[offset + 2])
    let third = montgomeryReduce(
      input[offset + 1] * input[offset + 1] - input[offset] * input[offset + 2])
    first = montgomeryReduce(input[offset] * input[offset] - first * zeta)
    second = montgomeryReduce(second * zeta - input[offset] * input[offset + 1])
    var denominator = montgomeryReduce(third * input[offset + 1] + second * input[offset + 2])
    denominator = montgomeryReduce(denominator * zeta + first * input[offset])
    numerators[offset] = first
    numerators[offset + 1] = second
    numerators[offset + 2] = third
    return denominator
  }

  private static func prepareBase4(
    _ numerators: inout [Int], _ input: [Int], _ offset: Int, _ zeta: Int
  ) -> Int {
    var first = montgomeryReduce(
      input[offset + 2] * input[offset + 2] - 2 * input[offset + 1] * input[offset + 3])
    var second = montgomeryReduce(input[offset + 3] * input[offset + 3])
    first = montgomeryReduce(input[offset] * input[offset] + first * zeta)
    second = montgomeryReduce(
      input[offset + 1] * input[offset + 1] + second * zeta - 2 * input[offset] * input[offset + 2])
    let third = montgomeryReduce(second * zeta)
    let denominator = montgomeryReduce(first * first - second * third)
    numerators[offset] = montgomeryReduce(input[offset] * first + input[offset + 2] * third)
    numerators[offset + 1] = -montgomeryReduce(
      input[offset + 3] * third + input[offset + 1] * first)
    numerators[offset + 2] = montgomeryReduce(input[offset + 2] * first + input[offset] * second)
    numerators[offset + 3] = -montgomeryReduce(
      input[offset + 1] * second + input[offset + 3] * first)
    return denominator
  }

  private static func invertBatch(_ values: [Int]) -> [Int]? {
    var prefixes = [Int](repeating: 0, count: values.count)
    var product = r
    for index in values.indices {
      guard values[index] != 0 else { return nil }
      prefixes[index] = product
      product = multiplyField(product, values[index])
    }
    var inverse = invertField(product)
    var output = [Int](repeating: 0, count: values.count)
    for index in values.indices.reversed() {
      output[index] = multiplyField(inverse, prefixes[index])
      inverse = multiplyField(inverse, values[index])
    }
    return output
  }

  private static func invertPolynomial(_ p: Params, _ input: [Int]) -> [Int]? {
    var numerators = [Int](repeating: 0, count: p.n)
    let segments = p.n / p.degree
    var denominators = [Int](repeating: 0, count: segments)
    let zetaOffset = p.zetas.count / 2
    for segment in 0..<segments {
      let offset = segment * p.degree
      let baseZeta = p.zetas[zetaOffset + (segment >> 1)]
      let zeta = segment & 1 == 0 ? baseZeta : -baseZeta
      denominators[segment] =
        p.degree == 3
        ? prepareBase3(&numerators, input, offset, zeta)
        : prepareBase4(&numerators, input, offset, zeta)
    }
    guard let inverses = invertBatch(denominators) else { return nil }
    var output = [Int](repeating: 0, count: p.n)
    for segment in 0..<segments {
      let offset = segment * p.degree
      for index in 0..<p.degree {
        output[offset + index] = montgomeryReduce(numerators[offset + index] * inverses[segment])
      }
    }
    return output
  }

  private static func multiplyBase3(
    _ output: inout [Int], _ left: [Int], _ right: [Int], _ offset: Int, _ zeta: Int, _ add: [Int]?
  ) {
    var first = montgomeryReduce(
      left[offset + 2] * right[offset + 1] + left[offset + 1] * right[offset + 2])
    var second = montgomeryReduce(left[offset + 2] * right[offset + 2])
    first = montgomeryReduce(first * zeta + left[offset] * right[offset])
    second = montgomeryReduce(
      second * zeta + left[offset] * right[offset + 1] + left[offset + 1] * right[offset])
    let third = montgomeryReduce(
      left[offset + 2] * right[offset] + left[offset + 1] * right[offset + 1] + left[offset]
        * right[offset + 2])
    let values = [first, second, third]
    for index in 0..<3 {
      output[offset + index] =
        add == nil
        ? montgomeryReduce(values[index] * rSquared)
        : montgomeryReduce(add![offset + index] * r + values[index] * rSquared)
    }
  }

  private static func multiplyBase4(
    _ output: inout [Int], _ left: [Int], _ right: [Int], _ offset: Int, _ zeta: Int, _ add: [Int]?
  ) {
    let t0 = montgomeryReduce(
      left[offset + 1] * right[offset + 3] + left[offset + 2] * right[offset + 2] + left[offset + 3]
        * right[offset + 1])
    let t1 = montgomeryReduce(
      left[offset + 2] * right[offset + 3] + left[offset + 3] * right[offset + 2])
    let t2 = montgomeryReduce(left[offset + 3] * right[offset + 3])
    let values = [
      montgomeryReduce(t0 * zeta + left[offset] * right[offset]),
      montgomeryReduce(
        t1 * zeta + left[offset] * right[offset + 1] + left[offset + 1] * right[offset]),
      montgomeryReduce(
        t2 * zeta + left[offset] * right[offset + 2] + left[offset + 1] * right[offset + 1] + left[
          offset + 2] * right[offset]),
      montgomeryReduce(
        left[offset] * right[offset + 3] + left[offset + 1] * right[offset + 2] + left[offset + 2]
          * right[offset + 1] + left[offset + 3] * right[offset]),
    ]
    for index in 0..<4 {
      output[offset + index] =
        add == nil
        ? montgomeryReduce(values[index] * rSquared)
        : montgomeryReduce(add![offset + index] * r + values[index] * rSquared)
    }
  }

  private static func multiplyPolynomials(_ p: Params, _ left: [Int], _ right: [Int], add: [Int]?)
    -> [Int]
  {
    var output = [Int](repeating: 0, count: p.n)
    let block = 2 * p.degree
    let zetaOffset = p.zetas.count / 2
    var offset = 0
    var index = 0
    while offset < p.n {
      let zeta = p.zetas[zetaOffset + index]
      if p.degree == 3 {
        multiplyBase3(&output, left, right, offset, zeta, add)
        multiplyBase3(&output, left, right, offset + 3, -zeta, add)
      } else {
        multiplyBase4(&output, left, right, offset, zeta, add)
        multiplyBase4(&output, left, right, offset + 4, -zeta, add)
      }
      offset += block
      index += 1
    }
    return output
  }

  private static func generateSecret(_ p: Params, coins: [UInt8], constant: Int) -> Generated? {
    var polynomial = sampleCenteredBinomial(p, Fips202.shake256(coins, count: p.n / 4))
    for index in polynomial.indices { polynomial[index] *= 3 }
    polynomial[0] += constant
    ntt(p, &polynomial)
    guard let inverse = invertPolynomial(p, polynomial) else { return nil }
    return Generated(polynomial: polynomial, inverse: inverse)
  }

  private static func sampleCenteredBinomial(_ p: Params, _ bytes: [UInt8]) -> [Int] {
    var output = [Int](repeating: 0, count: p.n)
    for index in 0..<(p.n / 8) {
      var first = Int(bytes[index])
      var second = Int(bytes[index + p.n / 8])
      for bit in 0..<8 {
        output[8 * index + bit] = (first & 1) - (second & 1)
        first >>= 1
        second >>= 1
      }
    }
    return output
  }

  private static func serialize(_ p: Params, _ polynomial: [Int]) -> [UInt8] {
    var output = [UInt8](repeating: 0, count: p.polynomialBytes)
    for index in 0..<(p.n / 2) {
      var first = polynomial[2 * index]
      var second = polynomial[2 * index + 1]
      if first < 0 { first += q }
      if second < 0 { second += q }
      output[3 * index] = UInt8(truncatingIfNeeded: first)
      output[3 * index + 1] = UInt8(truncatingIfNeeded: (first >> 8) | (second << 4))
      output[3 * index + 2] = UInt8(truncatingIfNeeded: second >> 4)
    }
    return output
  }

  private static func deserialize(_ p: Params, _ bytes: [UInt8]) -> Decoded {
    guard bytes.count == p.polynomialBytes else { return Decoded(polynomial: [], canonical: false) }
    var polynomial = [Int](repeating: 0, count: p.n)
    var canonical = true
    for index in 0..<(p.n / 2) {
      let first = (Int(bytes[3 * index]) | Int(bytes[3 * index + 1]) << 8) & 0xfff
      let second = (Int(bytes[3 * index + 1]) >> 4 | Int(bytes[3 * index + 2]) << 4) & 0xfff
      polynomial[2 * index] = first
      polynomial[2 * index + 1] = second
      canonical = canonical && first < q && second < q
    }
    return Decoded(polynomial: polynomial, canonical: canonical)
  }

  private static func encodeSotp(_ p: Params, message: [UInt8], pad: [UInt8]) -> [Int] {
    var input = pad
    for index in 0..<(p.n / 8) { input[index] ^= message[index] }
    return sampleCenteredBinomial(p, input)
  }

  private static func decodeSotp(_ p: Params, polynomial: [Int], pad: [UInt8]) -> [UInt8]? {
    var message = [UInt8](repeating: 0, count: p.n / 8)
    var invalid = 0
    for index in 0..<(p.n / 8) {
      var first = Int(pad[index])
      var second = Int(pad[index + p.n / 8])
      var value = 0
      for bit in 0..<8 {
        let sum = ((second & 1) + polynomial[8 * index + bit]) & 0xffff
        invalid |= sum
        value ^= ((sum ^ first) & 1) << bit
        first >>= 1
        second >>= 1
      }
      message[index] = UInt8(truncatingIfNeeded: value)
    }
    return invalid >> 1 == 0 ? message : nil
  }

  private static func centeredModThree(_ value: Int) -> Int {
    var reduced = value
    if reduced < 0 { reduced += q }
    reduced -= (q + 1) / 2
    if reduced < 0 { reduced += q }
    reduced -= (q - 1) / 2
    let quotient = ((10923 * reduced + (1 << 14)) >> 15) * 3
    return s16(reduced - quotient)
  }

  private static func equalPolynomialEncodings(_ left: [Int], _ right: [Int]) -> Bool {
    var difference = 0
    for index in left.indices {
      let a = left[index] < 0 ? left[index] + q : left[index]
      let b = right[index] < 0 ? right[index] + q : right[index]
      difference |= a ^ b
    }
    return difference == 0
  }

  private static func domainHash(tag: UInt8, input: [UInt8], count: Int) -> [UInt8] {
    Fips202.shake256([tag] + input, count: count)
  }
}
