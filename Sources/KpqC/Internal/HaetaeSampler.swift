enum HaetaeSampler {
  struct HyperballSample {
    let first: [[Int]]
    let second: [[Int]]
    let bit: UInt8
    let nextNonce: Int
  }
  private struct Fixed96 {
    let low: UInt64
    let high: UInt64
  }
  private struct HyperConstants {
    let startCube: Fixed96
    let startTimesThreeHalves: Fixed96
    let scalar: UInt64
  }
  private struct Product {
    let low: UInt64
    let high: UInt64
  }
  private struct CdtEntry {
    let upper: UInt32
    let middle: UInt32
    let lower: UInt32
  }
  private struct GaussianCandidate {
    let accepted: Bool
    let sample: UInt64
    let square: Fixed96
  }
  private struct GaussianSamples {
    let samples: [UInt64]
    let signs: [UInt8]
    let squareSum: Fixed96
  }

  private static let u48: UInt64 = (1 << 48) - 1
  private static let mode2 = HyperConstants(
    startCube: Fixed96(low: 0x7700_77e2_e41a, high: 0x1162),
    startTimesThreeHalves: Fixed96(low: 0x6938_61ad_937b, high: 0x9caa56), scalar: 2_643_021_496_320
  )
  private static let mode3 = HyperConstants(
    startCube: Fixed96(low: 0x1a29_35cf_ae68, high: 0x978),
    startTimesThreeHalves: Fixed96(low: 0x7ad2_1521_8533, high: 0x7ff1c9), scalar: 4_916_390_789_120
  )
  private static let mode5 = HyperConstants(
    startCube: Fixed96(low: 0x700f_f3e8_890d, high: 0x702),
    startTimesThreeHalves: Fixed96(low: 0x5768_588e_ed31, high: 0x73bd40), scalar: 5_997_831_421_952
  )

  private static let cdtHigh = """
    063a5 0c718 129f6 18bdf 1ec73 24b59 2a83a 302c6 35ab6 3afc7 401be 4506a 49ba1 4e343 52736 5676c
    5a3dc 5dc86 61172 642ad 6704c 69a68 6c120 6e496 704ef 72255 73cf1 754f0 76a7c 77dc4 78ef2 79e32
    7abaf 7b78f 7c1fb 7cb17 7d304 7d9e4 7dfd4 7e4f0 7e950 7ed0d 7f03b 7f2ec 7f531 7f71a 7f8b3 7fa08
    7fb24 7fc0e 7fccf 7fd6e 7fdf0 7fe5a 7feaf 7fef5 7ff2c 7ff59 7ff7d 7ff99 7ffb0 7ffc2 7ffd0 7ffdb
    7ffe3 7ffea 7ffef 7fff3 7fff6 7fff8 7fffa 7fffb 7fffd 7fffd 7fffe 7fffe
    """
  private static let cdtLow = """
    0aa572bc88db1e28 4f3820e69064b2ee d68dc44dd1418704 6587a04d9b97b1dd 9b843ce0a65d0050 02b62cb869003e7d
    0d44f194f8bf43c6 faa0c7acb211b4db a11387f7f524be80 18526ca6f2ceb77f 42a01a906b7dad17 32e5337a1966b9a7
    6f00f7ac9735f58a 0e6c48f40642ba60 b6192fa1afb5e4ec 7339dba8ffc2fcf5 7746cbe1ac90c9eb b83004341d78466f
    781dcca572bb3d8a b880376cc82a5384 9c68a5c477dfecb9 be45ceb02a25fef3 7d1a8ccd208dbaa1 452c002b9085e7db
    d7ef361c5551378d 96b4ff49d9e5a8bb d337c94ede732d83 28c75b8d3fe83c38 e05d7bd130fe20e0 6170e60b76d85108
    b0e59892414901ff ff05cf70b911f3de 4501460fdfd508c9 f20b1303a2a54906 a7d3badbeb04b20c 05ce666b741b666d
    826e689fded20430 5155d1354fcf6ff6 55469226a1d318f6 1c8d3820cfa9cabc e68d83bbf700fc40 b1152d8944042803
    4c1e741aabe53700 72b94c56e0f9a967 e7e5a80a79e4539c 9641c5d11feb4d12 b18b71598b73dde0 d9112fb5a7904d7e
    3a4f57cbefabc820 b314025fd5022976 f2a2b228aab1981b 996ce1e60378cd98 570ec64b38e3ca90 0657269615dcd7c6
    c7360038bdc85312 167fa02a57a8ae1a e380fab2ea9b2bef a36e6abd6509b5a2 62bfcf1d6ba81c37 d4946e8bf96caa93
    603e6262ea8cda2d 2d18c8b333ae9203 2ccdedb5a7718d61 24333ecab8497c0a b2e06eb33bf2b7d9 59a5f6c550dfe7e2
    800548f3927f906e 78cac146b573bc40 85e6dadec4b6aff1 dba17dfa17def8ec a33f84d06ce20a93 fd2fe967c5186746
    02d37ecd7e9b180f c7efafa8bd33f0bb 5bda826341e791cc ca6c1c6ce045599f 1cc02c0faa9a526e 59d002901a4a4e52
    86ecbd139ce07540 a81f9f15ffb47f4c c075b17481687af0 d23ad13e68301c65 df27955fae1c84cb e884cdb07368c266
    ef46d4f897fc83f6 f4227e46663ec049 f79d091c1b5aff07 fa183c533c3890a6 fbdb8a602066b0f2 fd1af06df3db86b7
    fdfc1a818587e2aa fe9a37a348ac2a93 ff08d0797970dbfe ff55df73fd7a00bc ff8b5aa573bca5ce ffb053c109f51681
    ffc9c9bd39a036ec ffdb40bd4ee1f846 ffe72fa859b20a4a ffef4edda93d266d fff4d07a9fb0d4e0 fff88868ef31b1cc
    fffb08c16a3f5f0c fffcb5d30be5cabf fffdd43465d95fe6 fffe929a538ad2fa ffff10b1c2119732 ffff63df8795a2c9
    ffff9a87a0a9f2af ffffbe4df6f0f4a9 ffffd5a10f204910 ffffe4c6f1668b32 ffffee939680bfaf fffff4e4216290db
    fffff8f1c044613e fffffb892dc2b174 fffffd2fb4188608 fffffe3bc0a56eba fffffee523b218c6 ffffff4fc31097e3
    ffffff929d76dbeb ffffffbc5e7c0350 ffffffd6586c6684 ffffffe6716865f7 fffffff0613c76e2 fffffff67d62ab64
    fffffffa3b6664c0 fffffffc83e13d66 fffffffde713ef71 fffffffebe18936f ffffffff3fbfc997 ffffffff8d9fa29a
    ffffffffbc372590 ffffffffd7fb7dfd ffffffffe87747f9 fffffffff2368b89 fffffffff7f44d88 fffffffffb52a49b
    fffffffffd4a9ffb fffffffffe700579 ffffffffff1a287f ffffffffff7c6f06 ffffffffffb4fa99 ffffffffffd56300
    ffffffffffe7e364 fffffffffff268d7 fffffffffff85e8e fffffffffffbbb6f fffffffffffd9f49 fffffffffffeae2c
    ffffffffffff453d ffffffffffff9928 ffffffffffffc797 ffffffffffffef3c fffffffffffff6eb fffffffffffffb1b
    fffffffffffffd60 fffffffffffffe9a ffffffffffffff43 ffffffffffffff9e ffffffffffffffce ffffffffffffffe7
    fffffffffffffff4 fffffffffffffffb fffffffffffffffe
    """
  private static let cdt: [CdtEntry] = {
    let highs = cdtHigh.split(whereSeparator: { $0.isWhitespace })
    let lows = cdtLow.split(whereSeparator: { $0.isWhitespace })
    return lows.indices.map { index in
      let low = UInt64(lows[index], radix: 16)!
      let high = index < highs.count ? UInt32(highs[index], radix: 16)! : 0x7ffff
      return CdtEntry(
        upper: high, middle: UInt32(truncatingIfNeeded: low >> 32),
        lower: UInt32(truncatingIfNeeded: low))
    }
  }()

  static func sampleHyperball(_ p: HaetaeParams, seed: [UInt8], nonce: Int) -> HyperballSample {
    let dimension = p.l + p.k
    let spec = constants(p.mode)
    let normLimit =
      Int64(p.b0Squared) * Int64(HaetaeParams.fixedScale) * Int64(HaetaeParams.fixedScale)
    var next = nonce
    while true {
      var squareSum = Fixed96(low: 0, high: 0)
      var samples = [[UInt64]]()
      var signs = [[UInt8]]()
      for index in 0..<dimension {
        let generated = sampleGaussianN(
          seed: seed, nonce: next, length: index < 2 ? HaetaeParams.n + 1 : HaetaeParams.n,
          initial: squareSum)
        next += 1
        samples.append(generated.samples)
        signs.append(generated.signs)
        squareSum = generated.squareSum
      }
      var low = (squareSum.low &+ 1) >> 1
      low &+= (squareSum.high & 1) << 47
      squareSum = normalize(Fixed96(low: low, high: squareSum.high >> 1))
      let factor = multiplyFixedHigh(inverseSquareRoot(mode: p.mode, half: squareSum), spec.scalar)
      var fixed = HaetaePoly.zeroVector(dimension)
      for vector in fixed.indices {
        for index in 0..<HaetaeParams.n {
          let sign = Int((signs[vector][index >> 3] >> UInt8(index & 7)) & 1)
          fixed[vector][index] = multiplyRound13(samples[vector][index], factor, sign)
        }
      }
      let first = Array(fixed[..<p.l])
      let second = Array(fixed[p.l...])
      if HaetaeMath.squaredNorm([first, second]) <= normLimit {
        let bit = HaetaePoly.stream(bits: 256, seed: seed, nonce: next).squeeze(count: 1)[0]
        return HyperballSample(first: first, second: second, bit: bit, nextNonce: next)
      }
    }
  }
  static func roundFixed(_ value: [[Int]]) -> [[Int]] { value.map { $0.map { ($0 + 4096) >> 13 } } }
  static func addFixedSignedInteger(_ fixed: [[Int]], _ integer: [[Int]], sign: Int) -> [[Int]] {
    let factor = sign == 0 ? HaetaeParams.fixedScale : -HaetaeParams.fixedScale
    return fixed.indices.map { vector in
      fixed[vector].indices.map { fixed[vector][$0] + factor * integer[vector][$0] }
    }
  }
  static func doubleMinusFixedVectors(_ value: [[Int]], _ subtrahend: [[Int]]) -> [[Int]] {
    value.indices.map { vector in
      value[vector].indices.map { 2 * value[vector][$0] - subtrahend[vector][$0] }
    }
  }

  private static func sampleGaussianN(seed: [UInt8], nonce: Int, length: Int, initial: Fixed96)
    -> GaussianSamples
  {
    let shake = HaetaePoly.stream(bits: 256, seed: seed, nonce: nonce)
    let signs = shake.squeeze(count: length / 8)
    var samples = [UInt64]()
    samples.reserveCapacity(length)
    var squareSum = initial
    while samples.count < length {
      let candidate = gaussianCandidate(shake.squeeze(count: 26))
      if !candidate.accepted { continue }
      squareSum = Fixed96(
        low: squareSum.low &+ candidate.square.low, high: squareSum.high &+ candidate.square.high)
      samples.append(
        samples.count < HaetaeParams.n || length == HaetaeParams.n ? candidate.sample : 0)
    }
    return GaussianSamples(
      samples: Array(samples.prefix(HaetaeParams.n)), signs: signs, squareSum: normalize(squareSum))
  }
  private static func gaussianCandidate(_ random: [UInt8]) -> GaussianCandidate {
    let lower = read32(random, 0)
    let middle = read32(random, 4)
    let upper = UInt32(random[8]) | UInt32(random[9]) << 8 | UInt32(random[10] & 7) << 16
    let rejection = littleEndian48(random, 11)
    let x = sampleGaussian83(lower, middle, upper)
    let value = Fixed96(
      low: littleEndian48(random, 17),
      high: UInt64(random[23]) | UInt64(random[24]) << 8 | UInt64(random[25]) << 16 | UInt64(x)
        << 24)
    var sample = ((value.low >> 15) &+ 1) >> 1
    sample &+= value.high << 32
    let square = squareFixed(value)
    var exponent = square.high &- UInt64(x * x) * (1 << 20)
    exponent = exponent << 20 | square.low >> 28
    exponent = (exponent &+ 1) >> 1
    let even = rejection ^ (rejection & 1)
    return GaussianCandidate(
      accepted: even < approximateExponential(exponent) && (sample != 0 || rejection & 1 != 0),
      sample: sample, square: square)
  }
  private static func sampleGaussian83(_ lower: UInt32, _ middle: UInt32, _ upper: UInt32) -> Int {
    var start = 0
    var end = cdt.count
    while start < end {
      let index = (start + end) >> 1
      let item = cdt[index]
      let isLower =
        item.upper < upper
        || (item.upper == upper
          && (item.middle < middle || (item.middle == middle && item.lower < lower)))
      if isLower { start = index + 1 } else { end = index }
    }
    return start
  }
  private static func inverseSquareRoot(mode: Int, half: Fixed96) -> Fixed96 {
    let spec = constants(mode)
    var result = subtractFixed(spec.startTimesThreeHalves, multiplyFixed(half, spec.startCube))
    for _ in 0..<6 {
      result = multiplyUnsignedSigned(
        result, subtractThreeHalves(multiplyFixed(half, squareFixed(result))))
    }
    return result
  }
  private static func normalize(_ value: Fixed96) -> Fixed96 {
    Fixed96(low: value.low & u48, high: value.high &+ (value.low >> 48))
  }
  private static func conditionalNegate(_ value: Fixed96, _ sign: UInt64) -> Fixed96 {
    let mask = 0 &- sign
    return normalize(Fixed96(low: (value.low ^ (mask & u48)) &+ sign, high: value.high ^ mask))
  }
  private static func addFixed(_ a: Fixed96, _ b: Fixed96) -> Fixed96 {
    Fixed96(low: a.low &+ b.low, high: a.high &+ b.high)
  }
  private static func subtractFixed(_ a: Fixed96, _ b: Fixed96) -> Fixed96 {
    addFixed(a, conditionalNegate(b, 1))
  }
  private static func subtractThreeHalves(_ value: Fixed96) -> Fixed96 {
    let negative = conditionalNegate(value, 1)
    return normalize(Fixed96(low: negative.low, high: negative.high &+ (3 << 27)))
  }
  private static func multiplyFixed(_ a: Fixed96, _ b: Fixed96) -> Fixed96 {
    let lowProduct = multiply48(a.low, b.low)
    var low = lowProduct.high &+ (((lowProduct.low >> 47) &+ 1) >> 1)
    let cross = multiply48(a.low, b.high)
    low &+= cross.low
    var high = cross.high
    let cross2 = multiply48(a.high, b.low)
    low &+= cross2.low
    high &+= cross2.high
    low &+= 1 << 27
    low >>= 28
    low &+= (high << 20) & u48
    high >>= 28
    let upper = a.high.multipliedFullWidth(by: b.high)
    low &+= (upper.low << 20) & u48
    high &+= (upper.low >> 28) &+ (upper.high << 36)
    return normalize(Fixed96(low: low, high: high))
  }
  private static func squareFixed(_ value: Fixed96) -> Fixed96 {
    let lowProduct = multiply48(value.low, value.low)
    var low = (lowProduct.low >> 48) &+ lowProduct.high
    let cross = multiply48(value.low, value.high)
    low &+= cross.low << 1
    var high = cross.high << 1
    low >>= 28
    low &+= (high << 20) & u48
    high >>= 28
    let upper = value.high.multipliedFullWidth(by: value.high)
    low &+= (upper.low << 20) & u48
    high &+= (upper.low >> 28) &+ (upper.high << 36)
    return normalize(Fixed96(low: low, high: high))
  }
  private static func multiplyUnsignedSigned(_ value: Fixed96, _ signed: Fixed96) -> Fixed96 {
    let sign = signed.high >> 63
    return conditionalNegate(multiplyFixed(conditionalNegate(signed, sign), value), sign)
  }
  private static func multiplyFixedHigh(_ value: Fixed96, _ scalar: UInt64) -> Fixed96 {
    let lower = multiply48(value.low, scalar)
    let upper = multiply48(value.high, scalar)
    var high = lower.high &+ upper.low
    var low = lower.low &+ (1 << 27)
    low >>= 28
    low &+= (high << 20) & u48
    high >>= 28
    high &+= upper.high << 20
    return normalize(Fixed96(low: low, high: high))
  }
  private static func multiplyRound13(_ value: UInt64, _ factor: Fixed96, _ sign: Int) -> Int {
    let fixed = Fixed96(low: (value & 0xffff_ffff) << 16, high: value >> 32)
    let product = multiplyFixed(fixed, factor)
    let rounded = Int((product.high &+ (1 << 14)) >> 15)
    return sign == 0 ? rounded : -rounded
  }
  private static func signedMultiplyHigh48(_ left: UInt64, _ right: UInt64) -> UInt64 {
    let sign = left >> 63 == 0 ? UInt64(0) : UInt64.max
    let magnitude = (left ^ sign) &- sign
    let product = magnitude.multipliedFullWidth(by: right)
    var quotient = product.high << 16 | product.low >> 48
    let remainder = product.low & u48
    let nonzero = (remainder | (0 &- remainder)) >> 63
    quotient &+= nonzero & (~sign & 1)
    return (quotient ^ sign) &- sign
  }
  private static func approximateExponential(_ value: UInt64) -> UInt64 {
    var result = UInt64(55_868_746)
    result = signedMultiplyHigh48(result, value) &- 743_564_434
    result = signedMultiplyHigh48(result, value) &+ 6_953_427_278
    result = signedMultiplyHigh48(result, value) &- 55_833_338_892
    result = signedMultiplyHigh48(result, value) &+ 390_932_311_155
    result = signedMultiplyHigh48(result, value) &- 2_345_623_661_771
    result = signedMultiplyHigh48(result, value) &+ 11_728_123_872_951
    result = signedMultiplyHigh48(result, value) &- 46_912_496_106_200
    result = signedMultiplyHigh48(result, value) &+ 140_737_488_354_861
    result = signedMultiplyHigh48(result, value) &- 281_474_976_710_650
    return signedMultiplyHigh48(result, value) &+ 281_474_976_710_657
  }
  private static func multiply48(_ left: UInt64, _ right: UInt64) -> Product {
    let product = left.multipliedFullWidth(by: right)
    return Product(low: product.low & u48, high: product.high << 16 ^ product.low >> 48)
  }
  private static func littleEndian48(_ input: [UInt8], _ offset: Int) -> UInt64 {
    (0..<6).reduce(0) { $0 | UInt64(input[offset + $1]) << UInt64(8 * $1) }
  }
  private static func read32(_ input: [UInt8], _ offset: Int) -> UInt32 {
    (0..<4).reduce(0) { $0 | UInt32(input[offset + $1]) << UInt32(8 * $1) }
  }
  private static func constants(_ mode: Int) -> HyperConstants {
    mode == 2 ? mode2 : mode == 3 ? mode3 : mode5
  }
}
