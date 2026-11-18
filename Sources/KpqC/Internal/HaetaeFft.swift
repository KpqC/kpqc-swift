enum HaetaeFft {
  private static let rootQuarter: [(Int64, Int64)] = [
    (65536, 0), (65531, -804), (65516, -1608), (65492, -2412), (65457, -3216), (65413, -4019),
    (65358, -4821), (65294, -5623),
    (65220, -6424), (65137, -7224), (65043, -8022), (64940, -8820), (64827, -9616), (64704, -10411),
    (64571, -11204), (64429, -11996),
    (64277, -12785), (64115, -13573), (63944, -14359), (63763, -15143), (63572, -15924),
    (63372, -16703), (63162, -17479), (62943, -18253),
    (62714, -19024), (62476, -19792), (62228, -20557), (61971, -21320), (61705, -22078),
    (61429, -22834), (61145, -23586), (60851, -24335),
    (60547, -25080), (60235, -25821), (59914, -26558), (59583, -27291), (59244, -28020),
    (58896, -28745), (58538, -29466), (58172, -30182),
    (57798, -30893), (57414, -31600), (57022, -32303), (56621, -33000), (56212, -33692),
    (55794, -34380), (55368, -35062), (54934, -35738),
    (54491, -36410), (54040, -37076), (53581, -37736), (53114, -38391), (52639, -39040),
    (52156, -39683), (51665, -40320), (51166, -40951),
    (50660, -41576), (50146, -42194), (49624, -42806), (49095, -43412), (48559, -44011),
    (48015, -44604), (47464, -45190), (46906, -45769),
    (46341, -46341),
  ]

  private static let roots: (real: [Int64], imaginary: [Int64]) = {
    var real = [Int64](repeating: 0, count: HaetaeParams.n)
    var imaginary = [Int64](repeating: 0, count: HaetaeParams.n)
    for index in rootQuarter.indices {
      real[index] = rootQuarter[index].0
      imaginary[index] = rootQuarter[index].1
    }
    for index in rootQuarter.count...(HaetaeParams.n / 2) {
      let mirrored = HaetaeParams.n / 2 - index
      real[index] = -imaginary[mirrored]
      imaginary[index] = -real[mirrored]
    }
    for index in (HaetaeParams.n / 2 + 1)..<HaetaeParams.n {
      let mirrored = HaetaeParams.n - index
      real[index] = -real[mirrored]
      imaginary[index] = imaginary[mirrored]
    }
    return (real, imaginary)
  }()

  private static let reversedIndices = (0..<HaetaeParams.n).map { value in
    var output = 0
    for index in 0..<8 { output = (output << 1) | ((value >> index) & 1) }
    return output
  }

  private static func roundedShift16(_ value: Int64) -> Int64 { (value + 32_768) >> 16 }
  private static func roundedSquareShift16(_ value: Int64) -> Int64 {
    (value * value + 32_768) >> 16
  }

  private static func transform(_ input: [Int]) -> (real: [Int64], imaginary: [Int64]) {
    var real = [Int64](repeating: 0, count: HaetaeParams.n)
    var imaginary = [Int64](repeating: 0, count: HaetaeParams.n)
    for index in input.indices {
      let reversed = reversedIndices[index]
      real[reversed] = Int64(input[index]) * roots.real[index]
      imaginary[reversed] = Int64(input[index]) * roots.imaginary[index]
    }
    for round in 1...8 {
      let width = 1 << round
      let half = width >> 1
      var start = 0
      while start < HaetaeParams.n {
        for offset in 0..<half {
          let even = start + offset
          let odd = even + half
          let rootIndex = offset << (9 - round)
          let rootR = roots.real[rootIndex]
          let rootI = roots.imaginary[rootIndex]
          let oddR = real[odd]
          let oddI = imaginary[odd]
          let rightR = roundedShift16(rootR * oddR) - roundedShift16(rootI * oddI)
          let rightI = roundedShift16(rootR * oddI) + roundedShift16(rootI * oddR)
          let leftR = real[even]
          let leftI = imaginary[even]
          real[even] = leftR + rightR
          imaginary[even] = leftI + rightI
          real[odd] = leftR - rightR
          imaginary[odd] = leftI - rightI
        }
        start += width
      }
    }
    return (real, imaginary)
  }

  static func secretSingularValue(_ p: HaetaeParams, _ first: [[Int]], _ second: [[Int]]) -> Int {
    var sums = [Int64](repeating: 0, count: HaetaeParams.n)
    for group in [first, second] {
      for polynomial in group {
        let transformed = transform(polynomial)
        for index in sums.indices {
          sums[index] +=
            roundedSquareShift16(transformed.real[index])
            + roundedSquareShift16(transformed.imaginary[index])
        }
      }
    }
    sums.sort()
    let selectedCount = HaetaeParams.n / p.tau + 1
    let minimum = sums[sums.count - selectedCount]
    var result: Int64 = 0
    for offset in 0..<selectedCount {
      let value = sums[sums.count - 1 - offset]
      let factor = value == minimum ? HaetaeParams.n % p.tau : p.tau
      result += ((value + 0x10200) / 1024) * Int64(factor)
    }
    return Int((result + 32) / 64)
  }
}
