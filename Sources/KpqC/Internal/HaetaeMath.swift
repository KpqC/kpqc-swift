enum HaetaeMath {
  static func montgomeryReduce(_ value: Int64) -> Int {
    let low = Int32(truncatingIfNeeded: value)
    let multiplier = Int64(low &* 940_508_161)
    return Int((value - multiplier * Int64(HaetaeParams.q)) >> 32)
  }

  static func freeze(_ value: Int) -> Int {
    let result = value % HaetaeParams.q
    return result < 0 ? result + HaetaeParams.q : result
  }

  static func centeredMod2Q(_ value: Int) -> Int {
    var result = value % HaetaeParams.doubleQ
    if result < -HaetaeParams.q { result += HaetaeParams.doubleQ }
    if result >= HaetaeParams.q { result -= HaetaeParams.doubleQ }
    return result
  }

  static func freeze2Q(_ value: Int) -> Int {
    let result = value % HaetaeParams.doubleQ
    return result < 0 ? result + HaetaeParams.doubleQ : result
  }

  static func decomposeZ1(_ value: Int) -> (high: Int, low: Int) {
    var low = value & 255
    if low >= 128 { low -= 256 }
    return ((value + 128) >> 8, low)
  }

  static func decomposeHint(_ value: Int, alpha: Int, logAlpha: Int) -> Int {
    let high = (value + alpha / 2) >> logAlpha
    return high == (HaetaeParams.doubleQ - 2) / alpha ? 0 : high
  }

  static func decomposePublicKey(_ value: Int) -> (high: Int, low: Int) {
    var low = value & 1
    low -= ((value >> 1) & low) << 1
    return ((value - low) >> 1, low)
  }

  static func squaredNorm(_ groups: [[[Int]]]) -> Int64 {
    groups.lazy.flatMap { $0 }.flatMap { $0 }.reduce(Int64(0)) {
      $0 + Int64($1) * Int64($1)
    }
  }
}
