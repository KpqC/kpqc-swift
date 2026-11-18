enum HaetaeEncoding {
  private struct SymbolRange {
    let start: UInt64
    let frequency: UInt64
  }
  private struct Encoding {
    let hint: [SymbolRange]
    let hintCut: Int
    let hintOffset: Int
    let high: [SymbolRange]
    let highOffset: Int
  }
  private static let ransByteL: UInt64 = 1 << 23
  private static let scaleBits = 10
  private static let scale: UInt64 = 1 << scaleBits

  private static func ranges(_ values: [Int]) -> [SymbolRange] {
    stride(from: 0, to: values.count, by: 2).map {
      SymbolRange(start: UInt64(values[$0]), frequency: UInt64(values[$0 + 1]))
    }
  }
  private static let mode2 = Encoding(
    hint: ranges([
      0, 382, 382, 246, 628, 65, 693, 7, 700, 1, 701, 1, 702, 1, 703, 1, 704, 1, 705, 1, 706, 7,
      713, 65, 778, 246,
    ]),
    hintCut: 6, hintOffset: 239,
    high: ranges([
      0, 1, 1, 1, 2, 1, 3, 5, 8, 58, 66, 246, 312, 398, 710, 247, 957, 59, 1016, 5, 1021, 1, 1022,
      1, 1023, 1,
    ]),
    highOffset: 6
  )
  private static let mode3 = Encoding(
    hint: ranges([
      0, 266, 266, 213, 479, 113, 592, 40, 632, 9, 641, 1, 642, 1, 643, 1, 644, 1, 645, 1, 646, 1,
      647, 1, 648, 1, 649, 9, 658, 40, 698, 113, 811, 213,
    ]),
    hintCut: 8, hintOffset: 235,
    high: ranges([
      0, 1, 1, 1, 2, 1, 3, 1, 4, 8, 12, 37, 49, 112, 161, 216, 377, 269, 646, 216, 862, 112, 974,
      38, 1012, 8, 1020, 1, 1021, 1, 1022, 1, 1023, 1,
    ]),
    highOffset: 8
  )
  private static let mode5 = Encoding(
    hint: ranges([
      0, 122, 122, 117, 239, 102, 341, 81, 422, 59, 481, 39, 520, 23, 543, 13, 556, 6, 562, 3, 565,
      1, 566, 1, 567, 1, 568, 1, 569, 1, 570, 1, 571, 1, 572, 1, 573, 1, 574, 1, 575, 1, 576, 1,
      577, 1, 578, 1, 579, 3, 582, 6, 588, 13, 601, 24, 625, 39, 664, 59, 723, 81, 804, 102, 906,
      118,
    ]),
    hintCut: 16, hintOffset: 471,
    high: ranges([
      0, 1, 1, 1, 2, 1, 3, 1, 4, 2, 6, 13, 19, 48, 67, 118, 185, 204, 389, 245, 634, 204, 838, 118,
      956, 48, 1004, 14, 1018, 2, 1020, 1, 1021, 1, 1022, 1, 1023, 1,
    ]),
    highOffset: 9
  )
  private static func spec(_ mode: Int) -> Encoding {
    mode == 2 ? mode2 : mode == 3 ? mode3 : mode5
  }

  static func encodeHint(_ p: HaetaeParams, _ hint: [[Int]]) -> [UInt8]? {
    let s = spec(p.mode)
    var values = hint.flatMap { $0 }
    for index in values.indices {
      let value = values[index]
      if value > s.hintCut && value <= s.hintCut + s.hintOffset { return nil }
      if value > s.hintCut + s.hintOffset { values[index] -= s.hintOffset }
    }
    return encodeSymbols(values, s.hint)
  }
  static func decodeHint(_ p: HaetaeParams, _ input: [UInt8]) -> [[Int]]? {
    let s = spec(p.mode)
    guard var values = decodeSymbols(input, count: p.k * HaetaeParams.n, distribution: s.hint)
    else { return nil }
    for index in values.indices where values[index] > s.hintCut { values[index] += s.hintOffset }
    return reshape(values, count: p.k)
  }
  static func encodeHighBits(_ p: HaetaeParams, _ high: [[Int]]) -> [UInt8]? {
    let s = spec(p.mode)
    return encodeSymbols(high.flatMap { $0 }.map { $0 + s.highOffset }, s.high)
  }
  static func decodeHighBits(_ p: HaetaeParams, _ input: [UInt8]) -> [[Int]]? {
    let s = spec(p.mode)
    guard let values = decodeSymbols(input, count: p.l * HaetaeParams.n, distribution: s.high)
    else { return nil }
    return reshape(values.map { $0 - s.highOffset }, count: p.l)
  }

  private static func encodeSymbols(_ symbols: [Int], _ distribution: [SymbolRange]) -> [UInt8]? {
    var state = ransByteL
    var emitted = [UInt8]()
    emitted.reserveCapacity(symbols.count * 2 + 16)
    for symbol in symbols.reversed() {
      guard distribution.indices.contains(symbol) else { return nil }
      let range = distribution[symbol]
      let maximum = ((ransByteL >> UInt64(scaleBits)) << 8) * range.frequency
      while state >= maximum {
        emitted.append(UInt8(truncatingIfNeeded: state))
        state >>= 8
      }
      state = state / range.frequency * scale + state % range.frequency + range.start
    }
    var output = (0..<4).map { UInt8(truncatingIfNeeded: state >> UInt64(8 * $0)) }
    output.append(contentsOf: emitted.reversed())
    return output
  }
  private static func decodeSymbols(
    _ input: [UInt8], count: Int, distribution: [SymbolRange]
  ) -> [Int]? {
    guard input.count >= 4 else { return nil }
    var state =
      UInt64(input[0]) | UInt64(input[1]) << 8 | UInt64(input[2]) << 16 | UInt64(input[3]) << 24
    guard state >= ransByteL, state < ransByteL * 256 else { return nil }
    var offset = 4
    var output = [Int]()
    output.reserveCapacity(count)
    for _ in 0..<count {
      let cumulative = state & (scale - 1)
      guard
        let symbol = distribution.firstIndex(where: {
          cumulative >= $0.start && cumulative < $0.start + $0.frequency
        })
      else { return nil }
      let range = distribution[symbol]
      state = range.frequency * (state >> UInt64(scaleBits)) + cumulative - range.start
      output.append(symbol)
      while state < ransByteL && offset < input.count {
        state = state << 8 | UInt64(input[offset])
        offset += 1
      }
    }
    return state == ransByteL && offset == input.count ? output : nil
  }
  private static func reshape(_ flat: [Int], count: Int) -> [[Int]] {
    (0..<count).map { Array(flat[($0 * HaetaeParams.n)..<(($0 + 1) * HaetaeParams.n)]) }
  }
}
