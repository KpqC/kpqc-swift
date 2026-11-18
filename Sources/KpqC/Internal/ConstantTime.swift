enum ConstantTime {
  static func equal(_ left: [UInt8], _ right: [UInt8]) -> Int {
    guard left.count == right.count else { return 0 }
    var difference: UInt8 = 0
    for index in left.indices {
      difference |= left[index] ^ right[index]
    }
    return Int((UInt16(difference) &- 1) >> 8) & 1
  }

  static func select(
    into output: inout [UInt8],
    fallback: [UInt8],
    valid: [UInt8],
    chooseValid: Int
  ) {
    precondition(output.count == fallback.count && output.count == valid.count)
    let mask = UInt8(truncatingIfNeeded: -chooseValid)
    for index in output.indices {
      output[index] = (fallback[index] & ~mask) | (valid[index] & mask)
    }
  }
}
