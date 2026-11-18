enum Fips202 {
  private static let shake128Rate = 168
  private static let shake256Rate = 136
  private static let sha3Rate256 = 136
  private static let sha3Rate512 = 72

  private static let roundConstants: [UInt64] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082,
    0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088,
    0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b,
    0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080,
    0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080,
    0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
  ]

  private static let rotations = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
  ]

  private static let permutation = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
  ]

  final class Shake {
    private var state = [UInt64](repeating: 0, count: 25)
    private let rate: Int
    private var position = 0
    private var squeezing = false

    fileprivate init(rate: Int) {
      self.rate = rate
    }

    func absorb(_ input: [UInt8]) {
      absorb(input, offset: 0, count: input.count)
    }

    func absorb(_ input: [UInt8], offset: Int, count: Int) {
      precondition(!squeezing, "cannot absorb after finalization")
      precondition(offset >= 0 && count >= 0 && offset + count <= input.count)
      for index in offset..<(offset + count) {
        if position == rate {
          Fips202.permute(&state)
          position = 0
        }
        Fips202.xorByte(&state, at: position, value: input[index])
        position += 1
      }
    }

    func squeeze(count: Int) -> [UInt8] {
      var output = [UInt8](repeating: 0, count: count)
      squeeze(into: &output, offset: 0, count: count)
      return output
    }

    func squeeze(into output: inout [UInt8], offset: Int, count: Int) {
      precondition(offset >= 0 && count >= 0 && offset + count <= output.count)
      finish()
      for index in offset..<(offset + count) {
        if position == rate {
          Fips202.permute(&state)
          position = 0
        }
        output[index] = Fips202.readByte(state, at: position)
        position += 1
      }
    }

    private func finish() {
      guard !squeezing else { return }
      if position == rate {
        Fips202.permute(&state)
        position = 0
      }
      Fips202.xorByte(&state, at: position, value: 0x1f)
      Fips202.xorByte(&state, at: rate - 1, value: 0x80)
      Fips202.permute(&state)
      position = 0
      squeezing = true
    }
  }

  static func shake128Stream() -> Shake { Shake(rate: shake128Rate) }
  static func shake256Stream() -> Shake { Shake(rate: shake256Rate) }

  static func shake128(_ input: [UInt8], count: Int) -> [UInt8] {
    let shake = shake128Stream()
    shake.absorb(input)
    return shake.squeeze(count: count)
  }

  static func shake256(_ input: [UInt8], count: Int) -> [UInt8] {
    let shake = shake256Stream()
    shake.absorb(input)
    return shake.squeeze(count: count)
  }

  static func sha3Digest256(_ input: [UInt8]) -> [UInt8] {
    sha3(input, count: 32, rate: sha3Rate256)
  }

  static func sha3Digest512(_ input: [UInt8]) -> [UInt8] {
    sha3(input, count: 64, rate: sha3Rate512)
  }

  private static func sha3(_ input: [UInt8], count: Int, rate: Int) -> [UInt8] {
    var state = [UInt64](repeating: 0, count: 25)
    var position = 0
    for value in input {
      if position == rate {
        permute(&state)
        position = 0
      }
      xorByte(&state, at: position, value: value)
      position += 1
    }
    if position == rate {
      permute(&state)
      position = 0
    }
    xorByte(&state, at: position, value: 0x06)
    xorByte(&state, at: rate - 1, value: 0x80)
    permute(&state)

    var output = [UInt8](repeating: 0, count: count)
    for index in output.indices {
      if index != 0 && index % rate == 0 { permute(&state) }
      output[index] = readByte(state, at: index % rate)
    }
    return output
  }

  private static func permute(_ state: inout [UInt64]) {
    var columns = [UInt64](repeating: 0, count: 5)
    for roundConstant in roundConstants {
      for x in 0..<5 {
        columns[x] =
          state[x] ^ state[x + 5] ^ state[x + 10]
          ^ state[x + 15] ^ state[x + 20]
      }
      for x in 0..<5 {
        let delta = columns[(x + 4) % 5] ^ rotateLeft(columns[(x + 1) % 5], by: 1)
        for y in 0..<5 { state[x + 5 * y] ^= delta }
      }

      var carried = state[1]
      for index in permutation.indices {
        let destination = permutation[index]
        let displaced = state[destination]
        state[destination] = rotateLeft(carried, by: rotations[index])
        carried = displaced
      }

      for y in 0..<5 {
        let offset = 5 * y
        for x in 0..<5 { columns[x] = state[offset + x] }
        for x in 0..<5 {
          state[offset + x] =
            columns[x]
            ^ (~columns[(x + 1) % 5] & columns[(x + 2) % 5])
        }
      }
      state[0] ^= roundConstant
    }
  }

  private static func rotateLeft(_ value: UInt64, by count: Int) -> UInt64 {
    (value << UInt64(count)) | (value >> UInt64(64 - count))
  }

  private static func xorByte(_ state: inout [UInt64], at position: Int, value: UInt8) {
    state[position / 8] ^= UInt64(value) << UInt64(8 * (position % 8))
  }

  private static func readByte(_ state: [UInt64], at position: Int) -> UInt8 {
    UInt8(truncatingIfNeeded: state[position / 8] >> UInt64(8 * (position % 8)))
  }
}
