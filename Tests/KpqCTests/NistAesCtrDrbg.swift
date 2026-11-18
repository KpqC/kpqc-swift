final class NistAesCtrDrbg {
  private var key = [UInt8](repeating: 0, count: 32)
  private var value = [UInt8](repeating: 0, count: 16)

  init(entropy: [UInt8]) {
    precondition(entropy.count == 48)
    update(entropy)
  }

  func copy() -> NistAesCtrDrbg {
    let result = NistAesCtrDrbg(entropy: [UInt8](repeating: 0, count: 48))
    result.key = key
    result.value = value
    return result
  }

  func generate(count: Int) -> [UInt8] {
    var output = [UInt8](repeating: 0, count: count)
    var offset = 0
    while offset < count {
      increment()
      let block = Self.encrypt(key: key, block: value)
      let amount = min(16, count - offset)
      output.replaceSubrange(offset..<(offset + amount), with: block.prefix(amount))
      offset += amount
    }
    update(nil)
    return output
  }

  private func increment() {
    for index in value.indices.reversed() {
      value[index] &+= 1
      if value[index] != 0 { break }
    }
  }

  private func update(_ provided: [UInt8]?) {
    var temporary = [UInt8](repeating: 0, count: 48)
    for offset in stride(from: 0, to: 48, by: 16) {
      increment()
      temporary.replaceSubrange(offset..<(offset + 16), with: Self.encrypt(key: key, block: value))
    }
    if let provided {
      for index in temporary.indices { temporary[index] ^= provided[index] }
    }
    key = Array(temporary[0..<32])
    value = Array(temporary[32..<48])
  }

  private static func multiply(_ left: UInt8, _ right: UInt8) -> UInt8 {
    var a = Int(left)
    var b = Int(right)
    var result = 0
    for _ in 0..<8 {
      if b & 1 != 0 { result ^= a }
      a = ((a << 1) ^ (a & 0x80 != 0 ? 0x11b : 0)) & 0xff
      b >>= 1
    }
    return UInt8(result)
  }

  private static func power(_ value: UInt8, _ exponent: Int) -> UInt8 {
    var base = value
    var exponent = exponent
    var result: UInt8 = 1
    while exponent != 0 {
      if exponent & 1 != 0 { result = multiply(result, base) }
      base = multiply(base, base)
      exponent >>= 1
    }
    return result
  }

  private static func rotateLeft(_ value: UInt8, by shift: Int) -> UInt8 {
    UInt8(truncatingIfNeeded: (Int(value) << shift) | (Int(value) >> (8 - shift)))
  }

  private static let sbox: [UInt8] = (0..<256).map { raw in
    let value = UInt8(raw)
    let inverse: UInt8 = value == 0 ? 0 : power(value, 254)
    return inverse ^ rotateLeft(inverse, by: 1) ^ rotateLeft(inverse, by: 2)
      ^ rotateLeft(inverse, by: 3) ^ rotateLeft(inverse, by: 4) ^ 0x63
  }

  private static func roundKeys(_ key: [UInt8]) -> [[UInt8]] {
    precondition(key.count == 32)
    var words = stride(from: 0, to: 32, by: 4).map { Array(key[$0..<($0 + 4)]) }
    var roundConstant: UInt8 = 1
    for index in 8..<60 {
      var temporary = words[index - 1]
      if index % 8 == 0 {
        temporary = [
          sbox[Int(temporary[1])], sbox[Int(temporary[2])], sbox[Int(temporary[3])],
          sbox[Int(temporary[0])],
        ]
        temporary[0] ^= roundConstant
        roundConstant = multiply(roundConstant, 2)
      } else if index % 8 == 4 {
        for item in temporary.indices { temporary[item] = sbox[Int(temporary[item])] }
      }
      words.append((0..<4).map { words[index - 8][$0] ^ temporary[$0] })
    }
    return (0..<15).map { round in
      (0..<4).flatMap { words[4 * round + $0] }
    }
  }

  private static func encrypt(key: [UInt8], block: [UInt8]) -> [UInt8] {
    precondition(key.count == 32 && block.count == 16)
    let keys = roundKeys(key)
    var state = block
    addRoundKey(&state, keys[0])
    for round in 1..<14 {
      for index in state.indices { state[index] = sbox[Int(state[index])] }
      state = shiftRows(state)
      mixColumns(&state)
      addRoundKey(&state, keys[round])
    }
    for index in state.indices { state[index] = sbox[Int(state[index])] }
    state = shiftRows(state)
    addRoundKey(&state, keys[14])
    return state
  }

  private static func addRoundKey(_ state: inout [UInt8], _ key: [UInt8]) {
    for index in state.indices { state[index] ^= key[index] }
  }

  private static func shiftRows(_ state: [UInt8]) -> [UInt8] {
    [
      state[0], state[5], state[10], state[15], state[4], state[9], state[14], state[3],
      state[8], state[13], state[2], state[7], state[12], state[1], state[6], state[11],
    ]
  }

  private static func mixColumns(_ state: inout [UInt8]) {
    for offset in stride(from: 0, to: 16, by: 4) {
      let a = state[offset]
      let b = state[offset + 1]
      let c = state[offset + 2]
      let d = state[offset + 3]
      state[offset] = multiply(a, 2) ^ multiply(b, 3) ^ c ^ d
      state[offset + 1] = a ^ multiply(b, 2) ^ multiply(c, 3) ^ d
      state[offset + 2] = a ^ b ^ multiply(c, 2) ^ multiply(d, 3)
      state[offset + 3] = multiply(a, 3) ^ b ^ c ^ multiply(d, 2)
    }
  }
}
