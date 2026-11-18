enum AimerCore {
  struct KeyPair {
    let publicKey: [UInt8]
    let secretKey: [UInt8]
  }

  private struct Params {
    let bits: Int
    let repetitions: Int
    let parties: Int
    let logParties: Int
    let messagePrefix: UInt8
    let signatureBytes: Int
    let exponents: [Int]

    var fieldBytes: Int { bits / 8 }
    var words: Int { bits / 64 }
    var inputSboxes: Int { exponents.count - 1 }
    var commitmentBytes: Int { 2 * fieldBytes }
    var publicKeyBytes: Int { 2 * fieldBytes }
    var secretKeyBytes: Int { 3 * fieldBytes }
    var tapeBytes: Int { (2 * inputSboxes + 3) * fieldBytes }
    var proofBytes: Int {
      logParties * fieldBytes + commitmentBytes + (2 * inputSboxes + 3) * fieldBytes
    }
  }

  private struct Linear {
    let matrices: [[[UInt64]]]
    let vectors: [[UInt64]]
  }
  private struct Check {
    let x: [[UInt64]]
    let z: [[UInt64]]
    let a: [[UInt64]]
    let b: [[UInt64]]
    let c: [UInt64]
  }
  private struct CommitTape {
    let commitment: [UInt8]
    let tape: Tape
  }

  private final class Tape {
    var plaintext = field()
    var y: [[UInt64]]
    var a: [[UInt64]]
    var c = field()

    init(_ p: Params) {
      y = [[UInt64]](repeating: field(), count: p.inputSboxes)
      a = [[UInt64]](repeating: field(), count: p.inputSboxes + 1)
    }
  }

  private static let aimer128f = Params(
    bits: 128, repetitions: 33, parties: 16, logParties: 4, messagePrefix: 0x00,
    signatureBytes: 6944, exponents: [3, 7, 11])
  private static let aimer128s = Params(
    bits: 128, repetitions: 17, parties: 256, logParties: 8, messagePrefix: 0x10,
    signatureBytes: 4704, exponents: [3, 7, 11])
  private static let aimer192f = Params(
    bits: 192, repetitions: 49, parties: 16, logParties: 4, messagePrefix: 0x20,
    signatureBytes: 15408, exponents: [11, 23, 47])
  private static let aimer192s = Params(
    bits: 192, repetitions: 25, parties: 256, logParties: 8, messagePrefix: 0x30,
    signatureBytes: 10320, exponents: [11, 23, 47])
  private static let aimer256f = Params(
    bits: 256, repetitions: 65, parties: 16, logParties: 4, messagePrefix: 0x40,
    signatureBytes: 31360, exponents: [3, 7, 11, 19])
  private static let aimer256s = Params(
    bits: 256, repetitions: 33, parties: 256, logParties: 8, messagePrefix: 0x50,
    signatureBytes: 20224, exponents: [3, 7, 11, 19])

  static func keyPair(algorithm: Int) throws -> KeyPair {
    let p = try params(algorithm)
    while true {
      let plaintext = try Entropy.bytes(count: p.fieldBytes)
      let iv = try Entropy.bytes(count: p.fieldBytes)
      guard let ciphertext = aimEncrypt(p, plaintext, iv) else { continue }
      let publicKey = iv + ciphertext
      return KeyPair(publicKey: publicKey, secretKey: plaintext + publicKey)
    }
  }

  static func sign(algorithm: Int, message: [UInt8], secretKey: [UInt8], context: [UInt8]) throws
    -> [UInt8]
  {
    let p = try params(algorithm)
    guard context.count <= 255, secretKey.count == p.secretKeyBytes else {
      throw KpqCError.coreFailure(operation: "signing", status: -1)
    }
    let size = p.fieldBytes
    var signature = [UInt8](repeating: 0, count: p.signatureBytes)
    let randomness = try Entropy.bytes(count: size)
    let prefix = [UInt8(context.count)] + context
    let publicKey = Array(secretKey[size..<secretKey.count])
    let digest = messageDigest(p, publicKey, prefix, message)
    let plaintext = fieldFromBytes(p, secretKey, 0)
    let ciphertext = fieldFromBytes(p, secretKey, 2 * size)
    let linear = generateLinear(p, Array(secretKey[size..<(2 * size)]))
    let outputs = sboxOutputs(p, linear, plaintext, ciphertext)

    let seedHash = prefixedHash(p, 3)
    seedHash.update(secretKey, 0, size)
    seedHash.update(digest)
    seedHash.update(randomness)
    seedHash.squeeze(&signature, 0, size)
    let salt = Array(signature.prefix(size))
    var roots = [UInt8](repeating: 0, count: p.repetitions * size)
    seedHash.squeeze(&roots)

    let h1Hash = prefixedHash(p, 1)
    h1Hash.update(digest)
    h1Hash.update(salt)
    var allNodes = [[[UInt8]]](repeating: [], count: p.repetitions)
    var allCommitments = [[[UInt8]]](repeating: [], count: p.repetitions)
    var checks = [[Check]](repeating: [], count: p.repetitions)

    for repetition in 0..<p.repetitions {
      let root = Array(roots[(repetition * size)..<((repetition + 1) * size)])
      let nodes = expandTree(p, salt, repetition, root)
      var commitments = [[UInt8]](repeating: [], count: p.parties)
      var repetitionChecks = [Check]()
      repetitionChecks.reserveCapacity(p.parties)
      let delta = Tape(p)
      var deltaBytes = [UInt8](repeating: 0, count: (p.inputSboxes + 2) * size)
      for party in 0..<p.parties {
        let expanded = commitAndExpandTape(p, salt, repetition, party, nodes[party + p.parties - 1])
        commitments[party] = expanded.commitment
        let tape = expanded.tape
        fieldAddAssign(&delta.plaintext, tape.plaintext)
        for index in delta.y.indices { fieldAddAssign(&delta.y[index], tape.y[index]) }
        for index in delta.a.indices { fieldAddAssign(&delta.a[index], tape.a[index]) }
        fieldAddAssign(&delta.c, tape.c)
        if party == p.parties - 1 {
          fieldAddAssign(&delta.plaintext, plaintext)
          fieldToBytes(p, delta.plaintext, &deltaBytes, 0)
          fieldAddAssign(&tape.plaintext, delta.plaintext)
          for index in 0..<p.inputSboxes {
            fieldAddAssign(&delta.y[index], outputs[index])
            fieldToBytes(p, delta.y[index], &deltaBytes, (index + 1) * size)
            fieldAddAssign(&tape.y[index], delta.y[index])
          }
          for index in delta.a.indices { fieldMulAdd(p, &delta.c, delta.a[index], outputs[index]) }
          fieldToBytes(p, delta.c, &deltaBytes, (p.inputSboxes + 1) * size)
          fieldAddAssign(&tape.c, delta.c)
        }
        repetitionChecks.append(aimMpc(p, linear, tape, ciphertext, party))
      }
      for commitment in commitments { h1Hash.update(commitment) }
      h1Hash.update(deltaBytes)
      let deltaStart = proofStart(p, repetition) + deltaOffset(p)
      signature.replaceSubrange(deltaStart..<(deltaStart + deltaBytes.count), with: deltaBytes)
      allNodes[repetition] = nodes
      allCommitments[repetition] = commitments
      checks[repetition] = repetitionChecks
    }
    h1Hash.squeeze(&signature, size, p.commitmentBytes)
    let h1 = Array(signature[size..<(size + p.commitmentBytes)])

    let epsilonHash = Hash(p)
    epsilonHash.update(h1)
    let h2Hash = prefixedHash(p, 2)
    h2Hash.update(h1)
    h2Hash.update(salt)
    var alphaShares = [[[[UInt64]]]](repeating: [], count: p.repetitions)
    for repetition in 0..<p.repetitions {
      var epsilonBytes = [UInt8](repeating: 0, count: (p.inputSboxes + 1) * size)
      epsilonHash.squeeze(&epsilonBytes)
      let epsilons = fieldsFromBytes(p, epsilonBytes, p.inputSboxes + 1)
      var alpha = [[UInt64]](repeating: field(), count: p.inputSboxes + 1)
      var vShares = [[UInt64]](repeating: field(), count: p.parties)
      alphaShares[repetition] = [[[UInt64]]](
        repeating: [[UInt64]](repeating: field(), count: p.inputSboxes + 1), count: p.parties)
      for party in 0..<p.parties {
        vShares[party] = checks[repetition][party].c
        for index in 0...p.inputSboxes {
          var value = checks[repetition][party].a[index]
          fieldMulAdd(p, &value, checks[repetition][party].x[index], epsilons[index])
          alphaShares[repetition][party][index] = value
          fieldAddAssign(&alpha[index], value)
          fieldMulAdd(p, &vShares[party], checks[repetition][party].z[index], epsilons[index])
        }
      }
      for party in 0..<p.parties {
        for index in alpha.indices {
          fieldMulAdd(p, &vShares[party], checks[repetition][party].b[index], alpha[index])
        }
      }
      for shares in alphaShares[repetition] { updateFields(h2Hash, p, shares) }
      updateFields(h2Hash, p, vShares)
    }
    let h2Offset = size + p.commitmentBytes
    h2Hash.squeeze(&signature, h2Offset, p.commitmentBytes)
    let h2 = Array(signature[h2Offset..<(h2Offset + p.commitmentBytes)])
    let challenged = challengedIndices(p, h2)
    for repetition in challenged.indices {
      let covered = challenged[repetition]
      let path = revealPath(p, allNodes[repetition], covered)
      let proof = proofStart(p, repetition)
      signature.replaceSubrange(proof..<(proof + path.count), with: path)
      let commitment = allCommitments[repetition][covered]
      let commitmentStart = proof + missingCommitmentOffset(p)
      signature.replaceSubrange(
        commitmentStart..<(commitmentStart + commitment.count), with: commitment)
      let missing = proof + missingAlphaOffset(p)
      for index in 0...p.inputSboxes {
        fieldToBytes(p, alphaShares[repetition][covered][index], &signature, missing + index * size)
      }
    }
    return signature
  }

  static func verify(
    algorithm: Int, message: [UInt8], signature: [UInt8], publicKey: [UInt8], context: [UInt8]
  ) throws -> Bool {
    let p = try params(algorithm)
    guard context.count <= 255, signature.count == p.signatureBytes,
      publicKey.count == p.publicKeyBytes
    else { return false }
    let size = p.fieldBytes
    let commitmentBytes = p.commitmentBytes
    let salt = Array(signature.prefix(size))
    let h1 = Array(signature[size..<(size + commitmentBytes)])
    let h2 = Array(signature[(size + commitmentBytes)..<(size + 2 * commitmentBytes)])
    let linear = generateLinear(p, Array(publicKey.prefix(size)))
    let ciphertext = fieldFromBytes(p, publicKey, size)
    let challenged = challengedIndices(p, h2)
    let epsilonHash = Hash(p)
    epsilonHash.update(h1)
    let digest = messageDigest(p, publicKey, [UInt8(context.count)] + context, message)
    let h1Hash = prefixedHash(p, 1)
    h1Hash.update(digest)
    h1Hash.update(salt)
    let h2Hash = prefixedHash(p, 2)
    h2Hash.update(h1)
    h2Hash.update(salt)

    for repetition in challenged.indices {
      let covered = challenged[repetition]
      let proof = proofStart(p, repetition)
      let path = Array(signature[proof..<(proof + p.logParties * size)])
      let nodes = reconstructTree(p, salt, path, repetition, covered)
      var epsilonBytes = [UInt8](repeating: 0, count: (p.inputSboxes + 1) * size)
      epsilonHash.squeeze(&epsilonBytes)
      let epsilons = fieldsFromBytes(p, epsilonBytes, p.inputSboxes + 1)
      var alpha = [[UInt64]](repeating: field(), count: p.inputSboxes + 1)
      var alphaShares = [[[UInt64]]](
        repeating: [[UInt64]](repeating: field(), count: p.inputSboxes + 1), count: p.parties)
      var bShares = alphaShares
      var vShares = [[UInt64]](repeating: field(), count: p.parties)
      for party in 0..<p.parties {
        if party == covered {
          h1Hash.update(signature, proof + missingCommitmentOffset(p), commitmentBytes)
          let missing = proof + missingAlphaOffset(p)
          for index in 0...p.inputSboxes {
            alphaShares[party][index] = fieldFromBytes(p, signature, missing + index * size)
            fieldAddAssign(&alpha[index], alphaShares[party][index])
          }
          continue
        }
        let expanded = commitAndExpandTape(p, salt, repetition, party, nodes[p.parties + party - 2])
        h1Hash.update(expanded.commitment)
        let tape = expanded.tape
        if party == p.parties - 1 {
          var delta = proof + deltaOffset(p)
          fieldAddAssign(&tape.plaintext, fieldFromBytes(p, signature, delta))
          delta += size
          for index in tape.y.indices {
            fieldAddAssign(&tape.y[index], fieldFromBytes(p, signature, delta))
            delta += size
          }
          fieldAddAssign(&tape.c, fieldFromBytes(p, signature, delta))
        }
        let check = aimMpc(p, linear, tape, ciphertext, party)
        vShares[party] = check.c
        for index in 0...p.inputSboxes {
          alphaShares[party][index] = check.a[index]
          fieldMulAdd(p, &alphaShares[party][index], check.x[index], epsilons[index])
          fieldAddAssign(&alpha[index], alphaShares[party][index])
          bShares[party][index] = check.b[index]
          fieldMulAdd(p, &vShares[party], check.z[index], epsilons[index])
        }
      }
      for party in 0..<p.parties where party != covered {
        for index in alpha.indices {
          fieldMulAdd(p, &vShares[party], bShares[party][index], alpha[index])
        }
        fieldAddAssign(&vShares[covered], vShares[party])
      }
      for shares in alphaShares { updateFields(h2Hash, p, shares) }
      updateFields(h2Hash, p, vShares)
      h1Hash.update(signature, proof + deltaOffset(p), (p.inputSboxes + 2) * size)
    }
    var computedH1 = [UInt8](repeating: 0, count: commitmentBytes)
    var computedH2 = [UInt8](repeating: 0, count: commitmentBytes)
    h1Hash.squeeze(&computedH1)
    h2Hash.squeeze(&computedH2)
    return ConstantTime.equal(computedH1, h1) == 1 && ConstantTime.equal(computedH2, h2) == 1
  }

  private static func params(_ algorithm: Int) throws -> Params {
    switch algorithm {
    case 0: aimer128f
    case 1: aimer128s
    case 2: aimer192f
    case 3: aimer192s
    case 4: aimer256f
    case 5: aimer256s
    default: throw KpqCError.coreFailure(operation: "algorithm selection", status: -1)
    }
  }

  private final class Hash {
    private let shake: Fips202.Shake
    init(_ p: Params) {
      shake = p.bits == 128 ? Fips202.shake128Stream() : Fips202.shake256Stream()
    }
    func update(_ input: [UInt8]) { shake.absorb(input) }
    func update(_ input: [UInt8], _ offset: Int, _ count: Int) {
      shake.absorb(input, offset: offset, count: count)
    }
    func squeeze(_ output: inout [UInt8]) {
      shake.squeeze(into: &output, offset: 0, count: output.count)
    }
    func squeeze(_ output: inout [UInt8], _ offset: Int, _ count: Int) {
      shake.squeeze(into: &output, offset: offset, count: count)
    }
  }

  private static func prefixedHash(_ p: Params, _ prefix: UInt8) -> Hash {
    let hash = Hash(p)
    hash.update([prefix])
    return hash
  }

  private static func field() -> [UInt64] { [UInt64](repeating: 0, count: 4) }

  private static func fieldFromBytes(_ p: Params, _ input: [UInt8], _ offset: Int) -> [UInt64] {
    var output = field()
    for word in 0..<p.words { output[word] = littleLong(input, offset + 8 * word) }
    return output
  }

  private static func fieldToBytes(
    _ p: Params, _ value: [UInt64], _ output: inout [UInt8], _ offset: Int
  ) {
    for word in 0..<p.words { putLittleLong(&output, offset + 8 * word, value[word]) }
  }

  private static func fieldBytes(_ p: Params, _ value: [UInt64]) -> [UInt8] {
    var output = [UInt8](repeating: 0, count: p.fieldBytes)
    fieldToBytes(p, value, &output, 0)
    return output
  }

  private static func fieldAdd(_ left: [UInt64], _ right: [UInt64]) -> [UInt64] {
    (0..<4).map { left[$0] ^ right[$0] }
  }

  private static func fieldAddAssign(_ target: inout [UInt64], _ value: [UInt64]) {
    for index in 0..<4 { target[index] ^= value[index] }
  }

  private static func fieldMultiply(_ p: Params, _ left: [UInt64], _ right: [UInt64]) -> [UInt64] {
    var product = [UInt64](repeating: 0, count: 8)
    for word in 0..<p.words {
      var remaining = right[word]
      while remaining != 0 {
        let bit = remaining.trailingZeroBitCount
        xorProductWord(&product, left, p.words, word * 64 + bit)
        remaining &= remaining &- 1
      }
    }
    return reduceProduct(p, &product)
  }

  private static func xorProductWord(
    _ product: inout [UInt64], _ value: [UInt64], _ words: Int, _ shift: Int
  ) {
    let wordShift = shift / 64
    let bitShift = shift % 64
    for index in 0..<words {
      product[wordShift + index] ^= value[index] << UInt64(bitShift)
      if bitShift != 0 { product[wordShift + index + 1] ^= value[index] >> UInt64(64 - bitShift) }
    }
  }

  private static func reduceProduct(_ p: Params, _ product: inout [UInt64]) -> [UInt64] {
    let reductions = p.bits == 256 ? [0, 2, 5, 10] : [0, 1, 2, 7]
    for bit in stride(from: 2 * p.bits - 1, through: p.bits, by: -1) {
      guard (product[bit / 64] >> UInt64(bit % 64)) & 1 != 0 else { continue }
      product[bit / 64] ^= UInt64(1) << UInt64(bit % 64)
      let base = bit - p.bits
      for term in reductions {
        let reduced = base + term
        product[reduced / 64] ^= UInt64(1) << UInt64(reduced % 64)
      }
    }
    return Array(product.prefix(4))
  }

  private static let expandedByte: [UInt64] = (0..<256).map { value in
    var expanded: UInt64 = 0
    for bit in 0..<8 { expanded |= UInt64((value >> bit) & 1) << UInt64(2 * bit) }
    return expanded
  }

  private static func fieldSquare(_ p: Params, _ value: [UInt64]) -> [UInt64] {
    var product = [UInt64](repeating: 0, count: 8)
    for word in 0..<p.words {
      for byteIndex in 0..<8 {
        let expanded = expandedByte[Int((value[word] >> UInt64(8 * byteIndex)) & 0xff)]
        let position = 2 * (word * 64 + byteIndex * 8)
        product[position / 64] ^= expanded << UInt64(position % 64)
      }
    }
    return reduceProduct(p, &product)
  }

  private static func fieldInverse(_ p: Params, _ value: [UInt64]) -> [UInt64] {
    var power = value
    var output = field()
    output[0] = 1
    for _ in 1..<p.bits {
      power = fieldSquare(p, power)
      output = fieldMultiply(p, output, power)
    }
    return output
  }

  private static func fieldMulAdd(
    _ p: Params, _ target: inout [UInt64], _ left: [UInt64], _ right: [UInt64]
  ) {
    fieldAddAssign(&target, fieldMultiply(p, left, right))
  }

  private static func fieldZero(_ p: Params, _ value: [UInt64]) -> Bool {
    value.prefix(p.words).reduce(0, |) == 0
  }

  private static func matrixVector(_ matrix: [[UInt64]], _ vector: [UInt64], _ p: Params)
    -> [UInt64]
  {
    var output = field()
    for bit in 0..<p.bits {
      let mask = UInt64(0) &- ((vector[bit / 64] >> UInt64(bit % 64)) & 1)
      for word in 0..<p.words { output[word] ^= matrix[bit][word] & mask }
    }
    return output
  }

  private static func squeezeInvertibleMatrix(_ p: Params, _ hash: Hash) -> [[UInt64]] {
    var lower = [[UInt64]](repeating: field(), count: p.bits)
    var upper = [[UInt64]](repeating: field(), count: p.bits)
    var bytes = [UInt8](repeating: 0, count: p.fieldBytes)
    for row in 0..<p.bits {
      hash.squeeze(&bytes)
      let random = fieldFromBytes(p, bytes, 0)
      let bit = row % 64
      let diagonal = UInt64(1) << UInt64(bit)
      let lowerMask = UInt64.max << UInt64(bit)
      let upperMask = ~lowerMask
      let crossing = row / 64
      if crossing > 0 {
        for index in 0..<crossing { upper[row][index] = random[index] }
      }
      lower[row][crossing] = random[crossing] & lowerMask | diagonal
      upper[row][crossing] = random[crossing] & upperMask | diagonal
      if crossing + 1 < p.words {
        for index in (crossing + 1)..<p.words { lower[row][index] = random[index] }
      }
    }
    return (0..<p.bits).map { matrixVector(lower, upper[$0], p) }
  }

  private static func generateLinear(_ p: Params, _ iv: [UInt8]) -> Linear {
    let hash = Hash(p)
    hash.update(iv)
    var matrices = [[[UInt64]]]()
    matrices.reserveCapacity(2 * p.inputSboxes)
    for _ in 0..<(2 * p.inputSboxes) { matrices.append(squeezeInvertibleMatrix(p, hash)) }
    var vectors = [[UInt64]](repeating: field(), count: p.inputSboxes + 1)
    var bytes = [UInt8](repeating: 0, count: p.fieldBytes)
    for index in vectors.indices {
      hash.squeeze(&bytes)
      vectors[index] = fieldFromBytes(p, bytes, 0)
    }
    return Linear(matrices: matrices, vectors: vectors)
  }

  private static func aimEncrypt(_ p: Params, _ plaintextBytes: [UInt8], _ iv: [UInt8]) -> [UInt8]?
  {
    let linear = generateLinear(p, iv)
    let plaintext = fieldFromBytes(p, plaintextBytes, 0)
    var states = [[UInt64]](repeating: field(), count: p.inputSboxes)
    for index in states.indices {
      var state = matrixVector(linear.matrices[index], plaintext, p)
      fieldAddAssign(&state, linear.vectors[index])
      if fieldZero(p, state) { return nil }
      let inverse = fieldInverse(p, state)
      for _ in 0..<p.exponents[index] { state = fieldSquare(p, state) }
      state[0] ^= 1
      state = fieldMultiply(p, state, inverse)
      states[index] = matrixVector(linear.matrices[index + p.inputSboxes], state, p)
    }
    var state = states[0]
    for index in 1..<states.count { fieldAddAssign(&state, states[index]) }
    fieldAddAssign(&state, linear.vectors[p.inputSboxes])
    if fieldZero(p, state) { return nil }
    let inverse = fieldInverse(p, state)
    for _ in 0..<p.exponents[p.inputSboxes] { state = fieldSquare(p, state) }
    state[0] ^= 1
    state = fieldMultiply(p, state, inverse)
    fieldAddAssign(&state, plaintext)
    return fieldBytes(p, state)
  }

  private static func sboxOutputs(
    _ p: Params, _ linear: Linear, _ plaintext: [UInt64], _ ciphertext: [UInt64]
  ) -> [[UInt64]] {
    var output = [[UInt64]](repeating: field(), count: p.inputSboxes + 1)
    for index in 0..<p.inputSboxes {
      var value = matrixVector(linear.matrices[index], plaintext, p)
      fieldAddAssign(&value, linear.vectors[index])
      let inverse = fieldInverse(p, value)
      for _ in 0..<p.exponents[index] { value = fieldSquare(p, value) }
      value[0] ^= 1
      output[index] = fieldMultiply(p, value, inverse)
    }
    output[p.inputSboxes] = fieldAdd(plaintext, ciphertext)
    return output
  }

  private static func tapeFromBytes(_ p: Params, _ bytes: [UInt8]) -> Tape {
    let tape = Tape(p)
    let size = p.fieldBytes
    var offset = 0
    tape.plaintext = fieldFromBytes(p, bytes, offset)
    offset += size
    for index in tape.y.indices {
      tape.y[index] = fieldFromBytes(p, bytes, offset)
      offset += size
    }
    for index in tape.a.indices {
      tape.a[index] = fieldFromBytes(p, bytes, offset)
      offset += size
    }
    tape.c = fieldFromBytes(p, bytes, offset)
    return tape
  }

  private static func aimMpc(
    _ p: Params, _ linear: Linear, _ tape: Tape, _ ciphertext: [UInt64], _ party: Int
  ) -> Check {
    let last = party == p.parties - 1
    var x = [[UInt64]](repeating: field(), count: p.inputSboxes + 1)
    var z = x
    var b = x
    for index in tape.y.indices { b[index] = tape.y[index] }
    b[p.inputSboxes] = tape.plaintext
    if last { fieldAddAssign(&b[p.inputSboxes], ciphertext) }
    for index in 0..<p.inputSboxes {
      x[index] = matrixVector(linear.matrices[index], tape.plaintext, p)
      if last { fieldAddAssign(&x[index], linear.vectors[index]) }
    }
    for index in tape.y.indices {
      fieldAddAssign(
        &x[p.inputSboxes], matrixVector(linear.matrices[index + p.inputSboxes], tape.y[index], p))
    }
    if last { fieldAddAssign(&x[p.inputSboxes], linear.vectors[p.inputSboxes]) }
    for index in 0...p.inputSboxes {
      z[index] = fieldSquare(p, x[index])
      if p.exponents[index] > 1 {
        for _ in 1..<p.exponents[index] { z[index] = fieldSquare(p, z[index]) }
      }
      if last { z[index][0] ^= 1 }
    }
    return Check(x: x, z: z, a: tape.a, b: b, c: tape.c)
  }

  private static func commitAndExpandTape(
    _ p: Params, _ salt: [UInt8], _ repetition: Int, _ party: Int, _ seed: [UInt8]
  ) -> CommitTape {
    let hash = prefixedHash(p, 5)
    hash.update(salt)
    hash.update([UInt8(truncatingIfNeeded: repetition), UInt8(truncatingIfNeeded: party)])
    hash.update(seed)
    var commitment = [UInt8](repeating: 0, count: p.commitmentBytes)
    hash.squeeze(&commitment)
    var bytes = [UInt8](repeating: 0, count: p.tapeBytes)
    hash.squeeze(&bytes)
    return CommitTape(commitment: commitment, tape: tapeFromBytes(p, bytes))
  }

  private static func expandTree(_ p: Params, _ salt: [UInt8], _ repetition: Int, _ root: [UInt8])
    -> [[UInt8]]
  {
    var nodes = [[UInt8]](
      repeating: [UInt8](repeating: 0, count: p.fieldBytes), count: 2 * p.parties - 1)
    nodes[0] = root
    if p.parties > 1 {
      for node in 1..<p.parties {
        let hash = prefixedHash(p, 4)
        hash.update(salt)
        hash.update([UInt8(truncatingIfNeeded: repetition), UInt8(truncatingIfNeeded: node)])
        hash.update(nodes[node - 1])
        var children = [UInt8](repeating: 0, count: 2 * p.fieldBytes)
        hash.squeeze(&children)
        nodes[2 * node - 1] = Array(children.prefix(p.fieldBytes))
        nodes[2 * node] = Array(children.dropFirst(p.fieldBytes))
      }
    }
    return nodes
  }

  private static func revealPath(_ p: Params, _ nodes: [[UInt8]], _ covered: Int) -> [UInt8] {
    var output = [UInt8](repeating: 0, count: p.logParties * p.fieldBytes)
    var index = covered + p.parties
    for depth in 0..<p.logParties {
      let node = nodes[(index ^ 1) - 1]
      output.replaceSubrange((depth * p.fieldBytes)..<((depth + 1) * p.fieldBytes), with: node)
      index >>= 1
    }
    return output
  }

  private static func reconstructTree(
    _ p: Params, _ salt: [UInt8], _ path: [UInt8], _ repetition: Int, _ covered: Int
  ) -> [[UInt8]] {
    let size = p.fieldBytes
    var nodes = [[UInt8]](repeating: [UInt8](repeating: 0, count: size), count: 2 * p.parties - 2)
    if p.logParties > 1 {
      for depth in 1..<p.logParties {
        let sibling = ((covered + p.parties) >> (p.logParties - depth)) ^ 1
        nodes[sibling - 2] = Array(
          path[((p.logParties - depth) * size)..<((p.logParties - depth + 1) * size)])
        for index in (1 << depth)..<(2 << depth) {
          let hash = prefixedHash(p, 4)
          hash.update(salt)
          hash.update([UInt8(truncatingIfNeeded: repetition), UInt8(truncatingIfNeeded: index)])
          hash.update(nodes[index - 2])
          var children = [UInt8](repeating: 0, count: 2 * size)
          hash.squeeze(&children)
          nodes[2 * index - 2] = Array(children.prefix(size))
          nodes[2 * index - 1] = Array(children.dropFirst(size))
        }
      }
    }
    let sibling = (covered + p.parties) ^ 1
    nodes[sibling - 2] = Array(path.prefix(size))
    return nodes
  }

  private static func proofStart(_ p: Params, _ repetition: Int) -> Int {
    p.fieldBytes + 2 * p.commitmentBytes + repetition * p.proofBytes
  }

  private static func missingCommitmentOffset(_ p: Params) -> Int { p.logParties * p.fieldBytes }
  private static func deltaOffset(_ p: Params) -> Int {
    missingCommitmentOffset(p) + p.commitmentBytes
  }
  private static func missingAlphaOffset(_ p: Params) -> Int {
    deltaOffset(p) + (p.inputSboxes + 2) * p.fieldBytes
  }

  private static func updateFields(_ hash: Hash, _ p: Params, _ fields: [[UInt64]]) {
    for value in fields { hash.update(fieldBytes(p, value)) }
  }

  private static func messageDigest(
    _ p: Params, _ publicKey: [UInt8], _ prefix: [UInt8], _ message: [UInt8]
  ) -> [UInt8] {
    let hash = prefixedHash(p, p.messagePrefix)
    hash.update(publicKey)
    hash.update(prefix)
    hash.update(message)
    var digest = [UInt8](repeating: 0, count: p.commitmentBytes)
    hash.squeeze(&digest)
    return digest
  }

  private static func challengedIndices(_ p: Params, _ h2: [UInt8]) -> [Int] {
    let hash = Hash(p)
    hash.update(h2)
    var bytes = [UInt8](repeating: 0, count: p.repetitions)
    hash.squeeze(&bytes)
    return bytes.map { Int($0) & (p.parties - 1) }
  }

  private static func fieldsFromBytes(_ p: Params, _ input: [UInt8], _ count: Int) -> [[UInt64]] {
    (0..<count).map { fieldFromBytes(p, input, $0 * p.fieldBytes) }
  }

  private static func littleLong(_ input: [UInt8], _ offset: Int) -> UInt64 {
    var value: UInt64 = 0
    for index in 0..<8 { value |= UInt64(input[offset + index]) << UInt64(8 * index) }
    return value
  }

  private static func putLittleLong(_ output: inout [UInt8], _ offset: Int, _ value: UInt64) {
    for index in 0..<8 {
      output[offset + index] = UInt8(truncatingIfNeeded: value >> UInt64(8 * index))
    }
  }
}
