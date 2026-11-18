/// The NTRU+768 KEM parameter set.
public let ntruplus768 = KeyEncapsulationAlgorithm(
  id: "NTRU+768",
  sizes: KemSizes(publicKey: 1_152, secretKey: 2_336, ciphertext: 1_152, sharedSecret: 32),
  keyPair: {
    let value = try NtruPlusCore.keyPair(algorithm: 9)
    return (value.publicKey, value.secretKey)
  },
  encapsulate: { publicKey in
    let value = try NtruPlusCore.encapsulate(algorithm: 9, publicKey: publicKey)
    return (value.ciphertext, value.sharedSecret)
  },
  decapsulate: { ciphertext, secretKey in
    try NtruPlusCore.decapsulate(algorithm: 9, ciphertext: ciphertext, secretKey: secretKey)
  }
)

/// The NTRU+864 KEM parameter set.
public let ntruplus864 = KeyEncapsulationAlgorithm(
  id: "NTRU+864",
  sizes: KemSizes(publicKey: 1_296, secretKey: 2_624, ciphertext: 1_296, sharedSecret: 32),
  keyPair: {
    let value = try NtruPlusCore.keyPair(algorithm: 10)
    return (value.publicKey, value.secretKey)
  },
  encapsulate: { publicKey in
    let value = try NtruPlusCore.encapsulate(algorithm: 10, publicKey: publicKey)
    return (value.ciphertext, value.sharedSecret)
  },
  decapsulate: { ciphertext, secretKey in
    try NtruPlusCore.decapsulate(algorithm: 10, ciphertext: ciphertext, secretKey: secretKey)
  }
)

/// The NTRU+1152 KEM parameter set.
public let ntruplus1152 = KeyEncapsulationAlgorithm(
  id: "NTRU+1152",
  sizes: KemSizes(publicKey: 1_728, secretKey: 3_488, ciphertext: 1_728, sharedSecret: 32),
  keyPair: {
    let value = try NtruPlusCore.keyPair(algorithm: 11)
    return (value.publicKey, value.secretKey)
  },
  encapsulate: { publicKey in
    let value = try NtruPlusCore.encapsulate(algorithm: 11, publicKey: publicKey)
    return (value.ciphertext, value.sharedSecret)
  },
  decapsulate: { ciphertext, secretKey in
    try NtruPlusCore.decapsulate(algorithm: 11, ciphertext: ciphertext, secretKey: secretKey)
  }
)
