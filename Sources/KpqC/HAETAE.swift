/// The HAETAE2 signature parameter set.
public let haetae2 = SignatureAlgorithm(
  id: "haetae-mode2",
  sizes: SignatureSizes(publicKey: 992, secretKey: 1_408, signature: 1_474),
  keyPair: {
    let value = try HaetaeCore.keyPair(algorithm: 6)
    return (value.publicKey, value.secretKey)
  },
  sign: { try HaetaeCore.sign(algorithm: 6, message: $0, secretKey: $1, context: $2) },
  verify: {
    try HaetaeCore.verify(algorithm: 6, signature: $1, message: $0, publicKey: $2, context: $3)
  }
)

/// The HAETAE3 signature parameter set.
public let haetae3 = SignatureAlgorithm(
  id: "haetae-mode3",
  sizes: SignatureSizes(publicKey: 1_472, secretKey: 2_112, signature: 2_349),
  keyPair: {
    let value = try HaetaeCore.keyPair(algorithm: 7)
    return (value.publicKey, value.secretKey)
  },
  sign: { try HaetaeCore.sign(algorithm: 7, message: $0, secretKey: $1, context: $2) },
  verify: {
    try HaetaeCore.verify(algorithm: 7, signature: $1, message: $0, publicKey: $2, context: $3)
  }
)

/// The HAETAE5 signature parameter set.
public let haetae5 = SignatureAlgorithm(
  id: "haetae-mode5",
  sizes: SignatureSizes(publicKey: 2_080, secretKey: 2_752, signature: 2_948),
  keyPair: {
    let value = try HaetaeCore.keyPair(algorithm: 8)
    return (value.publicKey, value.secretKey)
  },
  sign: { try HaetaeCore.sign(algorithm: 8, message: $0, secretKey: $1, context: $2) },
  verify: {
    try HaetaeCore.verify(algorithm: 8, signature: $1, message: $0, publicKey: $2, context: $3)
  }
)
