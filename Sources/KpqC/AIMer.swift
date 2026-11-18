private func makeAimer(id: String, algorithm: Int, sizes: SignatureSizes) -> SignatureAlgorithm {
  SignatureAlgorithm(
    id: id,
    sizes: sizes,
    keyPair: {
      let value = try AimerCore.keyPair(algorithm: algorithm)
      return (value.publicKey, value.secretKey)
    },
    sign: { message, secretKey, context in
      try AimerCore.sign(
        algorithm: algorithm, message: message, secretKey: secretKey, context: context
      )
    },
    verify: { message, signature, publicKey, context in
      try AimerCore.verify(
        algorithm: algorithm, message: message, signature: signature,
        publicKey: publicKey, context: context
      )
    }
  )
}

/// The AIMer128f signature parameter set.
public let aimer128f = makeAimer(
  id: "aimer-128f",
  algorithm: 0,
  sizes: SignatureSizes(publicKey: 32, secretKey: 48, signature: 6_944),
)

/// The AIMer128s signature parameter set.
public let aimer128s = makeAimer(
  id: "aimer-128s",
  algorithm: 1,
  sizes: SignatureSizes(publicKey: 32, secretKey: 48, signature: 4_704),
)

/// The AIMer192f signature parameter set.
public let aimer192f = makeAimer(
  id: "aimer-192f",
  algorithm: 2,
  sizes: SignatureSizes(publicKey: 48, secretKey: 72, signature: 15_408),
)

/// The AIMer192s signature parameter set.
public let aimer192s = makeAimer(
  id: "aimer-192s",
  algorithm: 3,
  sizes: SignatureSizes(publicKey: 48, secretKey: 72, signature: 10_320),
)

/// The AIMer256f signature parameter set.
public let aimer256f = makeAimer(
  id: "aimer-256f",
  algorithm: 4,
  sizes: SignatureSizes(publicKey: 64, secretKey: 96, signature: 31_360),
)

/// The AIMer256s signature parameter set.
public let aimer256s = makeAimer(
  id: "aimer-256s",
  algorithm: 5,
  sizes: SignatureSizes(publicKey: 64, secretKey: 96, signature: 20_224),
)
