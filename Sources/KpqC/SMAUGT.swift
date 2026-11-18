private func makeSmaugT(id: String, algorithm: Int, sizes: KemSizes) -> KeyEncapsulationAlgorithm {
  KeyEncapsulationAlgorithm(
    id: id,
    sizes: sizes,
    keyPair: {
      let value = try SmaugTCore.keyPair(algorithm: algorithm)
      return (value.publicKey, value.secretKey)
    },
    encapsulate: { publicKey in
      let value = try SmaugTCore.encapsulate(algorithm: algorithm, publicKey: publicKey)
      return (value.ciphertext, value.sharedSecret)
    },
    decapsulate: { ciphertext, secretKey in
      try SmaugTCore.decapsulate(
        algorithm: algorithm, ciphertext: ciphertext, secretKey: secretKey
      )
    }
  )
}

/// The SMAUG-T128 KEM parameter set.
public let smaugt128 = makeSmaugT(
  id: "SMAUG-T128",
  algorithm: 12,
  sizes: KemSizes(publicKey: 672, secretKey: 832, ciphertext: 672, sharedSecret: 32),
)

/// The SMAUG-T192 KEM parameter set.
public let smaugt192 = makeSmaugT(
  id: "SMAUG-T192",
  algorithm: 13,
  sizes: KemSizes(publicKey: 1_088, secretKey: 1_312, ciphertext: 992, sharedSecret: 32),
)

/// The SMAUG-T256 KEM parameter set.
public let smaugt256 = makeSmaugT(
  id: "SMAUG-T256",
  algorithm: 14,
  sizes: KemSizes(publicKey: 1_440, secretKey: 1_728, ciphertext: 1_376, sharedSecret: 32),
)

/// The TiMER KEM parameter set.
public let timer = makeSmaugT(
  id: "TiMER",
  algorithm: 15,
  sizes: KemSizes(publicKey: 672, secretKey: 832, ciphertext: 608, sharedSecret: 32),
)
