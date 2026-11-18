struct HaetaeParams {
  static let n = 256
  static let q = 64_513
  static let doubleQ = 129_026
  static let seedBytes = 32
  static let crhBytes = 64
  static let fixedScale = 8_192

  let mode: Int
  let k: Int
  let l: Int
  var m: Int { l - 1 }
  let tau: Int
  let b0Squared: Int
  let b1Squared: Int
  let b2Squared: Int
  let gamma: Double
  let baseEncodedHighZ1: Int
  let baseEncodedHint: Int
  let alphaHint: Int
  var logAlphaHint: Int { alphaHint == 256 ? 8 : 9 }
  let polyQBytes: Int
  let poly2EtaBytes: Int
  let publicKeyBytes: Int
  let secretKeyBytes: Int
  let signatureBytes: Int

  private static func define(
    mode: Int, k: Int, l: Int, tau: Int,
    b0: Double, b1: Double, b2: Double, gamma: Double,
    baseHigh: Int, baseHint: Int, alpha: Int,
    polyQ: Int, polyEta: Int, signature: Int
  ) -> Self {
    let publicKey = seedBytes + k * polyQ
    let secretKey = publicKey + (l - 1) * 64 + k * polyEta + seedBytes
    return Self(
      mode: mode, k: k, l: l, tau: tau,
      b0Squared: Int(b0 * b0), b1Squared: Int(b1 * b1), b2Squared: Int(b2 * b2),
      gamma: gamma, baseEncodedHighZ1: baseHigh, baseEncodedHint: baseHint,
      alphaHint: alpha, polyQBytes: polyQ, poly2EtaBytes: polyEta,
      publicKeyBytes: publicKey, secretKeyBytes: secretKey, signatureBytes: signature
    )
  }

  static let mode2 = define(
    mode: 2, k: 2, l: 4, tau: 58,
    b0: 9_846.02, b1: 9_838.98, b2: 12_777.52, gamma: 48.858,
    baseHigh: 132, baseHint: 7, alpha: 512,
    polyQ: 480, polyEta: 96, signature: 1_474
  )
  static let mode3 = define(
    mode: 3, k: 3, l: 6, tau: 80,
    b0: 18_314.98, b1: 18_307.70, b2: 21_906.65, gamma: 57.707,
    baseHigh: 376, baseHint: 127, alpha: 512,
    polyQ: 480, polyEta: 96, signature: 2_349
  )
  static let mode5 = define(
    mode: 5, k: 4, l: 7, tau: 128,
    b0: 22_343.66, b1: 22_334.95, b2: 24_441.49, gamma: 55.13,
    baseHigh: 501, baseHint: 358, alpha: 256,
    polyQ: 512, polyEta: 64, signature: 2_948
  )

  static func forAlgorithm(_ algorithm: Int) throws -> Self {
    switch algorithm {
    case 6: mode2
    case 7: mode3
    case 8: mode5
    default: throw KpqCError.coreFailure(operation: "algorithm selection", status: -1)
    }
  }
}
