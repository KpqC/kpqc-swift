import Foundation

/// A generated public and secret key pair.
public final class KeyPair {
  /// Public key bytes suitable for distribution.
  public let publicKey: Data
  /// Secret key bytes. Call `dispose()` after use to overwrite this value on a best-effort basis.
  public private(set) var secretKey: Data

  internal init(publicKey: Data, secretKey: Data) {
    self.publicKey = publicKey
    self.secretKey = secretKey
  }
  deinit { dispose() }
  /// Overwrites the secret-key storage on a best-effort basis.
  public func dispose() { wipe(&secretKey) }
}

/// The result of a KEM operation.
public final class EncapsulatedSecret {
  /// Ciphertext to send to the holder of the secret key.
  public let ciphertext: Data
  /// Shared secret bytes. Call `dispose()` after use to overwrite this value on a best-effort basis.
  public private(set) var sharedSecret: Data

  internal init(ciphertext: Data, sharedSecret: Data) {
    self.ciphertext = ciphertext
    self.sharedSecret = sharedSecret
  }
  deinit { dispose() }
  /// Overwrites the shared-secret storage on a best-effort basis.
  public func dispose() { wipe(&sharedSecret) }
}

/// Byte sizes for a signature parameter set.
public struct SignatureSizes: Equatable, Sendable {
  public let publicKey: Int
  public let secretKey: Int
  public let signature: Int

  public init(publicKey: Int, secretKey: Int, signature: Int) {
    self.publicKey = publicKey
    self.secretKey = secretKey
    self.signature = signature
  }
}

/// Byte sizes for a KEM parameter set.
public struct KemSizes: Equatable, Sendable {
  public let publicKey: Int
  public let secretKey: Int
  public let ciphertext: Int
  public let sharedSecret: Int

  public init(publicKey: Int, secretKey: Int, ciphertext: Int, sharedSecret: Int) {
    self.publicKey = publicKey
    self.secretKey = secretKey
    self.ciphertext = ciphertext
    self.sharedSecret = sharedSecret
  }
}

internal typealias PortableKeyPair =
  @Sendable () throws -> (
    publicKey: [UInt8], secretKey: [UInt8]
  )
internal typealias PortableSign = @Sendable ([UInt8], [UInt8], [UInt8]) throws -> [UInt8]
internal typealias PortableVerify = @Sendable ([UInt8], [UInt8], [UInt8], [UInt8]) throws -> Bool
internal typealias PortableEncapsulate =
  @Sendable ([UInt8]) throws -> (
    ciphertext: [UInt8], sharedSecret: [UInt8]
  )
internal typealias PortableDecapsulate = @Sendable ([UInt8], [UInt8]) throws -> [UInt8]

/// A signature algorithm and parameter set.
public final class SignatureAlgorithm: CustomStringConvertible, Sendable {
  public let id: String
  public let sizes: SignatureSizes
  private let keyPair: PortableKeyPair
  private let signer: PortableSign
  private let verifier: PortableVerify

  internal init(
    id: String,
    sizes: SignatureSizes,
    keyPair: @escaping PortableKeyPair,
    sign: @escaping PortableSign,
    verify: @escaping PortableVerify
  ) {
    self.id = id
    self.sizes = sizes
    self.keyPair = keyPair
    signer = sign
    verifier = verify
  }

  /// Generates a new public and secret key pair using operating-system entropy.
  public func generateKeyPair() throws -> KeyPair {
    var value = try keyPair()
    defer { wipe(&value.secretKey) }
    guard value.publicKey.count == sizes.publicKey, value.secretKey.count == sizes.secretKey else {
      throw KpqCError.coreFailure(operation: "key generation", status: -1)
    }
    return KeyPair(publicKey: Data(value.publicKey), secretKey: Data(value.secretKey))
  }

  /// Creates a detached signature.
  public func sign(_ message: Data, secretKey: Data, context: Data = Data()) throws -> Data {
    try requireLength("secretKey", actual: secretKey.count, expected: sizes.secretKey)
    try requireContext(context)
    var secretBytes = [UInt8](secretKey)
    defer { wipe(&secretBytes) }
    let signature = try signer([UInt8](message), secretBytes, [UInt8](context))
    guard signature.count == sizes.signature else {
      throw KpqCError.invalidOutputLength(
        output: "signature", expected: sizes.signature, actual: signature.count)
    }
    return Data(signature)
  }

  /// Verifies a detached signature. Invalid signatures return `false`.
  public func verify(
    _ message: Data,
    signature: Data,
    publicKey: Data,
    context: Data = Data()
  ) throws -> Bool {
    try requireLength("publicKey", actual: publicKey.count, expected: sizes.publicKey)
    try requireContext(context)
    guard signature.count == sizes.signature else { return false }
    return try verifier([UInt8](message), [UInt8](signature), [UInt8](publicKey), [UInt8](context))
  }

  public var description: String { id }
}

/// A KEM algorithm and parameter set.
public final class KeyEncapsulationAlgorithm: CustomStringConvertible, Sendable {
  public let id: String
  public let sizes: KemSizes
  private let keyPair: PortableKeyPair
  private let encapsulator: PortableEncapsulate
  private let decapsulator: PortableDecapsulate

  internal init(
    id: String,
    sizes: KemSizes,
    keyPair: @escaping PortableKeyPair,
    encapsulate: @escaping PortableEncapsulate,
    decapsulate: @escaping PortableDecapsulate
  ) {
    self.id = id
    self.sizes = sizes
    self.keyPair = keyPair
    encapsulator = encapsulate
    decapsulator = decapsulate
  }

  /// Generates a new public and secret key pair using operating-system entropy.
  public func generateKeyPair() throws -> KeyPair {
    var value = try keyPair()
    defer { wipe(&value.secretKey) }
    guard value.publicKey.count == sizes.publicKey, value.secretKey.count == sizes.secretKey else {
      throw KpqCError.coreFailure(operation: "key generation", status: -1)
    }
    return KeyPair(publicKey: Data(value.publicKey), secretKey: Data(value.secretKey))
  }

  /// Encapsulates a fresh shared secret for a recipient public key.
  public func encapsulate(_ publicKey: Data) throws -> EncapsulatedSecret {
    try requireLength("publicKey", actual: publicKey.count, expected: sizes.publicKey)
    var value = try encapsulator([UInt8](publicKey))
    defer { wipe(&value.sharedSecret) }
    guard value.ciphertext.count == sizes.ciphertext, value.sharedSecret.count == sizes.sharedSecret
    else {
      throw KpqCError.coreFailure(operation: "encapsulation", status: -1)
    }
    return EncapsulatedSecret(
      ciphertext: Data(value.ciphertext), sharedSecret: Data(value.sharedSecret))
  }

  /// Recovers a shared secret from a ciphertext and recipient secret key.
  public func decapsulate(_ ciphertext: Data, secretKey: Data) throws -> Data {
    try requireLength("ciphertext", actual: ciphertext.count, expected: sizes.ciphertext)
    try requireLength("secretKey", actual: secretKey.count, expected: sizes.secretKey)
    var secretBytes = [UInt8](secretKey)
    defer { wipe(&secretBytes) }
    var sharedSecret = try decapsulator([UInt8](ciphertext), secretBytes)
    defer { wipe(&sharedSecret) }
    guard sharedSecret.count == sizes.sharedSecret else {
      throw KpqCError.invalidOutputLength(
        output: "sharedSecret", expected: sizes.sharedSecret, actual: sharedSecret.count)
    }
    return Data(sharedSecret)
  }

  public var description: String { id }
}

private func requireLength(_ input: String, actual: Int, expected: Int) throws {
  guard actual == expected else {
    throw KpqCError.invalidLength(input: input, expected: expected, actual: actual)
  }
}

private func requireContext(_ context: Data) throws {
  guard context.count <= 255 else { throw KpqCError.contextTooLong(actual: context.count) }
}

private func wipe(_ data: inout Data) {
  data.resetBytes(in: data.startIndex..<data.endIndex)
}

private func wipe(_ bytes: inout [UInt8]) {
  _ = bytes.withUnsafeMutableBytes { buffer in
    buffer.initializeMemory(as: UInt8.self, repeating: 0)
  }
}
