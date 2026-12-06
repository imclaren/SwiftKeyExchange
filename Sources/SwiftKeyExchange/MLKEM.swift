import CryptoKit
import Foundation
import KeyExchangeGo

/// A parameter set of ML-KEM (FIPS 203).
public protocol KXMLKEMParameterSet {
    /// 768 or 1024.
    static var level: Int32 { get }
}

/// ML-KEM-768, the parameter set that X-Wing contains.
public enum KXMLKEM768: KXMLKEMParameterSet {
    public static let level: Int32 = 768
    public typealias PublicKey = KXMLKEMPublicKey<KXMLKEM768>
    public typealias PrivateKey = KXMLKEMPrivateKey<KXMLKEM768>
}

/// ML-KEM-1024.
public enum KXMLKEM1024: KXMLKEMParameterSet {
    public static let level: Int32 = 1024
    public typealias PublicKey = KXMLKEMPublicKey<KXMLKEM1024>
    public typealias PrivateKey = KXMLKEMPrivateKey<KXMLKEM1024>
}

/// A shared secret and the encapsulation that carries it to the holder of
/// the private key.
public struct KXKEMEncapsulationResult {
    public let sharedSecret: SymmetricKey
    public let encapsulated: Data
}

/// An ML-KEM public key (encapsulation key), with the same bytes as
/// CryptoKit's `rawRepresentation`.
///
/// CryptoKit provides ML-KEM from macOS 26. Where this macOS provides it,
/// the key uses CryptoKit, and below that the Go standard library's
/// `crypto/mlkem`. ML-KEM alone is post-quantum but has no classical part.
/// For encryption, prefer `KXHPKE` with X-Wing, which combines ML-KEM-768
/// with X25519.
public struct KXMLKEMPublicKey<P: KXMLKEMParameterSet>: Hashable, Sendable {
    public let rawRepresentation: Data

    /// Reads a public key. The key is checked when it is first used.
    public init(rawRepresentation: Data) {
        self.rawRepresentation = rawRepresentation
    }

    /// Makes a shared secret and its encapsulation for this key.
    public func encapsulate(implementation: KXImplementation = .automatic) throws -> KXKEMEncapsulationResult {
        if implementation == .automatic, #available(macOS 26, *) {
            let r = P.level == 768
                ? try MLKEM768.PublicKey(rawRepresentation: rawRepresentation).encapsulate()
                : try MLKEM1024.PublicKey(rawRepresentation: rawRepresentation).encapsulate()
            return KXKEMEncapsulationResult(sharedSecret: r.sharedSecret, encapsulated: r.encapsulated)
        }
        let out = try goCall([rawRepresentation], outputs: 2) { i, o, e in
            KXMLKEMEncapsulate(P.level, i[0].0, i[0].1, o[0].0, o[0].1, o[1].0, o[1].1, e)
        }
        return KXKEMEncapsulationResult(sharedSecret: SymmetricKey(data: out[0]), encapsulated: out[1])
    }
}

/// An ML-KEM private key (decapsulation key), held as its 64-byte seed, which
/// is CryptoKit's `seedRepresentation`.
public struct KXMLKEMPrivateKey<P: KXMLKEMParameterSet>: Sendable {
    public let seedRepresentation: Data
    public let publicKey: KXMLKEMPublicKey<P>

    /// Makes a new key pair.
    public static func generate(implementation: KXImplementation = .automatic) throws -> Self {
        if implementation == .automatic, #available(macOS 26, *) {
            if P.level == 768 {
                let k = try MLKEM768.PrivateKey.generate()
                return Self(seed: k.seedRepresentation, publicKey: k.publicKey.rawRepresentation)
            }
            let k = try MLKEM1024.PrivateKey.generate()
            return Self(seed: k.seedRepresentation, publicKey: k.publicKey.rawRepresentation)
        }
        let out = try goCall([], outputs: 2) { _, o, e in
            KXMLKEMGenerate(P.level, o[0].0, o[0].1, o[1].0, o[1].1, e)
        }
        return Self(seed: out[0], publicKey: out[1])
    }

    /// Reads a private key from its seed and derives its public key.
    public init(seedRepresentation: Data, implementation: KXImplementation = .automatic) throws {
        if implementation == .automatic, #available(macOS 26, *) {
            let pub = P.level == 768
                ? try MLKEM768.PrivateKey(seedRepresentation: seedRepresentation, publicKey: nil).publicKey.rawRepresentation
                : try MLKEM1024.PrivateKey(seedRepresentation: seedRepresentation, publicKey: nil).publicKey.rawRepresentation
            self.init(seed: seedRepresentation, publicKey: pub)
            return
        }
        let out = try goCall([seedRepresentation], outputs: 1) { i, o, e in
            // The C function shares its name with the Swift type above.
            KeyExchangeGo.KXMLKEMPublicKey(P.level, i[0].0, i[0].1, o[0].0, o[0].1, e)
        }
        self.init(seed: seedRepresentation, publicKey: out[0])
    }

    private init(seed: Data, publicKey: Data) {
        self.seedRepresentation = seed
        self.publicKey = KXMLKEMPublicKey(rawRepresentation: publicKey)
    }

    /// Recovers the shared secret from an encapsulation.
    public func decapsulate(_ encapsulated: Data, implementation: KXImplementation = .automatic) throws -> SymmetricKey {
        if implementation == .automatic, #available(macOS 26, *) {
            return P.level == 768
                ? try MLKEM768.PrivateKey(seedRepresentation: seedRepresentation, publicKey: nil).decapsulate(encapsulated)
                : try MLKEM1024.PrivateKey(seedRepresentation: seedRepresentation, publicKey: nil).decapsulate(encapsulated)
        }
        let out = try goCall([seedRepresentation, encapsulated], outputs: 1) { i, o, e in
            KXMLKEMDecapsulate(P.level, i[0].0, i[0].1, i[1].0, i[1].1, o[0].0, o[0].1, e)
        }
        return SymmetricKey(data: out[0])
    }
}
