import CryptoKit
import Foundation
import KeyExchangeGo

/// A NIST-curve public key that has a compressed form (SEC 1, section
/// 2.3.3): one byte for the parity of y, followed by x.
///
/// CryptoKit provides `compressedRepresentation` and
/// `init(compressedRepresentation:)` from macOS 13. Where this macOS provides
/// them, the methods below use CryptoKit, and below that the Go standard
/// library's `crypto/elliptic`.
public protocol KXCompressiblePublicKey {
    init<Bytes: ContiguousBytes>(x963Representation: Bytes) throws
    var x963Representation: Data { get }
    /// 256, 384 or 521.
    static var kxCurveBits: Int32 { get }
}

extension P256.KeyAgreement.PublicKey: KXCompressiblePublicKey { public static var kxCurveBits: Int32 { 256 } }
extension P256.Signing.PublicKey: KXCompressiblePublicKey { public static var kxCurveBits: Int32 { 256 } }
extension P384.KeyAgreement.PublicKey: KXCompressiblePublicKey { public static var kxCurveBits: Int32 { 384 } }
extension P384.Signing.PublicKey: KXCompressiblePublicKey { public static var kxCurveBits: Int32 { 384 } }
extension P521.KeyAgreement.PublicKey: KXCompressiblePublicKey { public static var kxCurveBits: Int32 { 521 } }
extension P521.Signing.PublicKey: KXCompressiblePublicKey { public static var kxCurveBits: Int32 { 521 } }

extension KXCompressiblePublicKey {
    /// The key in its compressed form.
    public func kxCompressedRepresentation(implementation: KXImplementation = .automatic) throws -> Data {
        if implementation == .automatic, #available(macOS 13, *), let native = cryptoKitCompressed {
            return native
        }
        return try goCall([x963Representation], outputs: 1) { i, o, e in
            KXECCompress(Self.kxCurveBits, i[0].0, i[0].1, o[0].0, o[0].1, e)
        }[0]
    }

    /// Reads a key in its compressed form.
    public init(kxCompressedRepresentation compressed: Data, implementation: KXImplementation = .automatic) throws {
        if implementation == .automatic, #available(macOS 13, *), let native = try Self.cryptoKitDecompressed(compressed) {
            self = native
            return
        }
        let x963 = try goCall([compressed], outputs: 1) { i, o, e in
            KXECDecompress(Self.kxCurveBits, i[0].0, i[0].1, o[0].0, o[0].1, e)
        }[0]
        try self.init(x963Representation: x963)
    }

    @available(macOS 13, *)
    private var cryptoKitCompressed: Data? {
        switch self {
        case let k as P256.KeyAgreement.PublicKey: return k.compressedRepresentation
        case let k as P256.Signing.PublicKey: return k.compressedRepresentation
        case let k as P384.KeyAgreement.PublicKey: return k.compressedRepresentation
        case let k as P384.Signing.PublicKey: return k.compressedRepresentation
        case let k as P521.KeyAgreement.PublicKey: return k.compressedRepresentation
        case let k as P521.Signing.PublicKey: return k.compressedRepresentation
        default: return nil
        }
    }

    @available(macOS 13, *)
    private static func cryptoKitDecompressed(_ c: Data) throws -> Self? {
        switch Self.self {
        case is P256.KeyAgreement.PublicKey.Type: return try P256.KeyAgreement.PublicKey(compressedRepresentation: c) as? Self
        case is P256.Signing.PublicKey.Type: return try P256.Signing.PublicKey(compressedRepresentation: c) as? Self
        case is P384.KeyAgreement.PublicKey.Type: return try P384.KeyAgreement.PublicKey(compressedRepresentation: c) as? Self
        case is P384.Signing.PublicKey.Type: return try P384.Signing.PublicKey(compressedRepresentation: c) as? Self
        case is P521.KeyAgreement.PublicKey.Type: return try P521.KeyAgreement.PublicKey(compressedRepresentation: c) as? Self
        case is P521.Signing.PublicKey.Type: return try P521.Signing.PublicKey(compressedRepresentation: c) as? Self
        default: return nil
        }
    }
}
