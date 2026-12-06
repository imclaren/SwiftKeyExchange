import CryptoKit
import Foundation
import KeyExchangeGo

/// A digest length of SHA-3 (FIPS 202).
public protocol KXSHA3Variant {
    /// 256, 384 or 512.
    static var bits: Int32 { get }
}

public enum KXSHA3Variant256: KXSHA3Variant { public static let bits: Int32 = 256 }
public enum KXSHA3Variant384: KXSHA3Variant { public static let bits: Int32 = 384 }
public enum KXSHA3Variant512: KXSHA3Variant { public static let bits: Int32 = 512 }

public typealias KXSHA3_256 = KXSHA3<KXSHA3Variant256>
public typealias KXSHA3_384 = KXSHA3<KXSHA3Variant384>
public typealias KXSHA3_512 = KXSHA3<KXSHA3Variant512>

/// A SHA-3 hash, which is used as CryptoKit's `SHA3_256` and its siblings
/// are.
///
/// CryptoKit provides SHA-3 from macOS 26. Where this macOS provides it, the
/// hash uses CryptoKit, and below that the Go standard library's
/// `crypto/sha3`. A hash is a value: a copy continues independently of the
/// original.
public struct KXSHA3<V: KXSHA3Variant> {
    private var cryptoKit: Any?
    /// The Go hash's state, as crypto/sha3 marshals it.
    private var goState = Data()

    /// Starts a hash.
    public init(implementation: KXImplementation = .automatic) {
        if implementation == .automatic, #available(macOS 26, *) {
            switch V.bits {
            case 256: cryptoKit = SHA3_256()
            case 384: cryptoKit = SHA3_384()
            default: cryptoKit = SHA3_512()
            }
        }
    }

    /// Adds data to the hash.
    public mutating func update<D: DataProtocol>(data: D) {
        if #available(macOS 26, *), cryptoKit != nil {
            switch cryptoKit {
            case var h as SHA3_256: h.update(data: data); cryptoKit = h
            case var h as SHA3_384: h.update(data: data); cryptoKit = h
            case var h as SHA3_512: h.update(data: data); cryptoKit = h
            default: break
            }
            return
        }
        goState = Self.goRun { [goState] in
            try goCall([goState, Data(data)], outputs: 1) { i, o, e in
                KXSHA3Update(V.bits, i[0].0, i[0].1, i[1].0, i[1].1, o[0].0, o[0].1, e)
            }[0]
        }
    }

    /// Returns the digest of the data added so far.
    public func finalize() -> Data {
        if #available(macOS 26, *), cryptoKit != nil {
            switch cryptoKit {
            case let h as SHA3_256: return Data(h.finalize())
            case let h as SHA3_384: return Data(h.finalize())
            case let h as SHA3_512: return Data(h.finalize())
            default: break
            }
        }
        return Self.goRun { [goState] in
            try goCall([goState], outputs: 1) { i, o, e in
                KXSHA3Finalize(V.bits, i[0].0, i[0].1, o[0].0, o[0].1, e)
            }[0]
        }
    }

    /// Returns the digest of `data`.
    public static func hash<D: DataProtocol>(data: D, implementation: KXImplementation = .automatic) -> Data {
        var h = Self(implementation: implementation)
        h.update(data: data)
        return h.finalize()
    }

    /// The Go library fails only for a digest length or a state that this
    /// type never passes, so a failure is a fault in the package.
    private static func goRun(_ body: () throws -> Data) -> Data {
        do {
            return try body()
        } catch {
            preconditionFailure("SwiftKeyExchange: crypto/sha3 failed: \(error)")
        }
    }
}
