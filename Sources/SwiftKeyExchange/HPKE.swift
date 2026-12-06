import CryptoKit
import Foundation
import KeyExchangeGo

/// Hybrid public key encryption (HPKE, RFC 9180) in its base mode, with the
/// same ciphersuites as CryptoKit's `HPKE`, on every macOS from 12.
///
/// CryptoKit provides HPKE from macOS 14, and its post-quantum suite, X-Wing,
/// from macOS 26. Where this macOS provides the suite, `KXHPKE` uses
/// CryptoKit. Below that, it uses the Go standard library's `crypto/hpke`,
/// which the package contains. The two produce the same messages, so either
/// side may run on any version.
///
/// The pre-shared-key and authenticated modes are not offered, because the
/// Go standard library has only the base mode. CryptoKit's `HPKE` offers
/// them from macOS 14, for the classical suites only.
public enum KXHPKE {
    /// A key encapsulation mechanism, with its RFC 9180 identifier.
    public enum KEM: UInt16, CaseIterable, Hashable, Sendable {
        case P256_HKDF_SHA256 = 0x0010
        case P384_HKDF_SHA384 = 0x0011
        case P521_HKDF_SHA512 = 0x0012
        case Curve25519_HKDF_SHA256 = 0x0020
        /// X-Wing, the hybrid of ML-KEM-768 and X25519. It is the only KEM
        /// here that resists a quantum computer.
        case XWingMLKEM768X25519 = 0x647a

        /// Whether the KEM resists a quantum computer.
        public var isPostQuantum: Bool { self == .XWingMLKEM768X25519 }
    }

    /// A key derivation function, with its RFC 9180 identifier.
    public enum KDF: UInt16, CaseIterable, Hashable, Sendable {
        case HKDF_SHA256 = 0x0001
        case HKDF_SHA384 = 0x0002
        case HKDF_SHA512 = 0x0003
    }

    /// An authenticated cipher, with its RFC 9180 identifier.
    public enum AEAD: UInt16, CaseIterable, Hashable, Sendable {
        case AES_GCM_128 = 0x0001
        case AES_GCM_256 = 0x0002
        case chaChaPoly = 0x0003
        /// No cipher. A session can then only export secrets.
        case exportOnly = 0xffff
    }

    /// One combination of a KEM, a KDF and an AEAD.
    public struct Ciphersuite: Hashable, Sendable {
        public let kem: KEM
        public let kdf: KDF
        public let aead: AEAD

        public init(kem: KEM, kdf: KDF, aead: AEAD) {
            self.kem = kem
            self.kdf = kdf
            self.aead = aead
        }

        /// The post-quantum suite. It is the default for new code.
        public static let XWingMLKEM768X25519_SHA256_AES_GCM_256 = Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .AES_GCM_256)
        public static let P256_SHA256_AES_GCM_256 = Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256)
        public static let P384_SHA384_AES_GCM_256 = Ciphersuite(kem: .P384_HKDF_SHA384, kdf: .HKDF_SHA384, aead: .AES_GCM_256)
        public static let P521_SHA512_AES_GCM_256 = Ciphersuite(kem: .P521_HKDF_SHA512, kdf: .HKDF_SHA512, aead: .AES_GCM_256)
        public static let Curve25519_SHA256_ChachaPoly = Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)
    }

    /// The errors that `KXHPKE` throws itself. Errors from CryptoKit and from
    /// the Go library are passed on unchanged.
    public enum Errors: Error, Equatable {
        /// The key belongs to a KEM other than the ciphersuite's.
        case inconsistentCiphersuiteAndKey
    }

    /// A public key, in the serialization of RFC 9180.
    ///
    /// For X-Wing this is CryptoKit's `rawRepresentation` (1216 bytes), for
    /// the NIST curves its `x963Representation`, and for X25519 its
    /// `rawRepresentation`.
    public struct PublicKey: Hashable, Sendable {
        public let kem: KEM
        public let rawRepresentation: Data

        /// Reads a public key. The key is checked when it is first used.
        public init(kem: KEM, rawRepresentation: Data) {
            self.kem = kem
            self.rawRepresentation = rawRepresentation
        }

        public init(_ key: P256.KeyAgreement.PublicKey) { self.init(kem: .P256_HKDF_SHA256, rawRepresentation: key.x963Representation) }
        public init(_ key: P384.KeyAgreement.PublicKey) { self.init(kem: .P384_HKDF_SHA384, rawRepresentation: key.x963Representation) }
        public init(_ key: P521.KeyAgreement.PublicKey) { self.init(kem: .P521_HKDF_SHA512, rawRepresentation: key.x963Representation) }
        public init(_ key: Curve25519.KeyAgreement.PublicKey) { self.init(kem: .Curve25519_HKDF_SHA256, rawRepresentation: key.rawRepresentation) }
    }

    /// A private key, in the serialization of RFC 9180, with its public key.
    ///
    /// For X-Wing this is CryptoKit's `seedRepresentation` (32 bytes), and
    /// for the classical KEMs CryptoKit's `rawRepresentation`.
    public struct PrivateKey: Sendable {
        public let kem: KEM
        public let rawRepresentation: Data
        public let publicKey: PublicKey

        /// Makes a new key pair.
        public static func generate(kem: KEM, implementation: KXImplementation = .automatic) throws -> PrivateKey {
            if implementation == .automatic {
                switch kem {
                case .P256_HKDF_SHA256: return PrivateKey(P256.KeyAgreement.PrivateKey())
                case .P384_HKDF_SHA384: return PrivateKey(P384.KeyAgreement.PrivateKey())
                case .P521_HKDF_SHA512: return PrivateKey(P521.KeyAgreement.PrivateKey())
                case .Curve25519_HKDF_SHA256: return PrivateKey(Curve25519.KeyAgreement.PrivateKey())
                case .XWingMLKEM768X25519:
                    if #available(macOS 26, *) {
                        let k = try XWingMLKEM768X25519.PrivateKey.generate()
                        return PrivateKey(kem: kem, raw: k.seedRepresentation, publicKey: k.publicKey.rawRepresentation)
                    }
                }
            }
            let out = try goCall([], outputs: 2) { _, o, e in
                KXHPKEGenerateKey(kem.rawValue, o[0].0, o[0].1, o[1].0, o[1].1, e)
            }
            return PrivateKey(kem: kem, raw: out[0], publicKey: out[1])
        }

        /// Reads a private key and derives its public key.
        public init(kem: KEM, rawRepresentation: Data, implementation: KXImplementation = .automatic) throws {
            var pub: Data?
            if implementation == .automatic {
                switch kem {
                case .P256_HKDF_SHA256: pub = try P256.KeyAgreement.PrivateKey(rawRepresentation: rawRepresentation).publicKey.x963Representation
                case .P384_HKDF_SHA384: pub = try P384.KeyAgreement.PrivateKey(rawRepresentation: rawRepresentation).publicKey.x963Representation
                case .P521_HKDF_SHA512: pub = try P521.KeyAgreement.PrivateKey(rawRepresentation: rawRepresentation).publicKey.x963Representation
                case .Curve25519_HKDF_SHA256: pub = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: rawRepresentation).publicKey.rawRepresentation
                case .XWingMLKEM768X25519:
                    if #available(macOS 26, *) {
                        pub = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: rawRepresentation, publicKey: nil).publicKey.rawRepresentation
                    }
                }
            }
            if pub == nil {
                pub = try goCall([rawRepresentation], outputs: 1) { i, o, e in
                    KXHPKEPublicKey(kem.rawValue, i[0].0, i[0].1, o[0].0, o[0].1, e)
                }[0]
            }
            self.init(kem: kem, raw: rawRepresentation, publicKey: pub!)
        }

        public init(_ key: P256.KeyAgreement.PrivateKey) { self.init(kem: .P256_HKDF_SHA256, raw: key.rawRepresentation, publicKey: key.publicKey.x963Representation) }
        public init(_ key: P384.KeyAgreement.PrivateKey) { self.init(kem: .P384_HKDF_SHA384, raw: key.rawRepresentation, publicKey: key.publicKey.x963Representation) }
        public init(_ key: P521.KeyAgreement.PrivateKey) { self.init(kem: .P521_HKDF_SHA512, raw: key.rawRepresentation, publicKey: key.publicKey.x963Representation) }
        public init(_ key: Curve25519.KeyAgreement.PrivateKey) { self.init(kem: .Curve25519_HKDF_SHA256, raw: key.rawRepresentation, publicKey: key.publicKey.rawRepresentation) }

        private init(kem: KEM, raw: Data, publicKey: Data) {
            self.kem = kem
            self.rawRepresentation = raw
            self.publicKey = PublicKey(kem: kem, rawRepresentation: publicKey)
        }
    }

    /// Whether CryptoKit on this macOS provides the KEM in HPKE.
    static func useCryptoKit(_ kem: KEM, _ implementation: KXImplementation) -> Bool {
        guard implementation == .automatic else { return false }
        if kem == .XWingMLKEM768X25519 {
            if #available(macOS 26, *) { return true }
            return false
        }
        if #available(macOS 14, *) { return true }
        return false
    }

    /// A session that encrypts messages to one recipient. Messages must be
    /// opened in the order in which they were sealed. A session is safe to
    /// use from several threads, which it serializes.
    public final class Sender {
        /// The encapsulated key, which the recipient needs to open the
        /// session.
        public let encapsulatedKey: Data
        private var cryptoKit: Any?
        private let goSession: GoHandle?
        private let lock = NSLock()

        public init(recipientKey: PublicKey, ciphersuite: Ciphersuite, info: Data, implementation: KXImplementation = .automatic) throws {
            guard recipientKey.kem == ciphersuite.kem else { throw Errors.inconsistentCiphersuiteAndKey }
            if #available(macOS 14, *), KXHPKE.useCryptoKit(ciphersuite.kem, implementation) {
                let s = try ckSender(recipientKey, ciphersuite.cryptoKit, info)
                encapsulatedKey = s.encapsulatedKey
                cryptoKit = s
                goSession = nil
                return
            }
            var handle: UInt = 0
            let out = try goCall([recipientKey.rawRepresentation, info], outputs: 1) { i, o, e in
                KXHPKESenderNew(ciphersuite.kem.rawValue, ciphersuite.kdf.rawValue, ciphersuite.aead.rawValue,
                                i[0].0, i[0].1, i[1].0, i[1].1, o[0].0, o[0].1, &handle, e)
            }
            encapsulatedKey = out[0]
            goSession = GoHandle(handle)
        }

        /// Encrypts the next message, and authenticates `aad` with it.
        public func seal<M: DataProtocol, AD: DataProtocol>(_ message: M, authenticating aad: AD) throws -> Data {
            lock.lock()
            defer { lock.unlock() }
            if #available(macOS 14, *), var s = cryptoKit as? HPKE.Sender {
                defer { cryptoKit = s }
                return try s.seal(message, authenticating: aad)
            }
            return try goCall([Data(message), Data(aad)], outputs: 1) { i, o, e in
                KXHPKESenderSeal(goSession!.value, i[1].0, i[1].1, i[0].0, i[0].1, o[0].0, o[0].1, e)
            }[0]
        }

        /// Encrypts the next message.
        public func seal<M: DataProtocol>(_ message: M) throws -> Data {
            try seal(message, authenticating: Data())
        }

        /// Derives a secret from the session, which the recipient can derive
        /// too.
        public func exportSecret<C: DataProtocol>(context: C, outputByteCount: Int) throws -> SymmetricKey {
            lock.lock()
            defer { lock.unlock() }
            if #available(macOS 14, *), let s = cryptoKit as? HPKE.Sender {
                return try s.exportSecret(context: context, outputByteCount: outputByteCount)
            }
            return SymmetricKey(data: try goCall([Data(context)], outputs: 1) { i, o, e in
                KXHPKESenderExport(goSession!.value, i[0].0, i[0].1, outputByteCount, o[0].0, o[0].1, e)
            }[0])
        }
    }

    /// A session that opens the messages of one sender, in the order in which
    /// they were sealed. A session is safe to use from several threads,
    /// which it serializes.
    public final class Recipient {
        private var cryptoKit: Any?
        private let goSession: GoHandle?
        private let lock = NSLock()

        public init(privateKey: PrivateKey, ciphersuite: Ciphersuite, info: Data, encapsulatedKey: Data, implementation: KXImplementation = .automatic) throws {
            guard privateKey.kem == ciphersuite.kem else { throw Errors.inconsistentCiphersuiteAndKey }
            if #available(macOS 14, *), KXHPKE.useCryptoKit(ciphersuite.kem, implementation) {
                cryptoKit = try ckRecipient(privateKey, ciphersuite.cryptoKit, info, encapsulatedKey)
                goSession = nil
                return
            }
            var handle: UInt = 0
            _ = try goCall([encapsulatedKey, privateKey.rawRepresentation, info], outputs: 0) { i, _, e in
                KXHPKERecipientNew(ciphersuite.kem.rawValue, ciphersuite.kdf.rawValue, ciphersuite.aead.rawValue,
                                   i[0].0, i[0].1, i[1].0, i[1].1, i[2].0, i[2].1, &handle, e)
            }
            goSession = GoHandle(handle)
        }

        /// Decrypts the next message, and checks `aad` with it.
        public func open<C: DataProtocol, AD: DataProtocol>(_ ciphertext: C, authenticating aad: AD) throws -> Data {
            lock.lock()
            defer { lock.unlock() }
            if #available(macOS 14, *), var r = cryptoKit as? HPKE.Recipient {
                defer { cryptoKit = r }
                return try r.open(ciphertext, authenticating: aad)
            }
            return try goCall([Data(ciphertext), Data(aad)], outputs: 1) { i, o, e in
                KXHPKERecipientOpen(goSession!.value, i[1].0, i[1].1, i[0].0, i[0].1, o[0].0, o[0].1, e)
            }[0]
        }

        /// Decrypts the next message.
        public func open<C: DataProtocol>(_ ciphertext: C) throws -> Data {
            try open(ciphertext, authenticating: Data())
        }

        /// Derives the secret that the sender derives with the same context.
        public func exportSecret<C: DataProtocol>(context: C, outputByteCount: Int) throws -> SymmetricKey {
            lock.lock()
            defer { lock.unlock() }
            if #available(macOS 14, *), let r = cryptoKit as? HPKE.Recipient {
                return try r.exportSecret(context: context, outputByteCount: outputByteCount)
            }
            return SymmetricKey(data: try goCall([Data(context)], outputs: 1) { i, o, e in
                KXHPKERecipientExport(goSession!.value, i[0].0, i[0].1, outputByteCount, o[0].0, o[0].1, e)
            }[0])
        }
    }
}

// The mapping to CryptoKit's own types, used where this macOS provides them.

@available(macOS 14, *)
extension KXHPKE.Ciphersuite {
    var cryptoKit: HPKE.Ciphersuite {
        let k: HPKE.KEM
        switch kem {
        case .P256_HKDF_SHA256: k = .P256_HKDF_SHA256
        case .P384_HKDF_SHA384: k = .P384_HKDF_SHA384
        case .P521_HKDF_SHA512: k = .P521_HKDF_SHA512
        case .Curve25519_HKDF_SHA256: k = .Curve25519_HKDF_SHA256
        case .XWingMLKEM768X25519:
            guard #available(macOS 26, *) else { preconditionFailure("X-Wing is used through CryptoKit only on macOS 26 or later.") }
            k = .XWingMLKEM768X25519
        }
        let d: HPKE.KDF = kdf == .HKDF_SHA256 ? .HKDF_SHA256 : kdf == .HKDF_SHA384 ? .HKDF_SHA384 : .HKDF_SHA512
        let a: HPKE.AEAD
        switch aead {
        case .AES_GCM_128: a = .AES_GCM_128
        case .AES_GCM_256: a = .AES_GCM_256
        case .chaChaPoly: a = .chaChaPoly
        case .exportOnly: a = .exportOnly
        }
        return HPKE.Ciphersuite(kem: k, kdf: d, aead: a)
    }
}

@available(macOS 14, *)
private func ckSender(_ key: KXHPKE.PublicKey, _ cs: HPKE.Ciphersuite, _ info: Data) throws -> HPKE.Sender {
    let raw = key.rawRepresentation
    switch key.kem {
    case .P256_HKDF_SHA256: return try HPKE.Sender(recipientKey: P256.KeyAgreement.PublicKey(x963Representation: raw), ciphersuite: cs, info: info)
    case .P384_HKDF_SHA384: return try HPKE.Sender(recipientKey: P384.KeyAgreement.PublicKey(x963Representation: raw), ciphersuite: cs, info: info)
    case .P521_HKDF_SHA512: return try HPKE.Sender(recipientKey: P521.KeyAgreement.PublicKey(x963Representation: raw), ciphersuite: cs, info: info)
    case .Curve25519_HKDF_SHA256: return try HPKE.Sender(recipientKey: Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw), ciphersuite: cs, info: info)
    case .XWingMLKEM768X25519:
        guard #available(macOS 26, *) else { preconditionFailure("X-Wing is used through CryptoKit only on macOS 26 or later.") }
        return try HPKE.Sender(recipientKey: XWingMLKEM768X25519.PublicKey(rawRepresentation: raw), ciphersuite: cs, info: info)
    }
}

@available(macOS 14, *)
private func ckRecipient(_ key: KXHPKE.PrivateKey, _ cs: HPKE.Ciphersuite, _ info: Data, _ enc: Data) throws -> HPKE.Recipient {
    let raw = key.rawRepresentation
    switch key.kem {
    case .P256_HKDF_SHA256: return try HPKE.Recipient(privateKey: P256.KeyAgreement.PrivateKey(rawRepresentation: raw), ciphersuite: cs, info: info, encapsulatedKey: enc)
    case .P384_HKDF_SHA384: return try HPKE.Recipient(privateKey: P384.KeyAgreement.PrivateKey(rawRepresentation: raw), ciphersuite: cs, info: info, encapsulatedKey: enc)
    case .P521_HKDF_SHA512: return try HPKE.Recipient(privateKey: P521.KeyAgreement.PrivateKey(rawRepresentation: raw), ciphersuite: cs, info: info, encapsulatedKey: enc)
    case .Curve25519_HKDF_SHA256: return try HPKE.Recipient(privateKey: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw), ciphersuite: cs, info: info, encapsulatedKey: enc)
    case .XWingMLKEM768X25519:
        guard #available(macOS 26, *) else { preconditionFailure("X-Wing is used through CryptoKit only on macOS 26 or later.") }
        return try HPKE.Recipient(privateKey: XWingMLKEM768X25519.PrivateKey(seedRepresentation: raw, publicKey: nil), ciphersuite: cs, info: info, encapsulatedKey: enc)
    }
}
