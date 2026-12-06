import CryptoKit
import Foundation
import XCTest
@testable import SwiftKeyExchange

/// Each test does the same operation with CryptoKit and with the Go
/// standard library and checks that the two agree, in both directions. The
/// Go path is what macOS 12 runs. The tests need macOS 26 or later, so that
/// CryptoKit has every feature with which Go is compared.
@available(macOS 26, *)
final class CrossImplementationTests: XCTestCase {
    let both: [KXImplementation] = [.automatic, .go]

    func testHPKEEveryNamedSuiteBothWays() throws {
        let suites: [KXHPKE.Ciphersuite] = [
            .XWingMLKEM768X25519_SHA256_AES_GCM_256, .P256_SHA256_AES_GCM_256, .P384_SHA384_AES_GCM_256,
            .P521_SHA512_AES_GCM_256, .Curve25519_SHA256_ChachaPoly,
        ]
        for suite in suites {
            for keyMaker in both {
                let key = try KXHPKE.PrivateKey.generate(kem: suite.kem, implementation: keyMaker)
                for sending in both {
                    for receiving in both {
                        let info = Data("info".utf8)
                        let s = try KXHPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: info, implementation: sending)
                        let r = try KXHPKE.Recipient(privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: s.encapsulatedKey, implementation: receiving)
                        for m in ["first", "", "third"] {
                            let ct = try s.seal(Data(m.utf8), authenticating: Data("aad".utf8))
                            XCTAssertEqual(try r.open(ct, authenticating: Data("aad".utf8)), Data(m.utf8), "\(suite) \(sending) to \(receiving)")
                        }
                        let a = try s.exportSecret(context: Data("ctx".utf8), outputByteCount: 32)
                        let b = try r.exportSecret(context: Data("ctx".utf8), outputByteCount: 32)
                        XCTAssertEqual(a, b, "\(suite) \(sending) to \(receiving)")
                    }
                }
            }
        }
    }

    func testHPKEEveryCombinationOfKDFAndAEAD() throws {
        for kem in KXHPKE.KEM.allCases {
            let key = try KXHPKE.PrivateKey.generate(kem: kem)
            for kdf in KXHPKE.KDF.allCases {
                for aead in KXHPKE.AEAD.allCases {
                    let suite = KXHPKE.Ciphersuite(kem: kem, kdf: kdf, aead: aead)
                    let s = try KXHPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: Data(), implementation: .go)
                    let r = try KXHPKE.Recipient(privateKey: key, ciphersuite: suite, info: Data(), encapsulatedKey: s.encapsulatedKey)
                    if aead == .exportOnly {
                        XCTAssertThrowsError(try s.seal(Data("x".utf8)))
                    } else {
                        XCTAssertEqual(try r.open(try s.seal(Data("x".utf8))), Data("x".utf8), "\(suite)")
                    }
                    XCTAssertEqual(try s.exportSecret(context: Data(), outputByteCount: 16), try r.exportSecret(context: Data(), outputByteCount: 16), "\(suite)")
                }
            }
        }
    }

    func testHPKEKeysAreInterchangeable() throws {
        for kem in KXHPKE.KEM.allCases {
            let ck = try KXHPKE.PrivateKey.generate(kem: kem)
            let viaGo = try KXHPKE.PrivateKey(kem: kem, rawRepresentation: ck.rawRepresentation, implementation: .go)
            XCTAssertEqual(viaGo.publicKey, ck.publicKey, "\(kem)")
            let goKey = try KXHPKE.PrivateKey.generate(kem: kem, implementation: .go)
            let viaCK = try KXHPKE.PrivateKey(kem: kem, rawRepresentation: goKey.rawRepresentation)
            XCTAssertEqual(viaCK.publicKey, goKey.publicKey, "\(kem)")
        }
        let xwing = try XWingMLKEM768X25519.PrivateKey.generate()
        let k = try KXHPKE.PrivateKey(kem: .XWingMLKEM768X25519, rawRepresentation: xwing.seedRepresentation, implementation: .go)
        XCTAssertEqual(k.publicKey.rawRepresentation, xwing.publicKey.rawRepresentation)
    }

    func testHPKERefusesChangesAndMismatches() throws {
        let key = try KXHPKE.PrivateKey.generate(kem: .XWingMLKEM768X25519)
        for impl in both {
            let s = try KXHPKE.Sender(recipientKey: key.publicKey, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: Data(), implementation: impl)
            let r = try KXHPKE.Recipient(privateKey: key, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: Data(), encapsulatedKey: s.encapsulatedKey, implementation: impl)
            var ct = try s.seal(Data("hello".utf8))
            ct[ct.startIndex] ^= 1
            XCTAssertThrowsError(try r.open(ct), "\(impl)")
        }
        XCTAssertThrowsError(try KXHPKE.Sender(recipientKey: key.publicKey, ciphersuite: .P256_SHA256_AES_GCM_256, info: Data())) {
            XCTAssertEqual($0 as? KXHPKE.Errors, .inconsistentCiphersuiteAndKey)
        }
        XCTAssertThrowsError(try KXHPKE.Sender(recipientKey: KXHPKE.PublicKey(kem: .XWingMLKEM768X25519, rawRepresentation: Data(count: 5)),
                                               ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: Data(), implementation: .go)) {
            XCTAssertTrue($0 is KXGoError)
        }
    }

    func testMLKEMBothWays() throws {
        try mlkemBothWays(KXMLKEM768.self)
        try mlkemBothWays(KXMLKEM1024.self)
    }

    private func mlkemBothWays<P: KXMLKEMParameterSet>(_: P.Type) throws {
        for keyMaker in both {
            let key = try KXMLKEMPrivateKey<P>.generate(implementation: keyMaker)
            for impl in both {
                XCTAssertEqual(try KXMLKEMPrivateKey<P>(seedRepresentation: key.seedRepresentation, implementation: impl).publicKey, key.publicKey)
            }
            for encapsulating in both {
                let r = try key.publicKey.encapsulate(implementation: encapsulating)
                for decapsulating in both {
                    XCTAssertEqual(try key.decapsulate(r.encapsulated, implementation: decapsulating), r.sharedSecret, "ML-KEM-\(P.level)")
                }
            }
        }
    }

    func testSHA3MatchesCryptoKit() throws {
        let inputs = [Data(), Data("abc".utf8), Data((0..<1000).map { UInt8($0 & 0xff) })]
        for input in inputs {
            XCTAssertEqual(KXSHA3_256.hash(data: input, implementation: .go), Data(SHA3_256.hash(data: input)))
            XCTAssertEqual(KXSHA3_384.hash(data: input, implementation: .go), Data(SHA3_384.hash(data: input)))
            XCTAssertEqual(KXSHA3_512.hash(data: input, implementation: .go), Data(SHA3_512.hash(data: input)))
            XCTAssertEqual(KXSHA3_256.hash(data: input), Data(SHA3_256.hash(data: input)))
        }
        // The FIPS 202 digest of "abc".
        XCTAssertEqual(KXSHA3_256.hash(data: Data("abc".utf8), implementation: .go).map { String(format: "%02x", $0) }.joined(),
                       "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    }

    func testSHA3CopiesAreIndependent() {
        for impl in both {
            var a = KXSHA3_256(implementation: impl)
            a.update(data: Data("ab".utf8))
            var b = a
            b.update(data: Data("x".utf8))
            a.update(data: Data("c".utf8))
            XCTAssertEqual(a.finalize(), Data(SHA3_256.hash(data: Data("abc".utf8))), "\(impl)")
            XCTAssertEqual(b.finalize(), Data(SHA3_256.hash(data: Data("abx".utf8))), "\(impl)")
        }
    }

    func testCompressedKeysMatchCryptoKit() throws {
        try compressed(P256.KeyAgreement.PrivateKey().publicKey)
        try compressed(P256.Signing.PrivateKey().publicKey)
        try compressed(P384.KeyAgreement.PrivateKey().publicKey)
        try compressed(P384.Signing.PrivateKey().publicKey)
        try compressed(P521.KeyAgreement.PrivateKey().publicKey)
        try compressed(P521.Signing.PrivateKey().publicKey)
        XCTAssertThrowsError(try P256.KeyAgreement.PublicKey(kxCompressedRepresentation: Data(count: 33), implementation: .go))
    }

    private func compressed<K: KXCompressiblePublicKey>(_ key: K) throws {
        let ck = try key.kxCompressedRepresentation()
        let go = try key.kxCompressedRepresentation(implementation: .go)
        XCTAssertEqual(ck, go, "\(K.self)")
        XCTAssertEqual(try K(kxCompressedRepresentation: ck, implementation: .go).x963Representation, key.x963Representation)
        XCTAssertEqual(try K(kxCompressedRepresentation: go).x963Representation, key.x963Representation)
    }
}
