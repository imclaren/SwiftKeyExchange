import XCTest
import CryptoKit
@testable import SwiftKeyExchange

/// Tests that check answers which the tests of the Go library keyexchange also check.
final class CompatibilityTests: XCTestCase {

    let alicePrivateKey = "DDooYaf2wbGQ2V1MWj8jM+KxLxu6apnMYetwdHMY4vI="
    let alicePublicKey = "xql2dqP8MqbQSHgwMdTQSaSqUUtaPewDKzT/FR9xpG8="
    let bobPrivateKey = "gBeL2f79WIcTfW45zvMj7SZcJBOAE/sbUAb5ch7WA0Y="
    let bobPublicKey = "dXuLU5sg+svTjqnk6UvWidfJS4DeDBbs037A4fPhAiU="

    func store(_ hash: any HashFunction.Type, _ aead: KeyExchangeAEAD, privateKey: String, externalPublicKey: String) throws -> KeyExchangeStore {
        let s = try KeyExchangeStore(curve: .curve25519, using: hash, kdf: .hkdf, aead: aead, externalPublicKey: externalPublicKey)
        try s.resetPrivateKey(privateKey)
        return s
    }

    /// SHA-384 and SHA-512 derive a key of the cipher's size, and the results match the Go library.
    func testSHA384AndSHA512KnownAnswers() throws {
        let kdfNonce = Data("4780bf3061ebbaab7562d3ef".utf8)
        let aeadNonce = Data(base64Encoded: "hAqd8PI6RlEhVikF")!
        let plaintext = Data("exampleplaintext".utf8)
        let additionalData = Data("abc".utf8)
        let cases: [(any HashFunction.Type, String)] = [
            (SHA256.self, "hAqd8PI6RlEhVikFlLWMvnibSUxvhIKue/0opwrnrJduO/8Lt/xF52C+wIk="),
            (SHA384.self, "hAqd8PI6RlEhVikFOrazp9P2oOQOLBIUPvUVjQCb7YIxMskX1ymShAz0BOo="),
            (SHA512.self, "hAqd8PI6RlEhVikFqgW7Bu2ZtccZ7QQOZR3XGsy2WOcFnDNI6mz5FTZ1C4c="),
        ]
        for (hash, want) in cases {
            let alice = try store(hash, .aesgcm, privateKey: alicePrivateKey, externalPublicKey: bobPublicKey)
            let bob = try store(hash, .aesgcm, privateKey: bobPrivateKey, externalPublicKey: alicePublicKey)
            let v = try alice.encryptWithNonces(kdfNonce: kdfNonce, plaintext: plaintext, aeadNonce: aeadNonce, additionalData: additionalData)
            XCTAssertEqual(want, v.ciphertext)
            XCTAssertEqual(plaintext, try bob.decryptAEADStore(v))
        }
    }

    /// Every hash works with both ciphers.
    func testHashesWithEachCipher() throws {
        let plaintext = Data("exampleplaintext".utf8)
        for hash in [SHA256.self, SHA384.self, SHA512.self] as [any HashFunction.Type] {
            for aead in [KeyExchangeAEAD.aesgcm, .chachapoly] {
                let alice = try store(hash, aead, privateKey: alicePrivateKey, externalPublicKey: bobPublicKey)
                let bob = try store(hash, aead, privateKey: bobPrivateKey, externalPublicKey: alicePublicKey)
                let v = try alice.encrypt(plaintext: plaintext, additionalData: Data("abc".utf8))
                XCTAssertEqual(plaintext, try bob.decryptAEADStore(v))
            }
        }
    }

    /// A P-256 public key from Go (65 bytes, starting with 0x04) and one in CryptoKit's raw form (64 bytes) are both accepted, and the store still sends its own key in the raw form.
    func testP256GoAndCryptoKitPublicKeys() throws {
        let goAlicePrivateKey = "LEbSCHNxaOVO4EEAD9ElKI+8pRMedR4PKR1REbBJ9wM="
        let goAlicePublicKey = "BD2jyNrTorvWtZE8Wcxrg3vdewbk0Rxl2yRqclYdvUSXT1KDsvX7d2GoOlMjiyqNqfJCB9BcI8sRClMhgjMurB8="
        let goBobPrivateKey = "ZThVnmgGI/SbTxAVLsMqrPKAdLOKcX3Fl457PlKgOyo="
        let goBobPublicKey = "BP76+CUSl+tATnjzFxBUYoZWoGP+tcx5+JkmoyemUWqTrM3nvxXqFSRUlB0mlsPY+N81HfhGWSA+j9eMzUYYIv4="
        let secret = "DMnY8cq+TbSMA+jBavKNOSPT/YV/wFv7pvt+GvXpNQo="

        let rawBobPublicKey = Data(base64Encoded: goBobPublicKey)!.dropFirst().base64EncodedString()

        for externalKey in [goBobPublicKey, rawBobPublicKey] {
            let alice = try KeyExchangeStore(curve: .p256, using: SHA256.self, kdf: .hkdf, aead: .aesgcm, externalPublicKey: "")
            try alice.resetPrivateKey(goAlicePrivateKey)
            try alice.setExternalPublicKey(externalKey)
            XCTAssertEqual(secret, try alice.SharedSecret().data().base64EncodedString())
            XCTAssertEqual(
                Data(base64Encoded: goAlicePublicKey)!.dropFirst().base64EncodedString(),
                alice.LocalPublicKey()
            )
        }

        let bob = try KeyExchangeStore(curve: .p256, using: SHA256.self, kdf: .hkdf, aead: .aesgcm, externalPublicKey: "")
        try bob.resetPrivateKey(goBobPrivateKey)
        try bob.setExternalPublicKey(goAlicePublicKey)
        XCTAssertEqual(secret, try bob.SharedSecret().data().base64EncodedString())
    }

    /// Malformed base64 throws an error and does not stop the program.
    func testDecryptMalformedBase64() throws {
        let alice = try store(SHA256.self, .aesgcm, privateKey: alicePrivateKey, externalPublicKey: bobPublicKey)
        let bob = try store(SHA256.self, .aesgcm, privateKey: bobPrivateKey, externalPublicKey: alicePublicKey)
        let v = try alice.encrypt(plaintext: Data("x".utf8), additionalData: Data("abc".utf8))
        let bad = "not base64!"
        for (k, c, n, a) in [
            (bad, v.ciphertext, v.aeadNonce, v.additionalData),
            (v.kdfNonce, bad, v.aeadNonce, v.additionalData),
            (v.kdfNonce, v.ciphertext, v.aeadNonce, bad),
        ] {
            XCTAssertThrowsError(try bob.decrypt(kdfNonce: k, ciphertext: c, aeadNonce: n, additionalData: a))
        }
    }
}
