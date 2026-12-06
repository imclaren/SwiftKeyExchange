import Foundation
import XCTest
import SwiftKeyExchange

/// The example in the README, which runs on every macOS that the package
/// supports.
final class UsageTests: XCTestCase {
    func testReadmeExample() throws {
        let suite = KXHPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
        let info = Data("example app, version 1".utf8)

        // The app makes a key pair and sends its public key to the Go program.
        let privateKey = try KXHPKE.PrivateKey.generate(kem: suite.kem)
        let publicKey: Data = privateKey.publicKey.rawRepresentation

        // The Go program, or any other sender, starts a session to that key.
        let sender = try KXHPKE.Sender(
            recipientKey: KXHPKE.PublicKey(kem: suite.kem, rawRepresentation: publicKey),
            ciphersuite: suite, info: info)
        let ciphertext = try sender.seal(Data("hello".utf8), authenticating: Data("message 1".utf8))

        // The app opens the session with the encapsulated key and reads the
        // message.
        let recipient = try KXHPKE.Recipient(
            privateKey: privateKey, ciphersuite: suite, info: info,
            encapsulatedKey: sender.encapsulatedKey)
        let plaintext = try recipient.open(ciphertext, authenticating: Data("message 1".utf8))
        XCTAssertEqual(String(decoding: plaintext, as: UTF8.self), "hello")
    }
}
