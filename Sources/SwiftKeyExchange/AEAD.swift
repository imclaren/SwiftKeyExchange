//
//  AEAD.swift
//  SwiftKeyExchange
//
//  Created by Iain McLaren on 22/8/2023.
//

import Foundation
import CryptoKit

/// Random nonce for the provided type of authenticated encryption with associated data (AEAD).
/// - Parameter aead: The Authenticated encryption with associated data (AEAD) type.
/// - Throws: KeyExchangeError.invalidAEAD
/// - Returns: The nonce Data.
public func AEADRandomNonce(_ aead: KeyExchangeAEAD) throws -> Data {
    var nonce: Data
    switch aead {
    case .aesgcm:
        nonce = KeyExchangeRandomBytes(12)
    case .chachapoly:
        nonce = KeyExchangeRandomBytes(12)
    default:
        throw KeyExchangeError.invalidAEAD
    }
    return nonce
}

/// Random key for the provided type of authenticated encryption with associated data (AEAD).
/// - Parameter aead: The Authenticated encryption with associated data (AEAD) type.
/// - Throws: KeyExchangeError.invalidAEAD.
/// - Returns: The key Data.
public func AEADRandomKey(_ aead: KeyExchangeAEAD) throws -> Data {
    var nonce: Data
    switch aead {
    case .aesgcm:
        nonce = KeyExchangeRandomBytes(32)
    case .chachapoly:
        nonce = KeyExchangeRandomBytes(32)
    default:
        throw KeyExchangeError.invalidAEAD
    }
    return nonce
}

/// The size, in bytes, of the key that a KeyExchangeStore derives for the provided type of authenticated encryption with associated data (AEAD).
/// Both ciphers take a key of 32 bytes, so AES-GCM uses AES-256. With SHA-256 this is the size of the hash's digest, so the key is the same as in earlier versions.
/// - Parameter aead: The Authenticated encryption with associated data (AEAD) type.
/// - Throws: KeyExchangeError.invalidAEAD.
/// - Returns: The key size in bytes.
public func AEADKeyByteCount(_ aead: KeyExchangeAEAD) throws -> Int {
    switch aead {
    case .aesgcm, .chachapoly:
        return 32
    default:
        throw KeyExchangeError.invalidAEAD
    }
}

/// Authenticated encryption with associated data (AEAD) encrypt.
/// - Parameters:
///   - aead: The Authenticated encryption with associated data (AEAD) type.
///   - symmetricKey: The SymmetricKey used to encrypt the Data.
///   - plaintext: The plain text data to encrypt.
///   - aeadNonce: The nonce data.
///   - additionalData: The additionalData (which does not need to be secret) used when encrypting
/// - Throws: KeyExchangeError.invalidAEAD.
/// - Returns: The cyphertext string.
public func AEADEncrypt(
    aead: KeyExchangeAEAD,
    symmetricKey: SymmetricKey,
    plaintext: any DataProtocol,
    aeadNonce: Data,
    additionalData: Data
) throws -> String {
    var ciphertext: String
    switch aead {
    case .aesgcm:
        let sealedBox = try AESGCMEncrypt(
            symmetricKey: symmetricKey,
            message: plaintext,
            nonce: try AES.GCM.Nonce(data: aeadNonce),
            additionalData: additionalData
        )
        guard let combined = sealedBox.combined else {
            throw KeyExchangeError.invalidFormat
        }
        ciphertext = combined.base64EncodedString()
    case .chachapoly:
        let sealedBox = try ChaChaPolyEncrypt(
            symmetricKey: symmetricKey,
            message: plaintext,
            nonce: try ChaChaPoly.Nonce(data: aeadNonce),
            additionalData: additionalData
        )
        ciphertext = sealedBox.combined.base64EncodedString()
    default:
        throw KeyExchangeError.invalidAEAD
    }
    return ciphertext
}

/// Authenticated encryption with associated data (AEAD) decrypt.
/// - Parameters:
///   - aead: The Authenticated encryption with associated data (AEAD) type.
///   - symmetricKey: The SymmetricKey used to encrypt the Data.
///   - ciphertext: The encrypted data to decrypt.
///   - aeadNonce: The nonce data.
///   - additionalData: The additionalData (which does not need to be secret) used when encrypting.
/// - Throws: KeyExchangeError.invalidAEAD, or KeyExchangeError.invalidFormat when the ciphertext or the additionalData is not valid base64.
/// - Returns: The decrypted plaintext.
public func AEADDecrypt(
    aead: KeyExchangeAEAD,
    symmetricKey: SymmetricKey,
    ciphertext: String,
    aeadNonce: String,
    additionalData: String
) throws -> Data {
    guard let combined = Data(base64Encoded: ciphertext),
          let additionalDataBytes = Data(base64Encoded: additionalData) else {
        throw KeyExchangeError.invalidFormat
    }
    var plaintext: Data
    switch aead {
    case .aesgcm:
        plaintext = try AESGCMDecrypt(
            symmetricKey: symmetricKey,
            combined: combined,
            additionalData: additionalDataBytes
        )
    case .chachapoly:
        plaintext = try ChaChaPolyDecrypt(
            symmetricKey: symmetricKey,
            combined: combined,
            additionalData: additionalDataBytes
        )
    default:
        throw KeyExchangeError.invalidAEAD
    }
    return plaintext
}
