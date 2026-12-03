# SwiftKeyExchange

SwiftKeyExchange is a Swift package that lets two parties agree a shared
secret by an elliptic-curve Diffie-Hellman key exchange
([ECDH](https://en.wikipedia.org/wiki/Diffie%E2%80%93Hellman_key_exchange))
and then encrypt messages to each other with keys derived from that secret.
It is built only on Apple's
[CryptoKit](https://developer.apple.com/documentation/cryptokit/). It
mirrors the Go library
[imclaren/keyexchange](https://github.com/imclaren/keyexchange), and the
two libraries test the same keys, nonces and results.

## Purpose

A macOS app that talks to a Go program over an unencrypted channel, such
as HTTP or a WebSocket on the local machine, needs a way to keep its
messages private and to detect any change to them. This package gives the
app a `KeyExchangeStore` that holds its own key pair and the other side's
public key.

- Each side makes a key pair and sends its public key, as a base64 string,
  to the other side.
- Each side sets the other side's public key, with `setExternalPublicKey`.
  Both sides then hold the same shared secret.
- To send a message, a side calls `encrypt`. It derives a fresh key for the
  message from the shared secret with HKDF and a random nonce, and seals the
  message with an authenticated cipher (AES-GCM or ChaCha20-Poly1305). The
  result, a `KeyExchangeAEADStore`, holds everything that the receiving side
  needs apart from the shared secret.
- The receiving side calls `decrypt` or `decryptAEADStore`, which derives
  the same key and opens the message. A message that has been changed fails
  to open.

Each message carries its own key nonce, so messages can be lost, repeated
or delivered out of order without affecting the others. The additional
data of each message is authenticated but not encrypted. The packages that
use this one put the time of sending in it, so that the receiving side can
refuse old or repeated messages.

The package is used by
[imclaren/SwiftPollManager](https://github.com/imclaren/SwiftPollManager)
and [imclaren/SwiftStreamManager](https://github.com/imclaren/SwiftStreamManager),
which run a Go program inside a macOS app.

## When to use it and when not to

Use it when all of the following are true:

- one side is a Swift app and the other uses the Go library keyexchange, or
  both use this package;
- the two sides can exchange public keys over a channel that an attacker
  cannot alter, such as a command-line argument and standard output between
  an app and the program that it starts;
- some messages may be lost or reordered, and each message must still open
  on its own.

Do not use it in these cases:

- **The public keys cross an untrusted network.** The exchange does not
  prove who holds the other key, so a party who can replace the keys in
  transit can read and alter every message. Use TLS or another protocol
  that authenticates the keys.
- **A standard protocol is required.** The construction is the author's
  own. It is not HPKE (RFC 9180), and it has not been audited.
- **The messages are large files.** Each message is sealed whole in memory
  and sent as base64 inside JSON.

### Why the package does not use HPKE

When the package was written, HPKE was in beta in CryptoKit, and neither
the Go standard library nor `golang.org/x/crypto` had an implementation.
HPKE, as CryptoKit provides it, also opens the messages of a session in
sequence, so a lost or dropped message breaks every later one. The
author's use of this package, in SwiftPollManager and SwiftStreamManager,
requires that some messages can be lost. HPKE may be added to this package
and to keyexchange in future.

## Installation

Add the package with Swift Package Manager. In Xcode, choose File, then
Add Package Dependencies, and enter the following URL.

    https://github.com/imclaren/SwiftKeyExchange

In `Package.swift`, add the following dependency, and add
`"SwiftKeyExchange"` to the target's dependencies.

```swift
.package(url: "https://github.com/imclaren/SwiftKeyExchange", branch: "main")
```

The package declares macOS 10.15 or later and has no dependencies outside
Apple's frameworks.

## Usage

The following example agrees a secret between Alice and Bob and sends a
message from Alice to Bob. In practice each store is in a different
program, and only the public keys and the `KeyExchangeAEADStore` pass
between them.

```swift
import CryptoKit
import SwiftKeyExchange

let alice = try KeyExchangeStore(curve: .curve25519, using: SHA256.self, kdf: .hkdf, aead: .aesgcm, externalPublicKey: "")
let bob = try KeyExchangeStore(curve: .curve25519, using: SHA256.self, kdf: .hkdf, aead: .aesgcm, externalPublicKey: "")

// Each side sets the other's public key, which derives the shared secret.
try alice.setExternalPublicKey(bob.LocalPublicKey())
try bob.setExternalPublicKey(alice.LocalPublicKey())

// Alice encrypts, and Bob decrypts.
let plaintext = Data("exampleplaintext".utf8)
let v = try alice.encrypt(plaintext: plaintext, additionalData: Data("abc".utf8))
let opened = try bob.decryptAEADStore(v)
print(opened == plaintext) // true
```

`KeyExchange_Curve25519_SHA256_HKDF_AESGCM_Store` makes a store with the
combination above, which is the one that keyexchange and the packages that
use these libraries share. If the other side's public key is not yet
known, pass an empty string and call `setExternalPublicKey` later.
`clearExternalPublicKey` forgets the other side's key, and
`resetPrivateKey("")` makes a new key pair.

The package also provides the following.

- `encodeJSONAndEncrypt(_:additionalData:)` encodes any `Encodable` value
  as JSON and encrypts it. `encodeJSONAndEncrypt(type:id:data:additionalData:)`
  does the same for a `KeyExchangeTypeIDAndData`, a message of three
  strings with the JSON keys `Type`, `ID` and `Data`.
- `KeyExchangeDecryptAndDecodeJSON`, and the method
  `keyExchangeDecryptAndDecodeJSON` on `URLSessionWebSocketTask.Message`,
  decrypt a WebSocket text message and decode it. They take an `auth`
  function that receives the base64 additional data and can refuse the
  message.
- `KeyExchangeCurrentTimestampData` gives the current time in milliseconds
  since 1970, as text, for use as additional data.
  `KeyExchangeTimestamp` reads it back from a message's additional data.
- `PEMSearchString` finds a public key in a PEM block of type `PUBLIC KEY`
  within text, such as the standard output of a Go program that calls
  `PublicKeyPEM` in keyexchange. It returns the base64 key, or `nil`.

The methods with `WithNonces` in their names take fixed nonces. They exist
for tests and must not be used otherwise.

## Testing

Run the tests with the following command.

    swift test

The tests check fixed keys, nonces and ciphertexts that the tests of
keyexchange also check, so that a change which breaks compatibility
between the two libraries fails here. They cover Curve25519 with SHA-256,
HKDF, AES-GCM and ChaCha20-Poly1305, and the extraction of PEM blocks.

## Limitations

- **The public keys are not authenticated.** The channel by which the keys
  are exchanged decides the security of every message (see
  [When to use it and when not to](#when-to-use-it-and-when-not-to)).
- **Replayed messages are accepted unless the caller checks them.**
  `KeyExchangeStore` keeps no record of the messages that it has opened.
  The caller must check the additional data, as SwiftPollManager and
  SwiftStreamManager do with timestamps.
- **Only SHA-256 works with the two ciphers.** The derived key is as long as
  the hash's digest. CryptoKit's AES-GCM accepts keys of 16, 24 or 32 bytes
  and ChaCha20-Poly1305 accepts 32 bytes, so SHA-384 and SHA-512 make every
  encryption fail with `incorrectKeySize`. The functions
  `KeyExchange_Curve25519_SHA384_HKDF_AESGCM_Store` and
  `KeyExchange_Curve25519_SHA512_HKDF_AESGCM_Store` therefore make stores
  that cannot encrypt.
- **Only Curve25519 keys have the same encoding as in keyexchange.** The
  package passes NIST P-curve public keys in CryptoKit's raw
  representation, which leaves out the leading byte that the Go library
  writes. The tests cover interoperation only for Curve25519.
- **Malformed base64 stops the program.** `decrypt` and `decryptAEADStore`
  decode the nonces, the ciphertext and the additional data with forced
  unwrapping, so a message with a field that is not valid base64 ends the
  process. Messages from an untrusted source must be checked first.
- **A store is not safe for concurrent use.** `KeyExchangeStore` has no
  locking, so changing its keys while another thread encrypts or decrypts
  is a data race.
- **`KeyExchangeStore` depends on SwiftUI.** It is an `ObservableObject`,
  and the package imports SwiftUI for it.
- **PEM support is limited to reading a public key.** The package does not
  write PEM blocks, and it reads only the text between the `PUBLIC KEY`
  markers, without checking its contents.
- **There is no audit.** The author has been as conservative as possible
  and uses no third-party cryptography, but the package is used at the
  user's own risk, and the author accepts no liability for its use.
  Versions follow SemVer where possible, but a security problem, or the
  weakening of a cipher over time, may require an incompatible change.

To report a security problem, open a GitHub issue that proposes a secure
way to communicate, such as email. Do not describe the problem in the
issue.

## Format

An encrypted message, a `KeyExchangeAEADStore`, is encoded as JSON with
the following fields. Each value is a byte string in standard base64.

| Field | Content |
| --- | --- |
| `KDFNonce` | the HKDF salt, 32 random bytes |
| `Ciphertext` | the AEAD nonce, then the sealed message, then the 16-byte tag |
| `AEADNonce` | the AEAD nonce, 12 bytes, random |
| `AdditionalData` | the additional data, authenticated but not encrypted |

The key of each message is derived by HKDF with the store's hash. The input
key is the ECDH shared secret, the salt is `KDFNonce` and the shared info
is `AdditionalData`. The key is as long as the hash's digest. The message
is sealed with that key, the AEAD nonce and the additional data.

Public and private keys are passed as the standard base64 encoding of
CryptoKit's raw representation, which for Curve25519 is 32 bytes. The Go
library keyexchange writes its `AEADStore` with the same field names and
encodings.

## Licence

The package is released under the MIT licence. The terms are in
[LICENSE](LICENSE).
