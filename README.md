# SwiftKeyExchange

> **Designed for code that must run on macOS 12 and later, up to the
> versions before macOS 26.** Apple ended macOS updates for many Intel Macs
> at macOS 12, so an app that supports those Macs must run on macOS 12, 13,
> 14 and 15. On those versions, CryptoKit has no post-quantum algorithm,
> and on macOS 12 and 13 it has no HPKE either. This package gives an app
> on those versions X-Wing in HPKE, ML-KEM and SHA-3, from Go 1.26, the
> last Go that runs on macOS 12, and it builds for Intel and for Apple
> silicon. On macOS 26 and later, the same code uses CryptoKit itself.
>
> **For code that needs only macOS 26 or later, use CryptoKit directly.**
> On macOS 26 and later, CryptoKit has X-Wing itself, and the Go program
> can use `crypto/hpke` directly with the same suite,
> `XWingMLKEM768X25519_SHA256_AES_GCM_256`.

SwiftKeyExchange is a Swift package that gives a macOS app on macOS 12 to
macOS 15 the post-quantum encryption of Apple's CryptoKit, which CryptoKit
itself provides only from macOS 26. Where the system provides a feature, the
package uses CryptoKit. Below that, it uses the Go standard library, which
the package contains. Its Go counterpart is
[imclaren/keyexchange](https://github.com/imclaren/keyexchange), and the
two produce the same keys and messages.

> **For new apps, use [vero](https://github.com/imclaren/vero) instead.**
> vero's native front end talks to its Go worker over a pipe, so the
> messages never leave the two processes and need no encryption. This
> package is maintained as an example of post-quantum encryption between a
> Swift app and a Go program on macOS 12 to macOS 15.

## Purpose

CryptoKit provides HPKE (RFC 9180) from macOS 14, and its post-quantum
features (X-Wing, ML-KEM and SHA-3) only from macOS 26. A Mac that cannot
update past macOS 12 therefore has no post-quantum key exchange in
CryptoKit, and a message encrypted to it with classical keys today could be
read later by whoever records it and later has a quantum computer.

The package closes that gap without cryptography of its own. Each type
below has the shape of its CryptoKit counterpart, and each operation uses
CryptoKit where this macOS provides it and the Go standard library where it
does not.

| Type | CryptoKit counterpart | CryptoKit from | Go standard library below that |
| --- | --- | --- | --- |
| `KXHPKE` | `HPKE`, base mode | macOS 14, X-Wing macOS 26 | `crypto/hpke` |
| `KXMLKEM768`, `KXMLKEM1024` | `MLKEM768`, `MLKEM1024` | macOS 26 | `crypto/mlkem` |
| `KXSHA3_256`, `KXSHA3_384`, `KXSHA3_512` | `SHA3_256` and its siblings | macOS 26 | `crypto/sha3` |
| `kxCompressedRepresentation` on NIST-curve public keys | `compressedRepresentation` | macOS 13 | `crypto/elliptic` |

Everything else in CryptoKit that a post-quantum design needs, such as
AES-GCM, ChaCha20-Poly1305, HKDF, HMAC and the SHA-2 hashes, is in CryptoKit
on macOS 12 itself and is used from CryptoKit directly.

The Go code is compiled from `github.com/imclaren/keyexchange/v2/swiftbridge`
with Go 1.26, the last Go that supports macOS 12, for Apple silicon and for
Intel. It only passes bytes to the standard library and back.

## When to use it and when not to

Use it when all of the following are true:

- the app must run on a version of macOS earlier than 26, such as macOS 12,
  and needs post-quantum encryption there;
- the app exchanges encrypted messages with another program, such as a Go
  program that uses keyexchange, or with another app that uses
  CryptoKit or this package.

Do not use it in these cases:

- **The app's front end and its worker can talk over a pipe.** Use vero, in
  which the messages do not need encryption.
- **The app requires macOS 26 or later.** Use CryptoKit directly, which has
  every feature here.
- **The app already contains another Go library built as a C archive.** Two
  Go runtimes cannot run in one process.
- **Post-quantum signatures are needed below macOS 26.** The package has
  none (see [Limitations](#limitations)).

## Installation

Add the package with Swift Package Manager. In Xcode, choose File, then
Add Package Dependencies, and enter the following URL.

    https://github.com/imclaren/SwiftKeyExchange

In `Package.swift`, add the following dependency, and add
`"SwiftKeyExchange"` to the target's dependencies.

```swift
.package(url: "https://github.com/imclaren/SwiftKeyExchange", from: "2.0.0")
```

The package requires macOS 12 or later. Swift Package Manager downloads the
compiled Go library, `KeyExchangeGo.xcframework.zip`, from the release on
GitHub and checks it against the checksum in `Package.swift`.

Version 2 replaces the API of version 0. Apps that use the earlier API
should require exactly version 0.2.0, which is the last release of it. That
API is not post-quantum.

## Usage

The following example sends one message to an app with X-Wing. In practice
the sender is a different program, such as a Go program that uses
keyexchange, and only the public key, the encapsulated key and
the ciphertexts pass between them. The same example is a test in
`Tests/SwiftKeyExchangeTests/UsageTests.swift`.

```swift
import SwiftKeyExchange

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

// The app opens the session with the encapsulated key and reads the message.
let recipient = try KXHPKE.Recipient(
    privateKey: privateKey, ciphersuite: suite, info: info,
    encapsulatedKey: sender.encapsulatedKey)
let plaintext = try recipient.open(ciphertext, authenticating: Data("message 1".utf8))
```

Every operation takes an `implementation` argument, which defaults to
`.automatic`. The value `.go` makes the operation use the Go library even
where CryptoKit has the feature. It is meant for tests of the macOS 12 path
on a newer Mac.

## Testing

The tests use the Go library that the following command builds from a
local checkout of keyexchange, rather than the published one. The command
needs Go and Xcode. It downloads Go 1.26.11 if it is not installed.

    KEYEXCHANGE_DIR=../keyexchange scripts/build-go-library.sh

Then run the tests with the following command.

    SWIFTKEYEXCHANGE_LOCAL_GO=1 swift test

Each test of `CrossImplementationTests` does the same operation with
CryptoKit and with the Go library and checks that the two agree in both
directions. It covers HPKE with every ciphersuite that CryptoKit names, every
combination of KEM, KDF and AEAD, keys made by either side, exported
secrets and changed messages, ML-KEM-768 and ML-KEM-1024, SHA-3, and the
compressed form of every NIST-curve public key. These tests need macOS 26
or later, on which CryptoKit has every feature with which Go is compared.
`UsageTests` runs the example above on any version.

The following command builds the tests for an Intel Mac with macOS 12.

    SWIFTKEYEXCHANGE_LOCAL_GO=1 swift build --build-tests --triple x86_64-apple-macosx12.0

The Go side has its own tests in keyexchange, which open messages that
CryptoKit encrypted.

The release was checked as an app receives it. A new package that requires
version 2.0.0, without `SWIFTKEYEXCHANGE_LOCAL_GO`, downloaded
`KeyExchangeGo.xcframework.zip` from the release, checked it against the
checksum in `Package.swift`, and sealed a message with X-Wing through the
Go library that CryptoKit then opened.

## Limitations

- **No post-quantum signatures below macOS 26.** CryptoKit has ML-DSA only
  from macOS 26, and Go's `crypto/mldsa` needs Go 1.27, which does not run
  on macOS 12. An app on an earlier version can sign only with ECDSA or
  Ed25519, which a quantum computer could forge.
- **No post-quantum keys in the Secure Enclave below macOS 26.** The
  private keys of `KXHPKE` and `KXMLKEM768` are held in the app's memory,
  and an app that stores them must protect them itself, for example in the
  Keychain.
- **HPKE has only its base mode.** The Go standard library has no
  pre-shared-key or authenticated mode. CryptoKit has them from macOS 14,
  for the classical suites only.
- **X-Wing is available only inside HPKE below macOS 26.** CryptoKit's
  standalone `XWingMLKEM768X25519` encapsulation has no counterpart here.
- **Messages of one session must be opened in order.** A lost or reordered
  message makes every later one fail. A channel that may lose messages
  should use one session for each message.
- **The macOS 12 path depends on Go 1.26.** When Go 1.28 is released, Go
  1.26 no longer receives security fixes, and macOS 12 cannot run a later
  Go.
- **The package adds a Go runtime to the app.** The compiled library is
  13 MB unpacked for both architectures, and 4.3 MB as the zip that Swift
  Package Manager downloads. Only one Go runtime can run in a process.

## Format

Keys and messages are those of RFC 9180 and of CryptoKit, so that either
side may be CryptoKit, this package or Go's `crypto/hpke`.

- An X-Wing public key is 1216 bytes, CryptoKit's `rawRepresentation`. Its
  private key is a 32-byte seed, CryptoKit's `seedRepresentation`. Its
  encapsulated key is 1120 bytes.
- A NIST-curve public key is its X9.63 form, CryptoKit's
  `x963Representation`, and its private key is CryptoKit's
  `rawRepresentation`. An X25519 key of either kind is its 32 bytes.
- An ML-KEM private key is its 64-byte seed, CryptoKit's
  `seedRepresentation`, and its public key is CryptoKit's
  `rawRepresentation`.
- A ciphertext is the AEAD output, the encrypted message followed by its
  16-byte tag.

## Licence

The package is released under the MIT licence. The terms are in
[LICENSE](LICENSE).
