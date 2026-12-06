import Foundation
import KeyExchangeGo

/// The error that SwiftKeyExchange throws when the Go standard library
/// refuses an operation, with the library's own message.
public struct KXGoError: Error, CustomStringConvertible, Equatable {
    public let message: String
    public var description: String { message }
}

/// Which implementation performs an operation.
public enum KXImplementation: Sendable {
    /// CryptoKit where this macOS provides the feature, and the Go standard
    /// library where it does not.
    case automatic
    /// The Go standard library, whatever the version of macOS. It is for
    /// tests that check the Go path on a Mac whose CryptoKit has the feature.
    case go
}

// The functions below only copy bytes into and out of the Go library, which
// allocates every result with malloc. They do no cryptography.

typealias GoOut = (UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, UnsafeMutablePointer<Int>)

typealias GoIn = (UnsafeMutablePointer<UInt8>?, Int)

/// Calls `body` with pointers to the bytes of each input. An empty input is
/// passed as a null pointer with a length of zero. The Go library copies
/// its inputs and never writes to them, although its C signatures do not
/// say so.
func withInputs<R>(_ inputs: [Data], _ body: ([GoIn]) throws -> R) rethrows -> R {
    var pointers: [GoIn] = []
    func next(_ i: Int) throws -> R {
        if i == inputs.count { return try body(pointers) }
        return try inputs[i].withUnsafeBytes { raw in
            let base = raw.bindMemory(to: UInt8.self).baseAddress.map { UnsafeMutablePointer(mutating: $0) }
            pointers.append((base, raw.count))
            defer { pointers.removeLast() }
            return try next(i + 1)
        }
    }
    return try next(0)
}

/// Copies the inputs into the Go library and returns its outputs.
func goCall(_ inputs: [Data], outputs: Int, _ body: ([GoIn], [GoOut], UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32) throws -> [Data] {
    try withInputs(inputs) { ins in
        try callGo(outputs: outputs) { outs, err in body(ins, outs, err) }
    }
}

/// Runs a Go function that has `outputs` output buffers and an error
/// message, and returns the buffers as Data.
func callGo(outputs: Int, _ body: ([GoOut], UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32) throws -> [Data] {
    var buffers = [UnsafeMutablePointer<UInt8>?](repeating: nil, count: outputs)
    var lengths = [Int](repeating: 0, count: outputs)
    var message: UnsafeMutablePointer<CChar>?
    let status = buffers.withUnsafeMutableBufferPointer { b in
        lengths.withUnsafeMutableBufferPointer { l in
            body((0..<outputs).map { (b.baseAddress! + $0, l.baseAddress! + $0) }, &message)
        }
    }
    defer {
        for p in buffers where p != nil { KXFree(p) }
        if message != nil { KXFree(message) }
    }
    if status != 0 {
        throw KXGoError(message: message.map { String(cString: $0) } ?? "The Go library failed without a message.")
    }
    return (0..<outputs).map { i in buffers[i].map { Data(bytes: $0, count: lengths[i]) } ?? Data() }
}

/// A Go session handle, which is released when the last reference goes.
final class GoHandle {
    let value: UInt
    init(_ value: UInt) { self.value = value }
    deinit { KXHandleDelete(value) }
}
