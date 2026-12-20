import Foundation
import CryptoKit
import LocalAuthentication
import Security
import Darwin

typealias DeviceKey = SecureEnclave.P256.KeyAgreement.PrivateKey
struct Record: Codable {
    let device, peer, sealed: Data
}
struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ text: String) { description = text }
}
let fm = FileManager.default
let root = fm.homeDirectoryForCurrentUser.appendingPathComponent(".local/share/touchkey", isDirectory: true)
let usage = "Usage: touchkey list | register NAME | get NAME | remove NAME"

func password() throws -> Data {
    var buffer = [CChar](repeating: 0, count: 1024)
    defer { buffer.withUnsafeMutableBufferPointer { clear_buffer($0.baseAddress!, $0.count) } }
    let length = buffer.withUnsafeMutableBufferPointer { prompt_secret($0.baseAddress!, $0.count) }
    guard length > 0 else { throw Failure("Need a terminal and a password of 1–1022 bytes.") }
    return buffer.withUnsafeBytes { Data($0.prefix(Int(length))) }
}

// Store only the device-bound representation and the ephemeral PUBLIC key.
// Registration needs only the device public key. Reading requires its private operation.
func derive(_ secret: SharedSecret, _ name: String) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data("touchkey-v1".utf8),
        sharedInfo: Data(name.utf8), outputByteCount: 32)
}

func register(_ name: String, _ file: URL) throws {
    guard !fm.fileExists(atPath: file.path) else { throw Failure("Already registered. Refusing to overwrite.") }
    guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet], nil) else { throw Failure("Cannot create biometric access policy.") }
    let device = try DeviceKey(accessControl: acl)
    let peer = P256.KeyAgreement.PrivateKey()
    let shared = try peer.sharedSecretFromKeyAgreement(with: device.publicKey)
    var input = try password()
    defer { input.resetBytes(in: 0..<input.count) }
    let box = try AES.GCM.seal(input, using: derive(shared, name))
    guard let bytes = box.combined else { throw Failure("Cannot encode sealed password.") }
    let record = Record(device: device.dataRepresentation, peer: peer.publicKey.x963Representation, sealed: bytes)
    try JSONEncoder().encode(record).write(to: file, options: .withoutOverwriting)
    print("Registered \(name).")
}

func get(_ name: String, _ file: URL) throws {
    guard isatty(STDOUT_FILENO) == 0 else { throw Failure("Refusing to print a password to your terminal.") }
    let record = try JSONDecoder().decode(Record.self, from: Data(contentsOf: file))
    let peer = try P256.KeyAgreement.PublicKey(x963Representation: record.peer)
    let context = LAContext()
    context.localizedReason = "Release the local password for \(name)"
    defer { context.invalidate() }
    let device = try DeviceKey(dataRepresentation: record.device, authenticationContext: context)
    let shared = try device.sharedSecretFromKeyAgreement(with: peer)
    var secret = try AES.GCM.open(AES.GCM.SealedBox(combined: record.sealed), using: derive(shared, name))
    defer { secret.resetBytes(in: 0..<secret.count) }
    try FileHandle.standardOutput.write(contentsOf: secret)
}

func run() throws {
    umask(0o077)
    let args = CommandLine.arguments
    try fm.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let attrs = try fm.attributesOfItem(atPath: root.path)
    guard (attrs[.type] as? FileAttributeType) == .typeDirectory,
          (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
          let mode = attrs[.posixPermissions] as? NSNumber, (mode.intValue & 0o077) == 0
    else { throw Failure("Expected private directory at \(root.path) (mode 700).") }
    if args.count == 2 && args[1] == "list" {
        for item in try fm.contentsOfDirectory(atPath: root.path).sorted() where item.hasSuffix(".json") {
            print(item.dropLast(5))
        }
        return
    }
    guard args.count == 3 else { throw Failure(usage) }
    let name = args[2]
    guard name.range(of: #"\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z"#, options: .regularExpression) != nil
        else { throw Failure("Invalid entry name.") }
    let file = root.appendingPathComponent(name + ".json")
    switch args[1] {
    case "register": try register(name, file)
    case "get": try get(name, file)
    case "remove": try fm.removeItem(at: file)
    default: throw Failure(usage)
    }
}

do { try run() } catch {
    FileHandle.standardError.write(Data("touchkey: \(error)\n".utf8))
    exit(1)
}
