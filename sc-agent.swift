import Foundation
import Security
import CryptoKit
import Darwin
import OSLog

// Minimal SSH agent: one P-384 identity, list and sign only. No key export.
struct AgentError: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}
private let logger = Logger(subsystem: "local.sc-agent", category: "agent")
func log(_ message: String) { logger.notice("\(message, privacy: .public)") }
func statusError(_ status: OSStatus) -> AgentError {
    AgentError((SecCopyErrorMessageString(status, nil) as String?) ?? "OSStatus \(status)")
}

struct Wire {
    var data: Data
    var offset = 0
    init(_ data: Data = Data()) { self.data = data }
    mutating func byte() throws -> UInt8 {
        guard offset < data.count else { throw AgentError("Truncated message") }
        defer { offset += 1 }; return data[offset]
    }
    mutating func uint32() throws -> UInt32 {
        var n: UInt32 = 0
        for _ in 0..<4 { n = (n << 8) | UInt32(try byte()) }
        return n
    }
    mutating func string() throws -> Data {
        let n = Int(try uint32())
        guard n <= data.count - offset else { throw AgentError("Truncated string") }
        defer { offset += n }; return data.subdata(in: offset..<(offset + n))
    }
    mutating func end() throws {
        guard offset == data.count else { throw AgentError("Trailing message data") }
    }
    mutating func put(_ n: UInt32) {
        data.append(contentsOf: [UInt8(truncatingIfNeeded: n >> 24), UInt8(truncatingIfNeeded: n >> 16),
                                 UInt8(truncatingIfNeeded: n >> 8), UInt8(truncatingIfNeeded: n)])
    }
    mutating func putString(_ bytes: Data) { put(UInt32(bytes.count)); data.append(bytes) }
    mutating func putString(_ text: String) { putString(Data(text.utf8)) }
}
let algorithm = "ecdsa-sha2-nistp384"
let signingAlgorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA384

// Security.framework returns ASN.1 DER signatures; SSH wants two positive mpints.
func sshSignature(_ der: Data) throws -> Data {
    var input = Wire(der)
    func length(_ input: inout Wire) throws -> Int {
        let first = try input.byte()
        if first < 128 { return Int(first) }
        let count = Int(first & 127)
        guard count > 0 && count <= 2 else { throw AgentError("Invalid DER length") }
        var result = 0
        for _ in 0..<count { result = result * 256 + Int(try input.byte()) }
        return result
    }
    guard try input.byte() == 0x30 else { throw AgentError("Expected DER sequence") }
    let size = try length(&input)
    guard size == input.data.count - input.offset else { throw AgentError("Invalid DER sequence") }
    var pair = Wire()
    for _ in 0..<2 {
        guard try input.byte() == 2 else { throw AgentError("Expected DER integer") }
        let n = try length(&input)
        guard n > 0 && n <= 49 && n <= input.data.count - input.offset else {
            throw AgentError("Invalid P-384 integer")
        }
        var integer = input.data.subdata(in: input.offset..<(input.offset + n))
        input.offset += n
        guard integer.first! & 128 == 0 else { throw AgentError("Negative DER integer") }
        while integer.first == 0 { integer.removeFirst() }
        if let first = integer.first, first & 128 != 0 { integer.insert(0, at: integer.startIndex) }
        pair.putString(integer)
    }
    try input.end()
    var result = Wire()
    result.putString(algorithm)
    result.putString(pair.data)
    return result.data
}

func runConfirmationScript(_ script: String) throws -> Data {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
    process.arguments = ["-s", "se", "-l", "JavaScript", "-e", script]
    let output = Pipe()
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try process.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard process.terminationReason == .exit, process.terminationStatus == 0 else {
        throw AgentError("Signing confirmation cancelled or failed")
    }
    return data
}

func confirmSigning(_ name: String, _ fingerprint: String,
                    run: (String) throws -> Data = runConfirmationScript) throws -> Bool {
    // JSON-encode identity text rather than interpolating it into JavaScript source.
    let message = "Allow SSH with \(name)?"
    let encoded = try JSONSerialization.data(withJSONObject: [message])
    let literal = String(decoding: encoded, as: UTF8.self)
    let script = """
    var app = Application.currentApplication();
    app.includeStandardAdditions = true;
    app.displayDialog(\(literal)[0], {
        defaultAnswer: "",
        withTitle: "sc-agent confirmation",
        buttons: ["Cancel", "Approve"],
        defaultButton: "Approve",
        cancelButton: "Cancel"
    });
    """
    let result = try JSONSerialization.jsonObject(with: run(script)) as? [String: Any]
    return result?["buttonReturned"] as? String == "Approve"
        && result?["textReturned"] as? String == "yes"
}

final class Identity {
    let key: SecKey
    let publicBlob: Data
    let name: String
    let fingerprint: String
    private let signingLock = NSLock()
    private let confirm: (String, String) throws -> Bool

    init(key: SecKey, publicKey: SecKey, name: String,
         confirm: @escaping (String, String) throws -> Bool = { try confirmSigning($0, $1) }) throws {
        self.confirm = confirm
        var error: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw error!.takeRetainedValue() as Error
        }
        let attrs = SecKeyCopyAttributes(publicKey) as NSDictionary?
        guard attrs?[kSecAttrKeyType] as? String == kSecAttrKeyTypeECSECPrimeRandom as String,
              attrs?[kSecAttrKeySizeInBits] as? Int == 384,
              raw.count == 97, raw.first == 4 else { throw AgentError("Not a P-384 key") }
        guard SecKeyIsAlgorithmSupported(key, .sign, signingAlgorithm) else {
            throw AgentError("Key does not support ECDSA/SHA-384 signing")
        }
        var blob = Wire()
        blob.putString(algorithm); blob.putString("nistp384"); blob.putString(raw)
        self.key = key; self.name = name; self.publicBlob = blob.data
        self.fingerprint = "SHA256:" + Data(SHA256.hash(data: blob.data)).base64EncodedString()
            .replacingOccurrences(of: "=", with: "")
    }

    func reply(_ request: Data) throws -> Data {
        var input = Wire(request)
        switch try input.byte() {
        case 11: // SSH2_AGENTC_REQUEST_IDENTITIES
            try input.end()
            var out = Wire(Data([12]))
            out.put(1); out.putString(publicBlob); out.putString(name)
            return out.data
        case 13: // SSH2_AGENTC_SIGN_REQUEST
            let requestedKey = try input.string()
            let message = try input.string()
            let flags = try input.uint32()
            try input.end()
            guard requestedKey == publicBlob, flags == 0 else { return Data([5]) }
            signingLock.lock()
            defer { signingLock.unlock() }
            guard try confirm(name, fingerprint) else { return Data([5]) }
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(key, signingAlgorithm, message as CFData, &error) as Data? else {
                throw error!.takeRetainedValue() as Error
            }
            var out = Wire(Data([14]))
            out.putString(try sshSignature(signature))
            return out.data
        default: return Data([5]) // SSH_AGENT_FAILURE; no add/remove/extension support
        }
    }
}

func identities() throws -> [Identity] {
    // Token items must be explicitly requested, even without an entitlement.
    let query: [String: Any] = [
        kSecClass as String: kSecClassIdentity,
        kSecAttrAccessGroup as String: kSecAttrAccessGroupToken,
        kSecReturnRef as String: true,
        kSecMatchLimit as String: kSecMatchLimitAll
    ]
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return [] }
    guard status == errSecSuccess else { throw statusError(status) }
    var found: [Identity] = []
    for identity in (result as? [SecIdentity] ?? []) {
        var cert: SecCertificate?
        var key: SecKey?
        guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess,
              let cert, let publicKey = SecCertificateCopyKey(cert),
              SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key else { continue }
        let name = SecCertificateCopySubjectSummary(cert) as String? ?? "CryptoTokenKit identity"
        // Ignore other curves; report other errors for P-384 keys.
        let attrs = SecKeyCopyAttributes(publicKey) as NSDictionary?
        guard attrs?[kSecAttrKeySizeInBits] as? Int == 384,
              attrs?[kSecAttrKeyType] as? String == kSecAttrKeyTypeECSECPrimeRandom as String else { continue }
        do { found.append(try Identity(key: key, publicKey: publicKey, name: name)) }
        catch { log("Skipping \(name): \(error)") }
    }
    return found
}

func readExactly(_ fd: Int32, _ size: Int) throws -> Data? {
    var data = Data(count: size)
    var offset = 0
    while offset < size {
        let n = data.withUnsafeMutableBytes { ptr in
            Darwin.read(fd, ptr.baseAddress!.advanced(by: offset), size - offset)
        }
        if n == 0 {
            if offset == 0 { return nil }
            throw AgentError("Truncated agent frame")
        }
        if n < 0 {
            if errno == EINTR { continue }
            throw AgentError("read: \(String(cString: strerror(errno)))")
        }
        offset += n
    }
    return data
}
func writeFrame(_ fd: Int32, _ body: Data) throws {
    var frame = Wire(); frame.putString(body)
    var offset = 0
    while offset < frame.data.count {
        let n = frame.data.withUnsafeBytes { ptr in
            Darwin.write(fd, ptr.baseAddress!.advanced(by: offset), frame.data.count - offset)
        }
        if n < 0 && errno == EINTR { continue }
        guard n > 0 else { throw AgentError("Socket write failed") }
        offset += n
    }
}
func serveClient(_ fd: Int32, _ identity: Identity) {
    defer { Darwin.close(fd) }
    var one: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout.size(ofValue: one)))
    do {
        while let header = try readExactly(fd, 4) {
            var reader = Wire(header)
            let size = Int(try reader.uint32())
            guard size > 0 && size <= 256 * 1024 else { throw AgentError("Invalid agent frame size") }
            guard let request = try readExactly(fd, size) else { throw AgentError("Missing agent frame") }
            let response: Data
            do { response = try identity.reply(request) }
            catch { log("Request failed: \(error)"); response = Data([5]) }
            try writeFrame(fd, response)
        }
    } catch { log("Client disconnected: \(error)") }
}

// Keep this lock file on disk: unlinking it would let processes lock different inodes.
func lockSocketPath(_ path: String) throws -> Int32 {
    let fd = open(path + ".lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
    guard fd >= 0 else { throw AgentError("Cannot open socket lock: \(String(cString: strerror(errno)))") }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
          info.st_uid == getuid(), info.st_nlink == 1, (info.st_mode & 0o077) == 0 else {
        Darwin.close(fd)
        throw AgentError("Socket lock must be a private regular file owned by you")
    }
    guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
        Darwin.close(fd)
        throw AgentError("Another agent holds the socket lock: \(path)")
    }
    return fd
}

func removeStaleSocket(_ path: String, _ address: inout sockaddr_un) throws {
    var original = stat()
    if lstat(path, &original) != 0 {
        guard errno == ENOENT else { throw AgentError("Cannot inspect socket path") }
        return
    }
    guard (original.st_mode & S_IFMT) == S_IFSOCK, original.st_uid == getuid() else {
        throw AgentError("Refusing to replace a non-socket or socket owned by another user: \(path)")
    }
    let probe = socket(AF_UNIX, SOCK_STREAM, 0)
    guard probe >= 0 else { throw AgentError("Cannot create socket probe") }
    defer { Darwin.close(probe) }
    guard fcntl(probe, F_SETFL, O_NONBLOCK) == 0 else { throw AgentError("Cannot configure socket probe") }
    let connected = withUnsafePointer(to: &address) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.connect(probe, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    let connectError = errno
    // Only ECONNREFUSED establishes that nobody is listening. Fail closed on
    // permission errors, a full backlog, in-progress connects, or other errors.
    guard connected == -1 && connectError == ECONNREFUSED else {
        throw AgentError("Socket is active or cannot safely be classified as stale: \(path)")
    }
    var current = stat()
    guard lstat(path, &current) == 0, current.st_dev == original.st_dev,
          current.st_ino == original.st_ino, (current.st_mode & S_IFMT) == S_IFSOCK,
          current.st_uid == getuid() else { throw AgentError("Socket changed while checking for staleness") }
    guard unlink(path) == 0 else { throw AgentError("Cannot remove stale socket") }
    log("Removed stale socket: \(path)")
}

// Mode bits do not account for macOS ACL grants, including inherited grants.
// Conservatively reject every extended ACL entry, even deny-only entries.
func requireNoDirectoryACL(_ path: String) throws {
    let fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else { throw AgentError("Cannot open socket directory for ACL inspection") }
    defer { Darwin.close(fd) }
    guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
        // On Darwin, ENOENT on an open descriptor means no ACL is present.
        if errno == ENOENT { return }
        throw AgentError("Cannot inspect socket directory ACL: \(String(cString: strerror(errno)))")
    }
    defer { acl_free(UnsafeMutableRawPointer(acl)) }
    guard acl_valid(acl) == 0 else { throw AgentError("Invalid socket directory ACL") }
    var entry: acl_entry_t?
    let result = acl_get_entry(acl, Int32(ACL_FIRST_ENTRY.rawValue), &entry)
    if result == 0 {
        throw AgentError("Socket directory must have no extended ACL entries: \(path). Stop the agent, then remove this directory's ACL with chmod -N and set mode 0700.")
    }
    // Darwin returns -1/EINVAL for the first entry of a valid, empty ACL.
    guard result == -1 && errno == EINVAL else {
        throw AgentError("Cannot inspect socket directory ACL entries")
    }
}

func peerHasUID(_ fd: Int32, _ expectedUID: uid_t) -> Bool {
    var uid: uid_t = 0
    var gid: gid_t = 0
    return getpeereid(fd, &uid, &gid) == 0 && uid == expectedUID
}

// launchd owns the pathname for activated sockets; never unlink or rebind it.
func activatedSocket(_ path: String) throws -> Int32? {
    let storage = UnsafeMutablePointer<UnsafeMutablePointer<Int32>>.allocate(capacity: 1)
    defer { storage.deallocate() }
    var count = 0
    let result = launch_activate_socket("LocalSock", storage, &count)
    if result == ENOENT || result == ESRCH { return nil }
    guard result == 0 else {
        throw AgentError("launch_activate_socket: \(String(cString: strerror(result)))")
    }
    let descriptors = storage.pointee
    defer { free(descriptors) }
    var accepted = false
    defer { if !accepted { for i in 0..<count { Darwin.close(descriptors[i]) } } }
    guard count == 1 else { throw AgentError("LocalSock must contain exactly one Unix listener") }
    let fd = descriptors[0]
    var address = sockaddr_un()
    var length = socklen_t(MemoryLayout<sockaddr_un>.size)
    let status = withUnsafeMutablePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(fd, $0, &length)
        }
    }
    guard status == 0, address.sun_family == AF_UNIX else {
        throw AgentError("LocalSock must be a Unix-domain socket")
    }
    let actualPath = withUnsafeBytes(of: address.sun_path) { bytes in
        String(decoding: bytes.prefix(while: { $0 != 0 }), as: UTF8.self)
    }
    var socketType: Int32 = 0
    var optionLength = socklen_t(MemoryLayout.size(ofValue: socketType))
    var info = stat()
    guard actualPath == path else {
        throw AgentError("LocalSock path \(actualPath) does not match --socket \(path)")
    }
    guard getsockopt(fd, SOL_SOCKET, SO_TYPE, &socketType, &optionLength) == 0,
          socketType == SOCK_STREAM else { throw AgentError("LocalSock must be a stream socket") }
    guard lstat(path, &info) == 0, (info.st_mode & S_IFMT) == S_IFSOCK,
          info.st_uid == getuid(), (info.st_mode & 0o077) == 0 else {
        throw AgentError("LocalSock must be a private listener owned by you at \(path)")
    }
    // The accept loop expects blocking descriptors, regardless of launchd defaults.
    let flags = fcntl(fd, F_GETFL)
    guard flags >= 0, fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0,
          fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {
        throw AgentError("Cannot configure LocalSock")
    }
    guard listen(fd, 16) == 0 else { throw AgentError("LocalSock listen() failed") }
    accepted = true
    return fd
}

func serve(_ path: String, _ identity: Identity) throws {
    guard path.hasPrefix("/") else { throw AgentError("Use an absolute socket path") }
    let parent = (path as NSString).deletingLastPathComponent
    var info = stat()
    guard lstat(parent, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
          info.st_uid == getuid(), (info.st_mode & 0o077) == 0 else {
        throw AgentError("Socket parent must be a real directory owned by you with mode 0700: \(parent)")
    }
    try requireNoDirectoryACL(parent)
    if let fd = try activatedSocket(path) {
        defer { Darwin.close(fd) }
        try acceptClients(fd, identity, path: path, ownsPath: false)
        return
    }
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8) + [0]
    guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw AgentError("Socket path too long") }
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    let lockFD = try lockSocketPath(path)
    defer { Darwin.close(lockFD) }
    try removeStaleSocket(path, &address)
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw AgentError("socket() failed") }
    defer { Darwin.close(fd) }
    let oldMask = umask(0o077)
    let bound = withUnsafePointer(to: &address) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    umask(oldMask)
    guard bound == 0 else { throw AgentError("bind: \(String(cString: strerror(errno)))") }
    defer { unlink(path) }
    guard listen(fd, 16) == 0 else { throw AgentError("listen() failed") }
    try acceptClients(fd, identity, path: path, ownsPath: true)
}

func acceptClients(_ fd: Int32, _ identity: Identity, path: String, ownsPath: Bool) throws {
    // Keep the accept loop independent of authentication UI and persistent clients.
    let slots = DispatchSemaphore(value: 16)
    signal(SIGINT, SIG_IGN); signal(SIGTERM, SIG_IGN)
    let signals = [SIGINT, SIGTERM].map { number -> DispatchSourceSignal in
        let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
        source.setEventHandler {
            if ownsPath { unlink(path) }
            exit(0)
        }
        source.resume(); return source
    }
    defer { signals.forEach { $0.cancel() } }
    log("Serving \(identity.fingerprint) (\(identity.name)) at \(path)")
    while true {
        let client = accept(fd, nil, nil)
        if client < 0 {
            if errno == EINTR { continue }
            throw AgentError("accept() failed")
        }
        // Authenticate before reserving a slot or reading any agent requests.
        guard peerHasUID(client, geteuid()) else { Darwin.close(client); continue }
        guard slots.wait(timeout: .now()) == .success else { Darwin.close(client); continue }
        DispatchQueue.global().async {
            defer { slots.signal() }
            serveClient(client, identity)
        }
    }
}

let usage = """
Usage:
  sc-agent --list
  sc-agent --key SHA256:... --socket /absolute/private-directory/agent.sock
"""
do {
    let args = Array(CommandLine.arguments.dropFirst())
    if args == ["--list"] {
        let keys = try identities()
        for key in keys { print("\(key.fingerprint)\t\(key.name)") }
        if keys.isEmpty { log("No usable P-384 CryptoTokenKit identities found.") }
    } else if args.count == 4 && args[0] == "--key" && args[2] == "--socket" {
        let matches = try identities().filter { $0.fingerprint == args[1] }
        guard let key = matches.first else { throw AgentError("No matching P-384 CryptoTokenKit identity") }
        try serve(args[3], key)
    } else { throw AgentError(usage) }
} catch {
    log("Error: \(error)"); exit(1)
}
