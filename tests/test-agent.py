#!/usr/bin/env python3
"""OpenSSH integration test using an ephemeral software key, never a Keychain key."""
import os
import plistlib
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

source = Path(__file__).resolve().parents[1] / "sc-agent.swift"
# Reuse the actual implementation, replacing only the command-line entry point.
implementation = source.read_text().split("let usage =", 1)[0]
harness = r'''
// Exercise actual kernel peer credentials without requiring another user or root.
var pair: [Int32] = [-1, -1]
guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
    fatalError("test socketpair failed")
}
guard peerHasUID(pair[0], geteuid()),
      !peerHasUID(pair[0], geteuid() ^ 1),
      !peerHasUID(-1, geteuid()) else { fatalError("peer UID checks failed") }
pair.forEach { _ = Darwin.close($0) }
var error: Unmanaged<CFError>?
let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                           kSecAttrKeySizeInBits as String: 384]
guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error),
      let pub = SecKeyCopyPublicKey(key) else { fatalError("test key generation failed") }
// Test prompt parsing without opening a GUI, including hostile identity text.
let hostileName = "key\"\\\n'); throw new Error('injected'); //"
for (button, answer, allowed) in [("Approve", "yes", true), ("Approve", "no", false),
                                  ("Approve", "YES", false), ("Approve", " yes", false),
                                  ("Approve", "yes\\n", false), ("Approve", "", false),
                                  ("Cancel", "yes", false)] {
    let actual = try confirmSigning(hostileName, "SHA256:test", run: { script in
        guard !script.contains(hostileName) else { fatalError("Unescaped prompt text") }
        return try JSONSerialization.data(withJSONObject: ["buttonReturned": button, "textReturned": answer])
    })
    guard actual == allowed else { fatalError("Confirmation parsing failed") }
}
for output in [Data("{}".utf8), Data("null".utf8), Data("not JSON".utf8)] {
    do {
        if try confirmSigning("test", "SHA256:test", run: { _ in output }) {
            fatalError("Malformed prompt response approved")
        }
    } catch { /* Parse failures deny signing. */ }
}
do {
    _ = try confirmSigning("test", "SHA256:test", run: { _ in throw AgentError("cancelled") })
    fatalError("Prompt failure was ignored")
} catch { }

var confirmations = 0
var approved = false
var promptFails = false
let testIdentity = try Identity(key: key, publicKey: pub, name: "ephemeral-integration-test",
                               confirm: { name, fingerprint in
    guard name == "ephemeral-integration-test", fingerprint.hasPrefix("SHA256:") else {
        fatalError("Missing confirmation context")
    }
    confirmations += 1
    if promptFails { throw AgentError("prompt failed") }
    return approved
})
func signRequest(_ blob: Data, flags: UInt32 = 0) -> Data {
    var request = Wire(Data([13]))
    request.putString(blob); request.putString("test message"); request.put(flags)
    return request.data
}
_ = try testIdentity.reply(Data([11]))
_ = try testIdentity.reply(signRequest(Data()))
_ = try testIdentity.reply(signRequest(testIdentity.publicBlob, flags: 1))
guard confirmations == 0 else { fatalError("Non-signing request prompted") }
guard try testIdentity.reply(signRequest(testIdentity.publicBlob)) == Data([5]),
      confirmations == 1 else { fatalError("Denied signature succeeded") }
promptFails = true
do {
    _ = try testIdentity.reply(signRequest(testIdentity.publicBlob))
    fatalError("Prompt failure allowed signing")
} catch { }
promptFails = false
approved = true
for expected in 3...4 {
    guard try testIdentity.reply(signRequest(testIdentity.publicBlob)).first == 14,
          confirmations == expected else { fatalError("Signature did not require fresh approval") }
}
print("Confirmation tests passed (exact yes, cancellation/errors, validation, per-signature approval).")
do { try serve(CommandLine.arguments[1], testIdentity) }
// Expose startup failures to assertions without querying the system log store.
catch {
    FileHandle.standardError.write(Data(("Error: \(error)\n").utf8))
    exit(1)
}
'''


def frame(body):
    return struct.pack(">I", len(body)) + body


def read_exact(client, count):
    result = b""
    while len(result) < count:
        chunk = client.recv(count - len(result))
        assert chunk, "unexpected EOF"
        result += chunk
    return result


def reply(client):
    size = struct.unpack(">I", read_exact(client, 4))[0]
    return read_exact(client, size)


with tempfile.TemporaryDirectory(prefix="sc-agent-test-", dir="/tmp") as directory:
    root = Path(directory)
    swift = root / "main.swift"
    swift.write_text(implementation + harness)
    binary = root / "test-agent"
    subprocess.run(["swiftc", "-O", str(swift), "-o", str(binary)], check=True)
    sock = root / "agent.sock"
    process = subprocess.Popen([str(binary), str(sock)])
    try:
        for _ in range(200):
            if sock.exists():
                break
            assert process.poll() is None, "agent exited early"
            time.sleep(0.025)
        assert sock.exists(), "agent failed to start"
        assert sock.stat().st_mode & 0o777 == 0o700  # socket created under umask 0077
        env = dict(os.environ, SSH_AUTH_SOCK=str(sock))
        public = subprocess.check_output(["ssh-add", "-L"], env=env, text=True)
        assert public.startswith("ecdsa-sha2-nistp384 "), public
        public_file = root / "identity.pub"
        public_file.write_text(public)
        subprocess.run(["ssh-keygen", "-lf", str(public_file)], check=True)
        # OpenSSH asks the agent to sign random data, then verifies the signature.
        subprocess.run(["ssh-add", "-T", str(public_file)], env=env, check=True, timeout=10)
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(5)
            client.connect(str(sock))
            # Unsupported operations and malformed requests must fail, not disconnect.
            for body in [b"\x11", b"\x0d", b"\x0bextra"]:
                client.sendall(frame(body))
                assert reply(client) == b"\x05"
            # Fragment a frame and pipeline another frame on the same connection.
            packet = frame(b"\x0b")
            client.sendall(packet[:2])
            client.sendall(packet[2:] + packet)
            assert reply(client)[0] == 12
            assert reply(client)[0] == 12
            # A held-open client must not block other SSH clients.
            subprocess.run(["ssh-add", "-T", str(public_file)], env=env, check=True, timeout=10)
        # A duplicate must fail without disturbing the current listener.
        contender = subprocess.run([str(binary), str(sock)], capture_output=True, text=True, timeout=5)
        assert contender.returncode != 0 and "socket lock" in contender.stderr, contender.stderr
        subprocess.run(["ssh-add", "-T", str(public_file)], env=env, check=True, timeout=10)

        # SIGKILL leaves a stale socket; a fresh agent must recover automatically.
        process.kill()
        process.wait(timeout=5)
        assert sock.exists(), "SIGKILL unexpectedly removed socket"
        old_inode = sock.stat().st_ino
        process = subprocess.Popen([str(binary), str(sock)])
        for _ in range(200):
            if sock.exists() and sock.stat().st_ino != old_inode:
                break
            assert process.poll() is None, "restart failed"
            time.sleep(0.025)
        assert process.poll() is None
        public_file.write_text(subprocess.check_output(["ssh-add", "-L"], env=env, text=True, timeout=5))
        subprocess.run(["ssh-add", "-T", str(public_file)], env=env, check=True, timeout=10)
        print("OpenSSH integration passed (list, sign/verify, framing, concurrent clients, crash recovery).")
    finally:
        process.terminate()
        process.wait(timeout=5)
    assert not sock.exists(), "socket was not cleaned up"
    assert Path(str(sock) + ".lock").exists(), "lock file must remain to avoid inode races"

    def refused(message):
        result = subprocess.run([str(binary), str(sock)], capture_output=True, text=True, timeout=5)
        assert result.returncode != 0 and message in result.stderr, result.stderr

    # chmod 0700 alone must not make an ACL-bearing directory acceptable.
    # Both granting and deny-only ACLs are rejected by the conservative policy.
    lock = Path(str(sock) + ".lock")
    lock_inode = lock.stat().st_ino
    for acl in ["everyone allow read,write,execute,file_inherit,directory_inherit",
                "everyone deny delete"]:
        subprocess.run(["chmod", "+a", acl, str(root)], check=True)
        try:
            subprocess.run(["chmod", "700", str(root)], check=True)
            assert root.stat().st_mode & 0o777 == 0o700
            refused("no extended ACL entries")
            assert not sock.exists(), "ACL rejection must precede socket creation"
            assert lock.stat().st_ino == lock_inode
        finally:
            subprocess.run(["chmod", "-N", str(root)], check=True)
    # Removing the ACL restores normal startup, without touching the lock file.
    process = subprocess.Popen([str(binary), str(sock)])
    try:
        for _ in range(200):
            if sock.exists():
                break
            assert process.poll() is None, "agent exited after ACL removal"
            time.sleep(0.025)
        assert sock.exists()
        subprocess.run(["ssh-add", "-L"], env=env, check=True, timeout=5,
                       stdout=subprocess.DEVNULL)
    finally:
        process.terminate()
        process.wait(timeout=5)
    assert not sock.exists()
    print("Access checks passed (peer UID match/mismatch/error, ACL rejection and recovery).")

    # Never delete a regular file, symlink, or somebody else's active listener.
    sock.write_text("do not remove")
    refused("non-socket")
    assert sock.read_text() == "do not remove"
    sock.unlink()
    target = root / "target"
    target.write_text("preserve target")
    sock.symlink_to(target)
    refused("non-socket")
    assert sock.is_symlink() and target.read_text() == "preserve target"
    sock.unlink()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(sock))
        listener.listen(4)
        inode = sock.stat().st_ino
        refused("Socket is active")
        assert sock.stat().st_ino == inode
    sock.unlink()
    # Do not follow a symlink used as a lock file, either.
    lock = Path(str(sock) + ".lock")
    lock.unlink()
    lock.symlink_to(target)
    refused("Cannot open socket lock")
    assert target.read_text() == "preserve target"
    print("Socket safety checks passed (duplicate, active listener, files, symlinks).")

    # Real launchd activation: connections start the job, and restart/termination
    # must preserve launchd's listener rather than unlinking or rebinding it.
    domain = f"gui/{os.getuid()}"
    if subprocess.run(["launchctl", "print", domain], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode != 0:
        print("SKIP launchd integration: no GUI launchd domain available.")
    else:
        label = f"local.sc-agent.test.{os.getpid()}"
        service = f"{domain}/{label}"
        activated = root / "activated.sock"
        stderr = root / "launchd.stderr"
        plist = root / "agent.plist"
        plist.write_bytes(plistlib.dumps({
            "Label": label,
            "ProgramArguments": [str(binary), str(activated)],
            "Sockets": {"LocalSock": {"SockPathName": str(activated),
                                      "SockPathMode": 0o600,
                                      "SockType": "stream"}},
            "StandardErrorPath": str(stderr),
        }))
        subprocess.run(["launchctl", "bootstrap", domain, str(plist)], check=True)
        try:
            inode = activated.stat().st_ino
            activated_env = dict(os.environ, SSH_AUTH_SOCK=str(activated))

            def check_activated():
                public_file.write_text(subprocess.check_output(
                    ["ssh-add", "-L"], env=activated_env, text=True, timeout=10))
                subprocess.run(["ssh-add", "-T", str(public_file)],
                               env=activated_env, check=True, timeout=10)
                assert activated.stat().st_ino == inode, "launchd socket was replaced"
                assert not Path(str(activated) + ".lock").exists()

            check_activated()
            subprocess.run(["launchctl", "kill", "SIGTERM", service], check=True)
            time.sleep(0.5)
            assert activated.exists(), "agent unlinked launchd's socket on SIGTERM"
            subprocess.run(["launchctl", "kickstart", "-k", service], check=True)
            check_activated()
            assert not stderr.exists() or not stderr.read_text(), stderr.read_text()
            print("Launchd integration passed (activation, signing, termination, restart, socket ownership).")
        finally:
            if stderr.exists() and stderr.read_text():
                print(stderr.read_text())
            subprocess.run(["launchctl", "bootout", service], check=True)
