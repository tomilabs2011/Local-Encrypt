# Security

This document describes what LocalEncrypt protects, against whom, how, and where the limits
are. If you find a security problem, please report it privately to the repository owner
instead of opening a public issue.

## Summary

| Feature | Protection |
|---|---|
| `.lenc` files and messages | AES-256-GCM or ChaCha20-Poly1305 (STREAM, 256 KiB chunks), a random 256-bit key per file, an HMAC-SHA256-authenticated header |
| Passwords | scrypt: 128 MiB per guess by default (up to 1 GiB), NFC-normalised |
| Public keys | X25519 + HKDF-SHA256, one fresh ephemeral key per file and recipient |
| Vaults | Apple disk images, AES-256 (`hdiutil -encryption AES-256`), APFS |
| Disks | Apple APFS encryption (AES-XTS), via `diskutil apfs encryptVolume` |
| Stored secrets | Your login Keychain (key pairs, saved disk and vault passwords) |
| Network | None. LocalEncrypt never opens a network connection. |

All cryptography comes from Apple CryptoKit (on Linux, swift-crypto with the same API backed
by BoringSSL). scrypt comes from swift-crypto's `_CryptoExtras` (BoringSSL). LocalEncrypt
implements no cryptographic primitive itself.

## Threat model

### What LocalEncrypt protects against

- **Someone who gets the files**, for example from a stolen USB drive, a cloud account, a
  backup, an e-mail attachment or a lost laptop without FileVault. Without the password, a key
  file or a private key, the contents, the folder structure and (with "hide name") the
  original names stay confidential. The approximate size of the data is visible.
- **Tampering.** Every chunk and the header are authenticated. A modified, truncated, extended
  or reordered file is rejected, and nothing is written. Decryption never produces partial or
  attacker-controlled output.
- **Password guessing.** scrypt makes every guess cost the configured memory and time.
  A weak password is still weak, though, which is why the app and the CLI refuse very weak
  passwords unless you explicitly allow them.
- **Malicious `.lenc` files.** Readers refuse scrypt parameters that would exhaust memory,
  oversized metadata, and archive entries that could escape the destination folder or write
  through symlinks. Decryption into an existing file only happens when you ask for it.
- **A stolen, locked or switched-off Mac**, together with FileVault for the internal disk and
  automatic locking for external disks and vaults.

### What it does not protect against

- **Malware or an attacker running as you on an unlocked Mac.** They can read files while
  they are decrypted, read open vaults and unlocked disks, log your keystrokes, and use your
  Keychain. No encryption tool can fix a compromised computer.
- **Weak or reused passwords.** Use the generator, or a long passphrase.
- **Forgotten secrets.** There is no backdoor and no recovery service. Use a recovery key, keep
  a backup of your private key, and save vault and disk passwords in a password manager.
- **Metadata outside the file.** The `.lenc` file's own size, timestamps and location are
  visible. With "hide name" off, the encrypted file's name reveals the original name.
- **Traffic analysis of messages**, and anything about how you send files.

## Design notes

### Key hierarchy

```
password ──scrypt──▶ KEK ─┐
key file ──HKDF──────▶ KEK ─┼─ unwraps ─▶ file key (random, 256-bit) ─┬─HKDF─▶ header MAC key
X25519 ──ECDH+HKDF───▶ KEK ─┘                                        └─HKDF─▶ payload key (+ random salt)
```

- A random file key means that changing a password, or adding and removing recipients,
  only rewrites the small header (`lenc passwd`, `lenc rekey`), and no two files share a
  payload key.
- Each key slot wraps the file key with ChaCha20-Poly1305 under a KEK that is unique to that
  slot, with the slot type bound into the AAD.
- The header MAC is checked as soon as the file key is recovered, so a reader never acts on
  modified parameters, slots or salts.
- Recipient slots do not identify the recipient. To someone who only has the file, a file
  encrypted for Alice cannot be linked to Alice's public key.

### Chunked authenticated encryption

The payload uses the STREAM construction: each chunk's nonce contains a 64-bit counter and a
"final chunk" flag. This allows streaming files of any size in constant memory, while
detecting removal, duplication, reordering and truncation of chunks. Decrypted data is
written to a temporary file, which is renamed to its final name only after the final chunk
has authenticated. If anything fails, the temporary file is removed.

### Passwords

- Passwords are normalised to Unicode NFC, so the same password typed on different keyboards
  or systems works everywhere.
- Hardening levels: Fast (32 MiB), Standard (128 MiB, the default), Strong (512 MiB) and
  Maximum (1 GiB). Each level is roughly 4× more expensive to attack than the one before.
- The strength meter estimates entropy and penalises common passwords, sequences and
  repetition. Passwords rated "very weak", or shorter than 8 characters, are refused unless you
  pass `--allow-weak` or tick "Allow weak passwords".
- Recovery keys are 30 symbols from a 32-symbol alphabet (150 bits). Case, spaces and dashes
  are ignored when they are typed.
- Interactive password prompts read from `/dev/tty` with echo off. Passwords are never
  accepted as command-line arguments, because those are visible to other processes. Scripts
  can use `--password-stdin` or `--password-file`.

### Writing files safely

- Outputs are written to a temporary file in the destination folder and moved into place
  atomically, never overwriting an existing file unless `--force` or "overwrite" is chosen.
- "Delete originals" first encrypts, then re-reads and authenticates the entire output, and
  only then deletes the original.
- Extracted files are created with `O_EXCL | O_NOFOLLOW` inside directories that the same
  extraction created, so a hostile archive cannot overwrite existing files or write outside
  the destination.

### Keys and saved passwords

- Private keys, and the disk and vault passwords you choose to save, are stored as generic
  passwords in your login Keychain (`com.localencrypt.identity`, `.disk`, `.vault`).
- Exported private keys are written with owner-only permissions (0600).
- Clipboard copies of decrypted text and passwords are marked with the
  `org.nspasteboard.ConcealedType` convention, so clipboard history apps skip them.

### Disks and vaults

LocalEncrypt does not reimplement disk encryption. It drives `diskutil` and `hdiutil`, so your
disks and vaults stay readable by macOS itself, even without LocalEncrypt. Passwords are
passed on standard input (`-stdinpassphrase`, `-stdinpass`), never as arguments.
Erasing a disk always asks for confirmation (in the CLI, by typing `ERASE`) and is refused for
internal disks.

### App lock

"Require Touch ID or password to open LocalEncrypt" uses `LocalAuthentication`. It stops
someone at your unlocked Mac from casually using the app. It is **not** a cryptographic
barrier: the Keychain items are protected by your macOS login, not by the app lock. Always
lock your Mac (⌃⌘Q) when you step away.

### Activity log

The log records events such as "Encrypted report.pdf" or "Locked disk Backup". It never
contains passwords, keys or file contents. It is stored locally next to the settings and can
be turned off or cleared.

## Secure deletion

`lenc shred` and "Securely delete" overwrite a file with random data, flush it to the device
(`F_FULLFSYNC`), and delete it. On **SSDs and APFS** this cannot be guaranteed to destroy the
old data: SSDs remap writes (wear levelling), APFS is copy-on-write, and snapshots, Time
Machine or cloud sync may hold copies. It does defeat ordinary undelete tools. The reliable
approach is to keep sensitive data encrypted from the moment it is created: turn on FileVault,
and work inside a vault.

## Known limitations

- Folder encryption stores regular files, folders and symlinks. Extended attributes, resource
  forks, ACLs and hard links are not preserved. Sockets and device files are skipped and
  reported.
- Armored text is limited to 64 MiB. Use binary `.lenc` files for anything larger.
- Encrypted APFS disks can only be read on a Mac.
- The unsigned development build cannot use Keychain access groups. Keys are stored in the
  login keychain, readable by any app you allow to access them.

## Verification

- Unit tests cover published scrypt test vectors (RFC 7914), every header byte being
  authenticated, truncation, extension and reordering of chunks, malicious scrypt parameters,
  malicious archives (path traversal, symlink escapes, duplicates), wrong credentials leaving
  no output, and round trips across chunk boundaries for both ciphers.
- Integration tests on macOS CI create, open, close and re-password real vaults, and encrypt,
  lock and unlock a real APFS volume on a disk image.
- A CLI smoke test runs dozens of end-to-end scenarios with the real `lenc` binary on macOS and Linux.
