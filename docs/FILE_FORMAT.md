# The `.lenc` file format, version 1

This document specifies `.lenc` files completely enough to write an independent
implementation. All integers are **big-endian** and unsigned unless stated otherwise.
`||` means concatenation. HKDF is HKDF-SHA256 (RFC 5869). Strings used as HKDF `info`
are ASCII without a terminator.

## Overview

```
┌──────────────────────────── header (authenticated with HMAC) ───────────────────────────┐
│ "LENC" │ version │ cipher │ chunkLog2 │ slotCount │ slot… │ payloadSalt (32) │ MAC (32) │
└──────────────────────────────────────────────────────────────────────────────────────────┘
┌──────────────────────────── payload (STREAM, AEAD chunks) ──────────────────────────────┐
│ chunk 0 │ chunk 1 │ … │ final chunk                                                     │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

Every file has a random 32-byte **file key**. Key slots wrap the file key once for each way
of unlocking the file (a password, a key file, a public key…). The file key authenticates
the header and derives the payload key.

## Header

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `4C 45 4E 43` ("LENC") |
| 4 | 1 | Format version: `0x01` |
| 5 | 1 | Cipher: `0x01` AES-256-GCM, `0x02` ChaCha20-Poly1305 |
| 6 | 1 | `chunkLog2`: plaintext chunk size is 2^chunkLog2 bytes. Valid range 12–22 (4 KiB–4 MiB). Default 18 (256 KiB). |
| 7 | 1 | `slotCount`: 1–32 |
| 8 | … | `slotCount` key slots |
| | 32 | `payloadSalt`, random |
| | 32 | `headerMAC` |

### Key slot encoding

```
type (1) || length (2) || body (length bytes, at most 1024)
```

Readers must skip slots of unknown type, keep them when rewriting a file, and use them for
the MAC like any other slot.

### Wrapping the file key (all slot types)

```
wrapped (48) = ChaCha20-Poly1305(key = KEK, nonce = 12 zero bytes,
                                 aad = "LocalEncrypt v1 key slot" || type, plaintext = fileKey)
             = ciphertext (32) || tag (16)
```

A zero nonce is safe because each KEK is unique to its slot: it comes from a fresh random
salt or a fresh ephemeral key, and it wraps exactly one message.

### Slot type `0x01`: password

| Size | Field |
|---|---|
| 1 | flags. Bit 0 set means a key file is also required. Other bits must be zero. |
| 1 | scrypt log2(N) |
| 1 | scrypt r |
| 1 | scrypt p |
| 32 | salt |
| 48 | wrapped file key |

```
pw       = UTF-8 of the password in Unicode Normalization Form C (NFC)
stretched = scrypt(pw, salt, N = 2^logN, r, p, dkLen = 32)
KEK       = stretched                                   (flag bit 0 clear)
KEK       = HKDF(ikm = stretched || SHA-256(keyFile),   (flag bit 0 set)
                 salt = salt, info = "LocalEncrypt v1 password+keyfile", L = 32)
```

Before running scrypt, readers must reject parameters outside these limits, so a hostile
file cannot exhaust memory: `10 ≤ logN ≤ 20`, `1 ≤ r ≤ 32`, `1 ≤ p ≤ 8`, and
`128 · r · 2^logN ≤ 1 GiB`. LocalEncrypt writes `r = 8`, `p = 1` and `logN` of 15 (fast),
17 (standard), 19 (strong) or 20 (maximum).

### Slot type `0x02`: X25519 recipient

| Size | Field |
|---|---|
| 32 | ephemeral public key |
| 48 | wrapped file key |

```
shared = X25519(ephemeral secret, recipient public)  — reject if all 32 bytes are zero
KEK    = HKDF(ikm = shared, salt = ephemeralPublic || recipientPublic,
              info = "LocalEncrypt v1 x25519", L = 32)
```

The recipient is not named in the slot. A reader tries each of its identities.

### Slot type `0x03`: key file

| Size | Field |
|---|---|
| 32 | salt |
| 48 | wrapped file key |

```
KEK = HKDF(ikm = SHA-256(key file contents), salt = salt, info = "LocalEncrypt v1 keyfile", L = 32)
```

Key files must be between 16 bytes and 64 MiB.

### Header MAC

```
macKey    = HKDF(ikm = fileKey, salt = empty, info = "LocalEncrypt v1 header", L = 32)
headerMAC = HMAC-SHA256(macKey, every header byte from offset 0 up to and including payloadSalt)
```

Once a slot yields a candidate file key, the reader must verify the MAC before using that
key. A MAC failure is reported as a corrupt header, not as a wrong password.

## Payload

```
payloadKey = HKDF(ikm = fileKey, salt = payloadSalt, info = "LocalEncrypt v1 payload", L = 32)
```

The plaintext stream is split into chunks of exactly `chunkSize = 2^chunkLog2` bytes. The
last chunk holds between 1 and `chunkSize` bytes, so a stream whose length is a multiple of
`chunkSize` ends with a full final chunk. Chunk *i* is sealed with:

```
nonce (12) = 0x00 0x00 0x00 || i (8 bytes, big-endian) || finalFlag (0x01 for the last chunk, else 0x00)
sealed     = AEAD(payloadKey, nonce, plaintext chunk, aad = empty) = ciphertext || tag (16)
```

This is the STREAM construction (Hoang, Reyhanitabar, Rogaway and Vizár, 2015).
Truncation, extension and reordering of chunks are all detected, because the counter and the
final flag are bound into every nonce. Readers must fail if:

- any chunk fails authentication;
- the stream ends without a chunk that authenticates as final;
- any bytes follow the final chunk;
- the counter would overflow.

### Plaintext layout

```
metadataLength (4) || metadata (JSON, UTF-8, 1–65536 bytes) || content
```

`metadata` is a JSON object with sorted keys:

| Key | Type | Meaning |
|---|---|---|
| `kind` | string | `"file"`, `"directory"` or `"text"` |
| `name` | string? | Original file or folder name. Readers must sanitise it to one safe path component. |
| `size` | number? | Content size in bytes (files), or total bytes (folders) |
| `modified` | number? | Modification time, seconds since 1970 |
| `permissions` | number? | POSIX mode bits. Readers mask them with `0o777`. |
| `itemCount` | number? | Number of entries (folders) |
| `creator` | string? | Writer version, e.g. `"1.0.0"` |

Unknown keys must be ignored. For `file` and `text`, `content` holds the raw bytes. For
`directory`, `content` is an archive.

### Folder archive

```
entry := type (1) || pathLength (2) || path (UTF-8, relative, "/"-separated)
         || mode (2) || mtime (8, signed seconds)
         || [type 0x02 file:    size (8) || size bytes of content]
         || [type 0x03 symlink: targetLength (2) || target]
end   := 0x00
```

Types: `0x01` directory, `0x02` regular file, `0x03` symbolic link. A parent always comes
before its contents. Writers never follow symlinks.

Readers extracting an archive must reject:

- absolute paths, empty paths, and the components `.` and `..`;
- NUL bytes and paths that are not valid UTF-8;
- duplicate entries;
- entries whose parent is not a directory created by this same extraction, so nothing is ever
  written through a pre-existing directory or a symlink;
- empty symlink targets.

Readers must create files exclusively (`O_EXCL | O_NOFOLLOW`), create symlinks only after every
file and directory exists, and mask modes with `0o777`. Symlink targets are recreated exactly
as stored, as `tar` does. They are never followed during extraction, so a hostile link cannot
redirect where data is written. Any bytes after the end marker are an error.

## Armored form

For text channels, a complete binary `.lenc` file can be wrapped as:

```
-----BEGIN LOCALENCRYPT MESSAGE-----
<standard Base64 of the binary file, 64 characters per line>
-----END LOCALENCRYPT MESSAGE-----
```

Readers ignore whitespace and text outside the markers. Armored input is limited to 64 MiB.

## Key text formats

```
public key:  "lenc-pub-" || base64url-nopad( X25519 public key (32) || checksum (4) )
secret key:  "lenc-sec-" || base64url-nopad( X25519 private key (32) || checksum (4) )
checksum   = first 4 bytes of SHA-256(prefix || key)
fingerprint = first 8 bytes of SHA-256(public key), hex, uppercase, grouped as XXXX-XXXX-XXXX-XXXX
```

## Versioning

A reader must refuse versions it does not know. Incompatible changes increase the version
byte. New key slot types do not need a new version, because old readers skip unknown slots
and new readers can use them.
