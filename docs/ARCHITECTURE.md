# Architecture

LocalEncrypt is a single Swift package with three layers. The app and the CLI are thin shells
over the same libraries, so they behave the same and share one configuration.

```
┌────────────────────────┐   ┌────────────────────────┐
│ LocalEncrypt.app       │   │ lenc (CLI)             │   user interfaces
│ SwiftUI, macOS 14+     │   │ swift-argument-parser  │
└───────────┬────────────┘   └───────────┬────────────┘
            │                            │
┌───────────▼────────────────────────────▼────────────┐
│ LocalEncryptSystem  (macOS)                         │   OS integration
│ Keychain · DiskManager (diskutil) · VaultManager    │
│ (hdiutil) · watchers · AutomationEngine · LaunchAgent│
└───────────┬─────────────────────────────────────────┘
            │
┌───────────▼─────────────────────────────────────────┐
│ LocalEncryptCore  (macOS, iOS, Linux)               │   portable engine
│ format · crypto · streams · archive · passwords ·   │
│ configuration · activity log                        │
└─────────────────────────────────────────────────────┘
```

## Targets

| Target | Platforms | Purpose |
|---|---|---|
| `LocalEncryptCore` | macOS, iOS, Linux | Everything about `.lenc` files, keys, passwords and settings. No UI, no AppKit, no subprocesses. |
| `LocalEncryptSystem` | macOS (types compile everywhere) | Keychain, disks, vaults, file-system and power events, automation, the login agent. |
| `lenc` | macOS, Linux | The command-line tool. macOS-only command groups are compiled conditionally. |
| `LocalEncrypt` | macOS | The SwiftUI app. Declared only when building on macOS. |
| `LocalEncryptCoreTests` | macOS, Linux | Unit tests, plus opt-in macOS integration tests. |

## LocalEncryptCore

| Folder | Contents |
|---|---|
| `Format/` | `Bytes` (byte readers and writers, secure random, zeroisation, base64url), `Header` (key slots and the authenticated header), `ChunkStream` (STREAM encrypting sink and decrypting source), `Streams` (byte source and sink abstractions, `OperationControl` for progress and cancel), `Metadata`, `Armor` |
| `Crypto/` | `KeyDerivation` (scrypt, HKDF, strength presets), `PayloadCipher` (AES-GCM / ChaCha20-Poly1305 chunks, key wrapping) |
| `Keys/` | `Recipient`, `Identity`, key text encoding, `KeyFile`, the `IdentityStore` protocol and its file-based implementation |
| `Engine/` | `LocalEncryptor`, the public API (encrypt, decrypt, verify, inspect, rekey for files, folders, data, text and streams), and `Credentials` (options and key-slot creation and unlocking) |
| `Archive/` | The streaming folder archive: a planner, a writer, and a safe extractor with a dry-run mode |
| `Files/` | POSIX helpers (`O_EXCL`, `O_NOFOLLOW`, `F_FULLFSYNC`, `renamex_np`), atomic file and directory writers, secure delete |
| `Passwords/` | Policy, strength estimation, generator, recovery keys |
| `Config/` | `Configuration` (preferences, contacts, vaults, disk rules, watch folders) with tolerant decoding, `ConfigurationStore` (locked atomic JSON, 0600), `ActivityLog` (JSON lines) |

### Data flow: encrypting a file

```
input file ─▶ FileHandleSource ─▶ [metadata ‖ content] ─▶ EncryptingSink (STREAM chunks)
                                                             │
                     header (slots + MAC) ───────────────────┤
                                                             ▼
                                      AtomicFileWriter (temp file → fsync → rename, no clobber)
```

Decryption mirrors this. `DecryptingSource` reads one chunk ahead so that it knows which chunk is
final, and authenticates it before releasing any plaintext. Output goes to an atomic writer
that is committed only after the final chunk and the end of the file have been checked. Folders
go through `ArchiveWriter` and `ArchiveExtractor` on top of the same streams.

### Errors

All failures are `LocalEncryptError` values with user-facing descriptions (for example
`wrongCredentials`, `integrityCheckFailed`, `truncated` or `unsafePath`). The CLI maps them to
exit codes and the app shows them in banners and job rows. `LocalEncryptError.wrap(_:)` turns
foreign errors into `.io` or `.system`.

## LocalEncryptSystem

- **Keychain:** generic-password items in the login keychain. `KeychainIdentityStore` stores
  key pairs. `IdentityStores.makeDefault()` picks the Keychain, or a file when
  `LOCALENCRYPT_KEYSTORE` is set.
- **DiskManager:** parses `diskutil apfs list -plist`, `diskutil info -plist` and
  `diskutil list -plist external physical` into `DiskVolume`s. Runs encrypt, unlock, lock,
  erase, eject and decrypt with passphrases on stdin.
- **VaultManager:** `hdiutil create`, `attach`, `detach`, `chpass`, `isencrypted` and `info`
  for AES-256 APFS sparse bundles.
- **Watchers:** `DiskWatcher` (DiskArbitration, debounced), `SystemEvents` (sleep, wake,
  screen lock and session notifications, idle time), `FolderWatchService` (a DispatchSource on
  each watch folder, with a file-stability check before encrypting).
- **AutomationEngine:** applies the rules from `Configuration` on its own serial queue. It is
  used by both the app and `lenc agent run`. `LaunchAgent` installs and removes
  `~/Library/LaunchAgents/com.localencrypt.agent.plist`.
- **ProcessRunner:** runs a subprocess with stdin, timeouts and captured output. It ignores
  SIGPIPE so a tool that exits early cannot kill the caller.

## The app

- `LocalEncryptApp` declares a `Window` (the main window), `Settings`, and a `MenuBarExtra`.
  `AppDelegate` handles opened files and the Services menu.
- `AppModel` (`@Observable`, main actor) is the single source of UI state: navigation,
  configuration, identities, volumes, vault status, the activity log, background jobs and the
  app lock. All blocking work (encryption, `diskutil`, `hdiutil`) runs in detached tasks and
  reports back on the main actor.
- `Job` models a cancellable operation with progress. Views show jobs with `JobList` and `JobRow`.
- Views live in `Sources/LocalEncryptApp/Views`, one file per sidebar page, plus shared
  `Components`, `Sheets`, `TourView`, `MenuBarView` and `SettingsView`.
- The welcome tour's completion is stored in `UserDefaults` (`hasCompletedTour`). Everything
  else lives in the shared configuration file, so the app and the CLI always agree.
- Automation runs in the app only when the login agent is not installed, so the two never
  duplicate work.

## The CLI

- `Lenc.swift` defines the root command, grouped help, the overview, `intro`, `demo` and `guide`.
- `FileCommands.swift`, `KeyCommands.swift` and `MacCommands.swift` hold the commands.
  `Common.swift` holds the shared option groups (`LockOptions`, `UnlockOptions`,
  `OutputOptions`, `PasswordInput`), exit-code mapping and recipient resolution.
- `Terminal.swift` handles colours (respecting `NO_COLOR` and non-TTY output), secure password
  prompts on `/dev/tty`, confirmations and progress lines on stderr.

## Design principles

1. **Never lose data.** Write to a temporary file and rename atomically. Never overwrite unless
   asked. Delete originals only after verification. Fail closed and leave nothing behind.
2. **Never trust input.** Validate every length, count and parameter before use. Bound memory.
   Make archive extraction confinement-safe.
3. **Use the platform's crypto.** CryptoKit, swift-crypto, APFS and disk images. Implement no
   primitives.
4. **Explain everything.** Every option has a plain-language explanation in the app and the CLI.
   Errors say what to do next.
5. **One engine, two interfaces.** Anything the app can do, `lenc` can do, and the other way round.
