# Roadmap

## Done (1.0)

- `.lenc` format v1, the encryption engine, folder archives, armored messages
- Passwords, key files, recovery keys, X25519 public keys, rekeying
- macOS app: every feature, welcome tour, menu bar, Services, app lock
- Vaults (encrypted disk images) and external disk encryption with auto unlock and lock
- Watch folders and the background agent
- `lenc` CLI with feature parity, introduction, demo and guides
- CI on macOS (including real vault and disk tests) and Linux

## Next: iOS & iPadOS app

The core engine (`LocalEncryptCore`) already builds for iOS 17+: it uses only Foundation,
CryptoKit (via swift-crypto) and POSIX file APIs, and `Package.swift` declares the iOS platform.
The plan:

1. **Xcode project** with an iOS app target that depends on the `LocalEncryptCore` package
   product. A SwiftPM executable cannot produce an iOS app bundle.
2. **Files integration:** a document-based app for `.lenc` (`UTExportedTypeDeclarations`
   are already defined), plus "Open in LocalEncrypt" and a Share extension that encrypts or
   decrypts files from any app.
3. **Keys:** an `IdentityStore` backed by the data-protection Keychain
   (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, optionally `.biometryCurrentSet`), with
   iCloud Keychain sync as an opt-in.
4. **Messages:** an action extension for encrypting and decrypting selected text.
5. **Vaults on iOS:** iOS cannot mount disk images, so an iOS "vault" would be an encrypted
   folder of `.lenc` files with a built-in viewer. Disk encryption does not apply on iOS.
6. **Face ID app lock** using the same `LocalAuthentication` flow as the Mac app.

Files are fully compatible between platforms, so a `.lenc` file made on a Mac opens on iPhone and
the other way round.

## Later

- Sign and notarize release builds in CI; Homebrew cask and formula
- Finder Sync extension with badges for `.lenc` files and vault folders
- Quick Look preview of `.lenc` metadata (how a file is locked)
- Hardware security keys (YubiKey / Secure Enclave) as key slots
- Optional padding to hide exact file sizes
- Preserving extended attributes and resource forks in folder archives
- Localisation
