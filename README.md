# LocalEncrypt

**Private, local encryption for your Mac: files, folders, messages, vaults and disks.**
No accounts, no cloud, no network access. Everything happens on your machine.

LocalEncrypt comes in two forms that share one engine and one set of settings:

- **LocalEncrypt.app**, a full macOS app with drag-and-drop, a menu bar icon, Finder integration and a first-run welcome tour.
- **`lenc`**, a command-line tool that can do everything the app can, with a built-in introduction, demo and guides.

## What it does

| | |
|---|---|
| **Files & folders** | Encrypt anything into a single `.lenc` file with a password, a key file, a recovery key, or for specific people's public keys. Folders keep their structure, names, dates and permissions. |
| **Messages** | Turn text into a copy-and-paste encrypted block for any chat or e-mail. |
| **Vaults** | Encrypted drives stored as one file (AES-256 APFS disk images). Open, use like any drive, close. |
| **Disks** | Encrypt USB drives and SSDs with macOS's built-in APFS encryption. Unlock, lock and eject them. |
| **Automation** | Auto-unlock trusted disks on connect. Auto-lock disks and close vaults on sleep, screen lock or inactivity. Open vaults at login. Get offered encryption for new unencrypted disks. Auto-encrypt files dropped into watch folders. |
| **Keys** | X25519 key pairs kept in your Keychain, a contacts list with fingerprints, key files, and a password generator with a strength meter. |
| **Tools** | Inspect and verify `.lenc` files, change their password instantly, securely delete files, and review an activity log. |

## Quick start

### App

1. Download `LocalEncrypt.zip` from the latest CI run (or [build it yourself](docs/BUILDING.md)) and move `LocalEncrypt.app` to Applications.
2. Open it. A short welcome tour explains the basics and lets you try encryption safely. You can skip the tour and reopen it any time from **Help › Welcome Tour** (⇧⌘T).
3. Drag a file onto **Encrypt**, choose a password, and click **Encrypt**.

### Command line

```sh
# Install the bundled CLI once (or build it: swift build -c release --product lenc)
sudo ln -sf /Applications/LocalEncrypt.app/Contents/Resources/bin/lenc /usr/local/bin/lenc

lenc                              # first run: a friendly introduction
lenc demo                         # a safe live demonstration in a temporary folder
lenc encrypt report.pdf           # → report.pdf.lenc (asks for a password)
lenc decrypt report.pdf.lenc      # → report.pdf
lenc keys generate --name Me      # create your key pair
lenc encrypt -r alice photos/     # encrypt a folder for a contact
lenc disk list                    # see external disks and their status
lenc vault create ~/Private --size 20G
lenc lock                         # lock every disk and close every vault now
lenc help                         # every command, grouped
```

## Documentation

| Document | Contents |
|---|---|
| [User guide (app)](docs/GUI.md) | Every screen of the app, step by step |
| [Command line](docs/CLI.md) | Every `lenc` command, its options, examples and exit codes |
| [Security](docs/SECURITY.md) | Threat model, what is and isn't protected, cryptographic choices |
| [File format](docs/FILE_FORMAT.md) | Byte-level specification of `.lenc` files |
| [Architecture](docs/ARCHITECTURE.md) | How the code is organised and why |
| [Building & testing](docs/BUILDING.md) | Building the CLI and the app, running the tests, CI |
| [Roadmap](docs/ROADMAP.md) | The iOS app and other planned work |

## Requirements

- macOS 14 Sonoma or later (Apple silicon or Intel) for the app and the macOS-only features (vaults, disks, automation).
- The core engine and the file, message and key commands of `lenc` also build and run on Linux, so `.lenc` files can be opened there too.

## Security in one paragraph

File contents are encrypted with AES-256-GCM (or ChaCha20-Poly1305) in 256 KiB authenticated chunks using the STREAM construction. Any modification, truncation or reordering is detected, and nothing is written when a check fails. Passwords are hardened with scrypt (128 MiB per guess by default). Public-key encryption uses X25519 with HKDF-SHA256. The file header is authenticated with HMAC-SHA256. Cryptography comes from Apple CryptoKit (via swift-crypto), not hand-written primitives. Disks and vaults use Apple's own APFS and disk-image encryption. See [SECURITY.md](docs/SECURITY.md) for the full threat model, including the limits of secure deletion on SSDs.

## License

All rights reserved by the repository owner unless a license file says otherwise.
