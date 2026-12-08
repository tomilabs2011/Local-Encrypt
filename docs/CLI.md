# `lenc` — the LocalEncrypt command line

`lenc` does everything the app does, from Terminal and scripts. It shares the app's
settings, contacts, vaults, disk rules, watch folders, Keychain keys and activity log.

```
lenc                     first run: introduction; afterwards: an overview of everyday commands
lenc intro               the introduction again (aliases: welcome, tour)
lenc demo [--fast]       a safe live demonstration in a temporary folder
lenc guide <topic>       short guides: files, text, keys, vaults, disks, automation, security
lenc help [command]      every command, grouped; or details and examples for one command
lenc <command> --help    the same as lenc help <command>
lenc --version
```

Commands have short aliases (`lenc e` = `lenc encrypt`, `lenc d` = `lenc decrypt`), and
subcommands accept `ls`/`rm` where it makes sense.

---

## Files & folders

### `lenc encrypt <path>…` (aliases `enc`, `e`)

Encrypts each file or folder into a `.lenc` file next to it. A folder becomes a single
`.lenc` file that holds its whole tree. Use `-` to read from standard input.

**How it can be unlocked.** Combine as many as you like. Any one of them opens the file.

| Option | Meaning |
|---|---|
| `-p, --password` | Lock with a password, asked for securely. This is the default when nothing else is chosen. |
| `-r, --recipient <key>` | Encrypt for a person: a public key (`lenc-pub-…`), a contact's name, one of your key names, or a file of public keys. Repeatable. |
| `--to-self` | Encrypt for your own key(s) in the Keychain, so you can open the file without a password. |
| `--keyfile <file>` | A key file that alone can unlock the file. Repeatable. |
| `--require-keyfile <file>` | Two-factor: the password works only together with this key file. |
| `--recovery-key` | Also add a random recovery key. It is printed once, so store it safely. |
| `--strength <level>` | Password hardening: `fast`, `standard` (default), `strong`, `maximum`. |
| `--cipher <aes\|chacha>` | AES-256-GCM (default) or ChaCha20-Poly1305. |
| `--allow-weak` | Accept a password the strength check rejects. Not recommended. |
| `--password-stdin` / `--password-file <f>` / `--password-env` | Non-interactive passwords for scripts. `--password-env` reads `LENC_PASSWORD`. |

**Other options**

| Option | Meaning |
|---|---|
| `--hide-name` | Give the encrypted file a random name. The real name is restored on decryption. |
| `--shred`, `--delete-original` | Securely delete each original, but only after its encrypted copy has been re-read and verified. |
| `--armor` | Write ASCII text instead of binary, for e-mail or chat (inputs up to 64 MiB). |
| `-o, --output <path>` | Output file. Only with a single input. `-` means standard output. |
| `--output-dir <folder>` | Write results into this folder. |
| `-f, --force` | Overwrite existing files. |
| `--keep-both` | If the destination exists, choose a new name such as `Report 2.pdf.lenc`. |
| `-q, --quiet` | Only print errors. |

```sh
lenc encrypt tax-2025.pdf
lenc encrypt -r alice -r bob --to-self Photos/
lenc encrypt --recovery-key --strength strong Passwords.kdbx
tar c project | lenc encrypt - -o project.tar.lenc --password-file ~/.secret
```

### `lenc decrypt <file.lenc>…` (aliases `dec`, `d`)

Restores the original file or folder, under its original name, next to the `.lenc` file.
Your Keychain keys are tried automatically. If a password is needed you are asked for it
(up to three tries). Armored text files are recognised automatically.

| Option | Meaning |
|---|---|
| `--keyfile <file>` | A key file to try. Repeatable. |
| `-i, --identity <file>` | A file of secret keys (`lenc-sec-…`) to try. Repeatable. |
| `--no-keychain` | Do not try the keys stored in your Keychain. |
| `--no-prompt` | Never ask interactively. Fail instead. |
| `--delete-encrypted` | Delete each `.lenc` file after it was decrypted successfully. |
| password and output options | As for `encrypt`. |

Nothing is written unless the whole file checks out. A wrong password, a damaged file or
a cancel (Ctrl-C) leaves no partial output behind.

### `lenc info <file.lenc>…` (alias `inspect`)

Shows how a file is locked (which passwords, key files and public keys), the cipher and the
approximate size. No password is needed and nothing is decrypted.

### `lenc verify <file.lenc>…`

Unlocks each file and authenticates every byte without writing anything. Use it to check
backups. Takes the same unlocking options as `decrypt`.

### `lenc passwd <file.lenc>`

Replaces every way of unlocking the file with one new password. This is instant: the
contents are not re-encrypted. Options: `--strength`, `--allow-weak`, plus the unlocking options.

### `lenc rekey <file.lenc>`

Fine-grained changes to how a file opens:
`--add-password`, `--add-recipient <key>`, `--add-keyfile <file>`, `--add-recovery-key`,
`--remove-slot <N>` (numbers as shown by `lenc info`), `--strength`, `--allow-weak`.

> Removing a password does not revoke someone who already opened the file with it: they
> may have kept its key. To revoke for real, decrypt and encrypt again.

### `lenc shred <path>…` (alias `wipe`)

Overwrites files with random data, then deletes them. `--passes <1–7>`, `-y, --yes`.
**Read the caveat:** on SSDs and APFS no tool can guarantee that old data blocks are gone
(see [SECURITY.md](SECURITY.md#secure-deletion)).

---

## Messages

```sh
lenc text encrypt "meet at 7"              # prints an armored block
lenc text encrypt --clipboard --copy -r alice
lenc text decrypt < message.txt
lenc text decrypt --clipboard
```

`text encrypt` takes the same locking options as `encrypt`. `text decrypt` takes the
unlocking options. `--clipboard` reads from the clipboard and `--copy` writes the result to it
(macOS only). Copied decrypted text is marked confidential, so clipboard managers skip it.

---

## Keys & passwords

| Command | Purpose |
|---|---|
| `lenc keys generate [-n name]` (alias `new`) | Create a key pair. The secret key goes into your Keychain. |
| `lenc keys list` (alias `ls`) | List your key pairs with fingerprints. |
| `lenc keys show [key]` | Print a public key to share. |
| `lenc keys export [key] [--secret] [-o file]` | Export a public key, or back up the secret key (the file is created with owner-only permissions). |
| `lenc keys import <file\|->` `[-n name]` | Import secret keys from a backup. |
| `lenc keys delete <key> [-y]` (alias `rm`) | Delete a key pair. |
| `lenc contacts add <name> <lenc-pub-…>` | Remember someone's public key. Compare the fingerprint with them. |
| `lenc contacts list` / `remove <name>` | List or remove contacts. |
| `lenc password generate [-l 20] [-c 1] [--no-symbols] [--recovery]` | Random passwords or recovery keys. |
| `lenc password check` | Rates a password, asked for securely. Nothing is stored. |
| `lenc keyfile <path>` | Create a random 64-byte key file. |

On Linux, or when `LOCALENCRYPT_KEYSTORE=<file>` is set, keys are stored in that file
(permissions 0600) instead of the Keychain.

---

## Vaults & disks (macOS)

### Vaults

A vault is an AES-256 encrypted APFS sparse bundle. When open it appears as a drive. When
closed it is one encrypted bundle that is safe to back up or sync.

| Command | Purpose |
|---|---|
| `lenc vault create <path> [-n name] [-s 10G] [--remember] [--open]` | Create a vault. Space is used only as you fill it. |
| `lenc vault open <vault> [--remember] [--read-only]` (aliases `unlock`, `mount`) | Open a vault. |
| `lenc vault close [<vault> \| --all] [-f]` (alias `lock`) | Close one vault or all of them. |
| `lenc vault list` | Show vaults and whether they are open. |
| `lenc vault add <image> [-n name]` | Register an existing encrypted image. |
| `lenc vault remove <vault>` | Forget a vault. The file itself is not deleted. |
| `lenc vault passwd <vault>` | Change a vault's password. |
| `lenc vault set <vault> [--open-at-launch on\|off] [--close-on-sleep on\|off] [--idle-minutes N] [--remember\|--forget]` | Set automation for a vault. |

### Disks

Disks are encrypted with macOS's built-in APFS encryption. They open on any Mac.

| Command | Purpose |
|---|---|
| `lenc disk list [--all]` | List external disks (`--all` adds internal ones) with encryption status. |
| `lenc disk encrypt <disk> [--remember]` | Encrypt an APFS volume in place. Data is kept and encryption continues in the background. |
| `lenc disk erase-encrypt <diskN> [-n name] [--remember]` | **Erase** a whole external disk as encrypted APFS. Asks you to type `ERASE` first. |
| `lenc disk unlock <disk> [--remember]` | Unlock and mount a disk. |
| `lenc disk lock [<disk> \| --all] [-f]` | Lock one disk or all of them. |
| `lenc disk eject <disk>` | Eject a disk. |
| `lenc disk decrypt <disk>` | Remove a disk's encryption (runs in the background). |
| `lenc disk auto <disk> [--unlock on\|off] [--lock-on-sleep on\|off] [--idle-minutes N]` | Set automation for a disk. |
| `lenc disk forget <disk>` | Remove a disk's saved password and rules. |

`<disk>` can be a volume name, a device (`disk4s1`), a mount point, or a volume UUID.

### `lenc lock` (aliases `lock-all`, `panic`)

Locks every encrypted external disk and closes every vault at once. This is the same as
**Lock Everything** in the app. `-f, --force` unmounts even with files open.

---

## Automation (macOS)

| Command | Purpose |
|---|---|
| `lenc watch add <folder> [-r key]… [--to-self] [--output dir] [--keep-originals] [--hide-names]` | Auto-encrypt new files in a folder. |
| `lenc watch list` / `remove` / `pause` / `resume <folder>` | Manage watch folders. |
| `lenc agent install [--executable path]` | Run automation in the background at every login. |
| `lenc agent uninstall` / `status` | Remove the agent or check whether it is running. |
| `lenc agent run` | Run automation in the foreground (Ctrl-C to stop). |

The agent and the app never both run automation: when the agent is installed, the app leaves
the work to it.

---

## Settings

```sh
lenc config show
lenc config set strength strong
lenc config path            # where settings and the activity log live
lenc log [-l 50] [--clear]  # recent activity from the app, the CLI and the agent
```

| Key | Values |
|---|---|
| `strength` | `fast` \| `standard` \| `strong` \| `maximum` |
| `cipher` | `aes` \| `chacha` |
| `hide-names`, `delete-originals` | `on` \| `off`. Defaults for new encryptions. |
| `lock-on-sleep`, `lock-on-screen-lock` | `on` \| `off` |
| `offer-encrypt-disks` | `on` \| `off` |
| `activity-log` | `on` \| `off` |
| `app-lock` | `on` \| `off`. Require Touch ID or a password to open the app. |
| `app-lock-minutes` | `0`–`1440`. Re-lock the app after N idle minutes. |
| `menu-bar` | `on` \| `off`. Show the app's menu bar icon. |

Settings live in `~/Library/Application Support/LocalEncrypt/config.json` on macOS, and in the
application-support folder on Linux (usually `~/.local/share/LocalEncrypt`). `lenc config path`
prints the exact location. Set `LOCALENCRYPT_CONFIG_DIR` to use another folder.

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | General failure (I/O error, invalid input, a system tool failed…) |
| `64` | Invalid command-line usage (unknown option, missing argument…) |
| `3` | Wrong password or key, or none of the provided credentials fits the file |
| `4` | Integrity failure: the file is damaged, truncated or has been tampered with |
| `130` | Cancelled (Ctrl-C) |

## Environment variables

| Variable | Effect |
|---|---|
| `LENC_PASSWORD` | Password for `--password-env`. Visible to other processes of the same user, so avoid it where possible. |
| `LOCALENCRYPT_CONFIG_DIR` | Folder for settings and the activity log. |
| `LOCALENCRYPT_KEYSTORE` | Store keys in this file instead of the Keychain. |
| `NO_COLOR` | Disable colours. |
