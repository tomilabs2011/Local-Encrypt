# LocalEncrypt for Mac — user guide

The app window has a sidebar with three groups: **Protect** (Encrypt, Decrypt, Messages),
**Drives** (Vaults, Disks, Automation) and **Manage** (Keys & Contacts, Tools, Activity, Help).
Each page starts with a one-line explanation. Small ⓘ notes explain the choices that matter.
The **Lock Everything** button at the bottom of the sidebar locks every encrypted disk and
closes every vault at once.

## Welcome tour

The tour opens automatically the first time you start LocalEncrypt. It has six short pages,
including **Try it**, where you encrypt a message, see what an outsider would see, and try a
wrong and then the right password. Nothing is saved.

- Close it any time with **Skip Tour** or Esc. It won't open by itself again.
- Reopen it with **Help › Welcome Tour** (⇧⌘T), the button on the **Help** page, or
  **Settings › General › Welcome tour**.

## Encrypt

1. Drag files or folders onto the drop area, or click **Choose…**.
2. Choose **who can open it**:
   - **Password:** type it twice, or click **Generate**. The meter shows how strong it is.
     Very weak passwords are refused unless you allow them under *Advanced*.
     Turn on **Also require a key file** for two-factor protection.
   - **For people (public keys):** tick yourself and any contacts. No password is involved.
     Only their private keys can open the file.
3. Optional: **Add a recovery key**. A random key is shown. Print it or save it, then tick
   "I have written down or saved this recovery key". It opens the file if the password is forgotten.
4. Options:
   - **Hide the file name:** the `.lenc` file gets a random name.
   - **Securely delete the originals afterwards:** done only after the encrypted copy has been
     fully re-read and verified. You are asked to confirm.
   - **Save to:** next to each original (the default), or a folder you choose.
   - **Keep both** if a file with the same name exists. Otherwise the operation stops.
   - *Advanced:* password hardening level and cipher.
5. Click **Encrypt** (↩). Progress appears below, with **Cancel**. A cancelled or failed job
   leaves nothing behind. When it is done, **Show in Finder** reveals the result.

## Decrypt

Drop `.lenc` files here, double-click them in Finder, or use **Services › Decrypt with
LocalEncrypt**. For each file, LocalEncrypt shows what it can be opened with, without needing
the password.

- Enter the password or recovery key (dashes and case don't matter for recovery keys), choose a
  key file if needed, and keep **Use my private keys** on to try your keys.
- **Check Only** verifies that the files are intact and unlockable without writing anything.
- **Decrypt** restores the original files or folders with their names, dates and permissions.
  Options: a destination folder, keep both on name clashes, reveal in Finder when done, and
  move the encrypted file to the Trash afterwards.

A file stays in the list until it has been decrypted successfully, so after a wrong password
you can just try again.

## Messages

Encrypt short texts for chat or e-mail.

- **Encrypt a message:** type or paste it, choose a password or people, and click **Encrypt
  Message**. Copy the `-----BEGIN LOCALENCRYPT MESSAGE-----` block, or use **Share…**.
- **Decrypt a message:** paste the block, enter the password, or leave it empty to use your keys.
  Copied decrypted text is marked confidential, so clipboard history apps skip it.

## Vaults

A vault is an encrypted drive stored as a single file (an AES-256 encrypted APFS disk image).

- **New Vault…:** choose a name, a location and a maximum size (space is used only as you fill
  it), and set a password. **Remember the password in my Keychain** lets LocalEncrypt open the
  vault without asking.
- **Add Existing…:** register an encrypted `.sparsebundle`, `.sparseimage` or `.dmg`.
- **Open / Close:** an open vault appears in Finder like a USB drive.
- **⋯ menu:** change password, show the vault file, forget the saved password, remove (from the
  list only, or move the vault to the Trash).
- **Automatic locking:** close it when the Mac sleeps or the screen locks, close it after N
  minutes of inactivity, or open it automatically at launch (needs a saved password).

## Disks

Lists external disks with their status: *Encrypted · Locked*, *Encrypted · Unlocked*,
*Not encrypted* or *Encrypting…*.

- **Encrypt…** an APFS disk in place. Files are kept and encryption continues in the
  background while the disk stays usable.
- Disks in other formats (exFAT, FAT32, NTFS, HFS+) must be **erased** to be encrypted.
  LocalEncrypt explains this and asks you to type `ERASE` before doing anything.
- **Unlock / Lock / Eject.** Ejecting an encrypted disk locks it first.
- **⋯ menu:** show in Finder, remove encryption, forget the saved password.
- **Automatic unlock & lock** (encrypted disks):
  - *Unlock automatically when connected* (needs the password saved in your Keychain).
  - *Lock when the Mac sleeps or the screen locks.*
  - *Lock after N minutes of inactivity.*
- When an unencrypted disk is connected, a card at the top (and a notification) offers to
  encrypt it. Choose **Not Now** or **Never Ask**.
- **This Mac** shows whether FileVault protects the internal disk, with a link to its settings.

Encrypted disks work on any Mac. macOS asks for the password when you plug one in.

## Automation

- **When you step away:** lock on sleep, lock on screen lock or user switch, and **Lock
  Everything Now**.
- **When a disk is connected:** offer to encrypt unencrypted disks.
- **Watch folders:** every file you put in the folder is encrypted automatically for the people
  you choose (no password needs to be stored). Optionally put the results in another folder,
  delete the originals after verification, or hide names. Include yourself, or you won't be able
  to open the files.
- **Run in the background:**
  - *Keep automations running when the app is closed* installs a small login agent
    (`lenc agent`). The app and the agent never both run automations.
  - *Open LocalEncrypt at login.*
  - *Show LocalEncrypt in the menu bar.*

## Keys & Contacts

- **Create Key Pair:** your public key (`lenc-pub-…`) is shown with a **Copy** button. Send it
  to people who should be able to encrypt files for you.
- **⋯ › Export Private Key…** shows or saves a backup (owner-only file permissions). Keep it
  offline. Anyone with it can read your files.
- **Import…** paste or load a `lenc-sec-…` backup, for example from another Mac.
- **Contacts:** add people's public keys by name. Compare the **fingerprint**
  (XXXX-XXXX-XXXX-XXXX) with them over a trusted channel.

## Tools

- **Password generator:** set the length and character sets, avoid look-alike characters, or
  generate a recovery key. Includes a strength meter.
- **Inspect an encrypted file:** shows the format, cipher, chunk size, approximate size and
  every way it can be unlocked, without a password.
- **Change the password of an encrypted file:** instant, because the contents are not
  re-encrypted.
- **Securely delete files:** overwrite and delete. Read the SSD caveat shown there.
- **Create a key file:** saves 64 random bytes to use as a key file.

## Activity

A local log of what happened, from the app, the `lenc` command and the background agent. It
never contains contents, passwords or keys. You can filter it, turn it off or clear it.

## Help

A quick start, answers to common questions, and how to install the `lenc` command-line tool.

## Menu bar

The 🛡 icon gives quick access to open or close vaults, lock or unlock disks, warnings about
unencrypted disks, **Lock Everything** (⇧⌘L), Encrypt/Decrypt Files…, Settings and Quit. While
the menu bar icon is on, closing the window keeps LocalEncrypt running there.

## Finder integration

- Double-click a `.lenc` file to open it in **Decrypt**.
- Drag files onto the Dock icon: `.lenc` files go to Decrypt, everything else to Encrypt.
- Right-click files › **Services** › **Encrypt with LocalEncrypt** / **Decrypt with
  LocalEncrypt**. If they don't show up, enable them in System Settings › Keyboard ›
  Keyboard Shortcuts › Services.

## Settings (⌘,)

- **General:** menu bar icon, open at login, activity log, show the tour again, reveal the
  settings file.
- **Encryption:** default password hardening, cipher, hide names, delete originals.
- **Security:** require Touch ID or a password to open LocalEncrypt and re-lock after
  inactivity, lock on sleep or screen lock, offer to encrypt new disks.

## Keyboard shortcuts

| Shortcut | Action |
|---|---|
| ⌘E / ⌘D | Encrypt Files… / Decrypt Files… |
| ⌘1 … ⌘0 | Go to a sidebar page |
| ⇧⌘L | Lock Everything |
| ⌃⌘L | Lock LocalEncrypt (when app lock is on) |
| ⌘R | Refresh disks and vaults |
| ⇧⌘T | Welcome Tour |
| ⌘? | LocalEncrypt Help |
| ⌘, | Settings |
