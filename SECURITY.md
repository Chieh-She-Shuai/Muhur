# Security

## Reporting a problem

Please use **Report a vulnerability** under this repository's *Security* tab rather than a public issue. Include the version, the system and the steps to reproduce it.

Only the latest release gets fixes.

## What Mühür protects against

Someone who obtains an encrypted file, for example from a lost USB stick, a cloud provider or an intercepted e-mail, cannot read it or change it unnoticed without the passphrase or private key.

| | |
|---|---|
| Format | [age v1](https://age-encryption.org/v1), through the Rust `age` crate |
| Contents | ChaCha20-Poly1305 in 64 KiB chunks. Reordering, removing or cutting off chunks is detected |
| Passphrase | scrypt, N = 2^18, r = 8, p = 1: 256 MiB of memory per guess |
| Public key | ML-KEM-768 with X25519. Plain X25519 keys from other age tools are accepted |
| Generated passphrase | 24 characters from an alphabet of 30, about 117 bits |

Mühür adds no cryptography of its own. The project's own code forbids `unsafe`.

## Opening files from others

An encrypted file may be hostile, so:

- Unpacking a folder only creates plain files and folders inside one new folder. Entries that are absolute, contain `..`, or are links or devices are refused. Set-user-ID bits are dropped. On Windows, reserved names and characters are replaced.
- Existing files are never overwritten without `--force`, and existing folders never.
- Files that demand more than the reference implementation's scrypt limit are refused.
- There is no limit on the unpacked size, so an archive can fill the disk. What was written is removed on failure.

Encryption says nothing about the sender: a file that opens is intact, not necessarily trustworthy.

## Known limits

- File names, approximate sizes and the kind of lock are visible from outside.
- A locked folder contains names, dates and Unix permissions, but no owner names.
- Decrypted contents are written to a temporary file (readable only by its owner on Linux and macOS) beside the destination before the file is known to be intact, and removed if it is not. A crash or power cut can leave a `.muhur-…` file or folder behind.
- Passphrases are wiped from memory where the program controls them. The text field of the interface library, the clipboard and the operating system may keep copies.
- "Wrong passphrase" is also what a file with a damaged header reports. The two cannot be told apart.
- After a private key leaks, everything ever locked to it is readable. There is no forward secrecy.
- Release binaries are built by GitHub Actions from the tagged source and are not code-signed.
