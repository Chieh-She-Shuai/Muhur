<img src="crates/gui/assets/icon.svg" width="88" alt="">

# Mühür

Encrypt files, folders and messages on Windows, macOS and Linux. *Mühür* is Turkish for *seal*.

[![CI](https://github.com/Chieh-She-Shuai/muhur/actions/workflows/ci.yml/badge.svg)](https://github.com/Chieh-She-Shuai/muhur/actions/workflows/ci.yml)

![Two items about to be locked with a generated passphrase](docs/lock.png)

Drop something on the seal, choose a passphrase, done. Drop the result back on it to open it again. The window speaks English and Turkish.

- **No format of its own.** Files are written in the open [age](https://age-encryption.org/v1) format. If Mühür disappears tomorrow, any age tool still opens them.
- **A passphrase, or someone's key.** With a public key there is no passphrase to share. New keys are post-quantum hybrids (ML-KEM-768 with X25519).
- **Folders** keep their structure, dates and names, including Turkish ones, across systems.
- **Nothing half-done.** A result appears under its name only after every byte has been written, and, when opening, verified. Originals are never changed or deleted.
- **Offline.** It never connects to the network. No account, no telemetry.

## Install

Download the archive for your system from [Releases](https://github.com/Chieh-She-Shuai/muhur/releases) and unpack it. Each one holds the app (`muhur-gui`, or `Muhur.app` on a Mac) and the command-line tool (`muhur`). `SHA256SUMS` lists the checksums.

The programs are not signed with a paid certificate, so Windows and macOS warn on first start. On Windows choose *More info*, then *Run anyway*. On a Mac, allow it under *System Settings, Privacy & Security*. Or build it yourself with [Rust](https://rustup.rs) 1.95 or newer:

```sh
git clone https://github.com/Chieh-She-Shuai/muhur
cd muhur
cargo build --release    # target/release/muhur and target/release/muhur-gui
```

## Command line

```sh
muhur encrypt report.pdf Photos/       # asks for a passphrase
muhur encrypt report.pdf --generate    # makes a strong one and prints it
muhur decrypt report.pdf.age Photos.tar.age

muhur keygen                           # once: create your key pair
muhur public                           # print the half you can share
muhur encrypt plan.txt -r age1pq1...   # only the owner of that key can open it
muhur encrypt plan.txt -R friends.txt --me

muhur inspect *.age                    # how are these locked?
```

`muhur help encrypt` lists every option. In scripts, `--passphrase-file` replaces the prompt.

## Without Mühür

```sh
age -d -o report.pdf report.pdf.age    # a file
age -d Photos.tar.age | tar x          # a folder
```

This works in both directions, and [a test](tests/interop.py) checks it against the reference implementation on every change. Post-quantum keys need age 1.3 or newer. On phones, age-compatible apps can open the files too; Mühür itself runs on desktops only.

## What it does not do

- It does not hide file names, sizes or the number of recipients.
- It does not prove who sent a file. Anyone who has your public key can encrypt something to you.
- It does not protect a computer that is already compromised.
- It does not shred originals. SSDs keep old copies where no program can reach them, so a "secure delete" button would be a false promise. Use full-disk encryption for that.
- It cannot recover a lost passphrase or key. Nobody can.

The cryptography comes from the Rust [`age`](https://crates.io/crates/age) library, whose authors still label it beta. Neither it nor Mühür has had an independent audit that this project can point to. [SECURITY.md](SECURITY.md) has the details and says how to report a problem.

## Türkçe

Mühür; dosya, klasör ve mesajları Windows, macOS ve Linux'ta şifreler. Sisteminiz Türkçeyse uygulama Türkçe açılır, sağ üstteki düğmeyle dil değiştirilebilir. [Releases](https://github.com/Chieh-She-Shuai/muhur/releases) sayfasından sisteminize uygun arşivi indirin, açın ve `muhur-gui` programını çalıştırın. Dosyayı mührün üstüne bırakın, parola seçin, **Kilitle**'ye basın. Açmak için `.age` dosyasını aynı yere bırakın. Parolanızı saklayın: unutulursa veriyi kimse geri getiremez.

## Licence

[MIT](LICENSE). The bundled Fira Sans typeface is under the [SIL Open Font License](crates/gui/assets/FiraSans-OFL.txt).
