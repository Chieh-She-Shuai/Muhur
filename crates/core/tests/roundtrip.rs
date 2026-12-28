use std::{
    fs,
    path::{Path, PathBuf},
};

use muhur_core::*;
use tempfile::TempDir;

/// Locking to a key skips the deliberately slow passphrase derivation.
struct Bench {
    dir: TempDir,
    public: Recipient,
    unlock: Unlock,
}

const PASSPHRASE: &str = "correct horse battery staple";

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys/key.age");
        let public = generate_key(&path, &PASSPHRASE.into()).unwrap();
        let unlock = Unlock::Key(load_key(&path, || Ok(PASSPHRASE.into())).unwrap());
        Self { dir, public, unlock }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn lock(&self) -> Lock {
        Lock::Recipients(vec![self.public.clone()])
    }
    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        path
    }
    fn encrypt(&self, path: &Path, options: &Options) -> Result<Outcome> {
        encrypt_path(path, &self.lock(), options, &Progress::default())
    }
    fn decrypt(&self, path: &Path, options: &Options) -> Result<Outcome> {
        decrypt_path(path, &self.unlock, options, &Progress::default())
    }
    /// Names of everything in the working folder, to prove nothing was left behind.
    fn listing(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(self.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

fn to(path: PathBuf) -> Options {
    Options { output: Some(path), ..Options::default() }
}

fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_u32;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

#[test]
fn files_of_every_awkward_size() {
    let b = Bench::new();
    const CHUNK: usize = 64 * 1024;
    for armor in [false, true] {
        for len in [0, 1, 1023, 1024, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 1_000_003] {
            let contents = noise(len);
            let source = b.write("data.bin", &contents);
            let options = Options { armor, if_exists: IfExists::Replace, ..Options::default() };
            let sealed = b.encrypt(&source, &options).unwrap().path;
            assert_eq!(sealed, b.path("data.bin.age"));
            assert_eq!(
                inspect(&sealed).unwrap(),
                Info { locked: Locked::ToKey { post_quantum: true }, armored: armor }
            );
            let progress = Progress::default();
            let opened =
                decrypt_path(&sealed, &b.unlock, &to(b.path("back.bin")), &progress).unwrap();
            assert_eq!(fs::read(&opened.path).unwrap(), contents, "{len} bytes, armor {armor}");
            assert_eq!(progress.fraction(), 1.0);
            fs::remove_file(opened.path).unwrap();
        }
    }
    assert_eq!(b.listing(), ["data.bin", "data.bin.age", "keys"]);
}

#[test]
fn passphrases() {
    let b = Bench::new();
    let source = b.write("not.txt", b"gizli");
    // "ş" typed as one code point here, as "s" plus a cedilla on another system.
    let composed = Lock::Passphrase("\u{15f}ifre 123".into());
    let sealed =
        encrypt_path(&source, &composed, &Options::default(), &Progress::default()).unwrap().path;
    assert_eq!(inspect(&sealed).unwrap().locked, Locked::ByPassphrase);

    let open = |secret: &Unlock| {
        decrypt_path(&sealed, secret, &to(b.path("back.txt")), &Progress::default())
    };
    let wrong = open(&Unlock::Passphrase("sifre 123".into()));
    assert!(matches!(wrong, Err(Error::WrongPassphrase)));
    assert!(matches!(open(&b.unlock), Err(Error::NeedsPassphrase)));
    let opened = open(&Unlock::Passphrase("s\u{327}ifre 123".into())).unwrap();
    assert_eq!(fs::read(opened.path).unwrap(), b"gizli");

    let empty =
        encrypt_path(&source, &Lock::Passphrase("".into()), &to(b.path("x")), &Progress::default());
    assert!(matches!(empty, Err(Error::EmptyPassphrase)));
}

#[test]
fn any_change_to_the_file_is_noticed() {
    let b = Bench::new();
    let source = b.write("data.bin", &noise(200_000));
    let sealed = b.encrypt(&source, &Options::default()).unwrap().path;
    let good = fs::read(&sealed).unwrap();
    let before = b.listing();

    let try_bytes = |bytes: &[u8], what: String| {
        fs::write(&sealed, bytes).unwrap();
        let result = b.decrypt(&sealed, &to(b.path("out")));
        assert!(
            matches!(result, Err(Error::Damaged | Error::NotEncrypted | Error::WrongKey)),
            "{what}: {result:?}"
        );
        assert_eq!(b.listing(), before, "{what} left something behind");
    };
    let step = good.len() / 97;
    for at in (0..good.len()).step_by(step).chain([good.len() - 1]) {
        let mut bad = good.clone();
        bad[at] ^= 1;
        try_bytes(&bad, format!("bit flipped at {at}"));
        try_bytes(&good[..at], format!("cut at {at}"));
    }
    // Cut exactly between two chunks, where every remaining tag is still valid.
    let payload = 200_000 + 4 * 16;
    let first_chunk_end = good.len() - payload + 65_536 + 16;
    try_bytes(&good[..first_chunk_end], "cut between chunks".into());
    let mut longer = good.clone();
    longer.push(0);
    try_bytes(&longer, "byte appended".into());
}

#[test]
fn folders() {
    let b = Bench::new();
    b.write("Fotoğraflar/yaz/İzmir 1.jpg", &noise(100_000));
    b.write("Fotoğraflar/boş.txt", b"");
    let long = format!("Fotoğraflar/{}/{}.txt", "uzun".repeat(30), "ad".repeat(50));
    b.write(&long, b"deep");
    fs::create_dir(b.path("Fotoğraflar/empty")).unwrap();
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    let dated = fs::File::options().write(true).open(b.path("Fotoğraflar/boş.txt")).unwrap();
    dated.set_modified(old).unwrap();
    drop(dated);

    let progress = Progress::default();
    let sealed =
        encrypt_path(&b.path("Fotoğraflar"), &b.lock(), &Options::default(), &progress).unwrap();
    assert_eq!(sealed.path, b.path("Fotoğraflar.tar.age"));
    assert_eq!(progress.fraction(), 1.0);

    // The original is still there, so it must not be touched.
    let clash = b.decrypt(&sealed.path, &Options::default());
    assert!(matches!(clash, Err(Error::AlreadyExists(_))));
    let replace = Options { if_exists: IfExists::Replace, ..Options::default() };
    assert!(matches!(b.decrypt(&sealed.path, &replace), Err(Error::AlreadyExists(_))));

    let rename = Options { if_exists: IfExists::Rename, ..Options::default() };
    let opened = b.decrypt(&sealed.path, &rename).unwrap();
    assert_eq!(opened.path, b.path("Fotoğraflar (1)"));
    assert!(opened.renamed.is_empty());
    let back = |name: &str| fs::read(opened.path.join(name)).unwrap();
    assert_eq!(back("yaz/İzmir 1.jpg"), noise(100_000));
    assert_eq!(back(long.strip_prefix("Fotoğraflar/").unwrap()), b"deep");
    assert!(opened.path.join("empty").is_dir());
    let time = fs::metadata(opened.path.join("boş.txt")).unwrap().modified().unwrap();
    assert_eq!(time, old);
    assert_eq!(b.listing(), ["Fotoğraflar", "Fotoğraflar (1)", "Fotoğraflar.tar.age", "keys"]);
}

#[cfg(unix)]
#[test]
fn links_in_folders_are_reported_not_followed() {
    let b = Bench::new();
    b.write("f/real.txt", b"real");
    b.write("outside.txt", b"outside");
    std::os::unix::fs::symlink(b.path("outside.txt"), b.path("f/link.txt")).unwrap();
    let sealed = b.encrypt(&b.path("f"), &Options::default()).unwrap();
    assert_eq!(sealed.skipped, [b.path("f/link.txt")]);
    let opened = b.decrypt(&sealed.path, &to(b.path("g"))).unwrap();
    assert_eq!(fs::read_dir(opened.path).unwrap().count(), 1);
}

#[test]
fn a_tar_encrypted_as_a_file_stays_a_file() {
    let b = Bench::new();
    let contents = [b"name.txt".as_slice(), &[0; 2040]].concat();
    let source = b.write("backup.tar", &contents);
    let sealed = b.encrypt(&source, &Options::default()).unwrap().path;
    let opened = b.decrypt(&sealed, &to(b.path("again.tar"))).unwrap();
    assert_eq!(fs::read(opened.path).unwrap(), contents);
}

#[test]
fn existing_files_and_overlaps() {
    let b = Bench::new();
    let source = b.write("a.txt", b"new");
    b.write("a.txt.age", b"precious");
    let taken = b.encrypt(&source, &Options::default());
    assert!(matches!(taken, Err(Error::AlreadyExists(_))));
    assert_eq!(fs::read(b.path("a.txt.age")).unwrap(), b"precious");
    let rename = Options { if_exists: IfExists::Rename, ..Options::default() };
    assert_eq!(b.encrypt(&source, &rename).unwrap().path, b.path("a (1).txt.age"));

    let force = |path| Options { if_exists: IfExists::Replace, ..to(path) };
    assert!(matches!(b.encrypt(&source, &force(source.clone())), Err(Error::SameFile(_))));
    assert_eq!(fs::read(&source).unwrap(), b"new");
    fs::create_dir(b.path("elsewhere")).unwrap();
    let elsewhere = Options { folder: Some(b.path("elsewhere")), ..Options::default() };
    let sealed = b.encrypt(&source, &elsewhere).unwrap().path;
    assert_eq!(sealed, b.path("elsewhere/a.txt.age"));

    b.write("dir/x", b"x");
    let inside = b.encrypt(&b.path("dir"), &to(b.path("dir/out.age")));
    assert!(matches!(inside, Err(Error::OutputInsideInput)));
}

#[test]
fn cancelling_leaves_nothing() {
    let b = Bench::new();
    let source = b.write("big.bin", &noise(500_000));
    let progress = Progress::default();
    progress.cancel();
    let result = encrypt_path(&source, &b.lock(), &Options::default(), &progress);
    assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
    assert_eq!(b.listing(), ["big.bin", "keys"]);
}

#[test]
fn keys() {
    let b = Bench::new();
    let path = b.path("keys/key.age");
    assert_eq!(read_public_key(&path).unwrap().to_string(), b.public.to_string());
    assert!(b.public.to_string().starts_with("age1pq1"));
    assert!(!fs::read_to_string(&path).unwrap().contains("SECRET"));
    let again = generate_key(&path, &PASSPHRASE.into());
    assert!(matches!(again, Err(Error::AlreadyExists(_))));
    let wrong = load_key(&path, || Ok("nope".into()));
    assert!(matches!(wrong, Err(Error::WrongPassphrase)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let source = b.write("a.txt", b"a");
    let sealed = b.encrypt(&source, &Options::default()).unwrap().path;
    generate_key(&b.path("other/key.age"), &"x".into()).unwrap();
    let other = load_key(&b.path("other/key.age"), || Ok("x".into())).unwrap();
    let out = to(b.path("o"));
    let result = decrypt_path(&sealed, &Unlock::Key(other), &out, &Progress::default());
    assert!(matches!(result, Err(Error::WrongKey)));
    let by_passphrase = Unlock::Passphrase("x".into());
    let result = decrypt_path(&sealed, &by_passphrase, &out, &Progress::default());
    assert!(matches!(result, Err(Error::NeedsKey)));

    let secret = "AGE-SECRET-KEY-PQ-1ABCDEF".parse::<Recipient>();
    let Err(shown) = secret else { panic!("accepted a private key as a public one") };
    assert!(!shown.to_string().contains("ABCDEF"));
    let nobody = encrypt_path(&source, &Lock::Recipients(vec![]), &out, &Progress::default());
    assert!(matches!(nobody, Err(Error::NoRecipients)));
}

#[test]
fn text() {
    let b = Bench::new();
    let message = "Merhaba dünya, ığüşöç İ 🙂\nikinci satır";
    let sealed = encrypt_text(message, &b.lock()).unwrap();
    assert!(sealed.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    assert!(!sealed.contains('\r'));
    assert!(inspect_text(&sealed).unwrap().armored);
    // Mail programs add blank lines and Windows line endings.
    let mangled = format!("\n\n  {}\r\n\r\n", sealed.trim().replace('\n', "\r\n"));
    let opened = decrypt_text(&mangled, &b.unlock).unwrap();
    assert_eq!(opened.expose_secret(), message);
    assert!(matches!(inspect_text("hello"), Err(Error::NotEncrypted)));
}

#[test]
fn generated_passphrases() {
    let one = generate_passphrase();
    let text = one.expose_secret();
    assert_eq!(text.len(), 29);
    assert_ne!(text, generate_passphrase().expose_secret());
    assert_eq!(strength(text), Strength::Strong);
    assert_eq!(strength("password1"), Strength::VeryWeak);
    assert_eq!(strength(""), Strength::VeryWeak);
}
