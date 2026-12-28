use std::{
    fs,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    thread,
    time::Duration,
};

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use muhur_core::{
    Error, ExposeSecret, IfExists, Info, KeyFile, Lock, Locked, Options, Outcome, Progress,
    Recipient, SecretString, Strength, Unlock,
};
use zeroize::Zeroizing;

/// Encrypt files and folders in the open age format.
///
/// Originals are never changed or deleted.
#[derive(Parser)]
#[command(name = "muhur", version, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt files or folders, with a passphrase unless a key is given
    #[command(visible_alias = "e")]
    Encrypt(Encrypt),
    /// Decrypt files made by Muhur or any other age tool
    #[command(visible_alias = "d")]
    Decrypt(Decrypt),
    /// Create your key pair, so others can encrypt files for you
    Keygen {
        /// Where to store the private key [default: your Muhur settings folder]
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Read the key's passphrase from a file, or from standard input with "-"
        #[arg(long, value_name = "PATH")]
        passphrase_file: Option<PathBuf>,
    },
    /// Print your public key, to share with others
    Public {
        /// Private key file whose public half to print
        #[arg(short, long, value_name = "PATH")]
        identity: Option<PathBuf>,
    },
    /// Show how files are locked, without opening them
    Inspect {
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<PathBuf>,
    },
    /// Print a strong random passphrase
    Generate,
}

#[derive(Args)]
struct Encrypt {
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,
    /// Encrypt to this public key (age1...). Can be repeated
    #[arg(short, long = "recipient", value_name = "KEY")]
    recipients: Vec<String>,
    /// Encrypt to every public key listed in a file. Can be repeated
    #[arg(short = 'R', long = "recipients-file", value_name = "PATH")]
    recipients_files: Vec<PathBuf>,
    /// Encrypt to your own key, alone or in addition to other recipients
    #[arg(short, long)]
    me: bool,
    /// Lock with a new random passphrase and print it
    #[arg(short, long, conflicts_with_all = ["recipients", "recipients_files", "me"])]
    generate: bool,
    /// Read the passphrase from a file, or from standard input with "-"
    #[arg(long, value_name = "PATH", conflicts_with_all = ["recipients", "recipients_files", "me", "generate"])]
    passphrase_file: Option<PathBuf>,
    /// Write printable text instead of binary
    #[arg(short, long)]
    armor: bool,
    #[command(flatten)]
    output: Output,
}

#[derive(Args)]
struct Decrypt {
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,
    /// Private key file to use [default: the key made by `muhur keygen`]
    #[arg(short, long, value_name = "PATH")]
    identity: Option<PathBuf>,
    /// Read the passphrase from a file, or from standard input with "-"
    #[arg(long, value_name = "PATH")]
    passphrase_file: Option<PathBuf>,
    #[command(flatten)]
    output: Output,
}

#[derive(Args)]
struct Output {
    /// Exact path of the result, for a single input
    #[arg(short, long, value_name = "PATH", conflicts_with = "directory")]
    output: Option<PathBuf>,
    /// Folder to put the results in [default: next to each input]
    #[arg(short, long, value_name = "FOLDER")]
    directory: Option<PathBuf>,
    /// Replace an existing file
    #[arg(short, long)]
    force: bool,
}

impl Output {
    fn options(self, inputs: usize, armor: bool) -> anyhow::Result<Options> {
        if self.output.is_some() && inputs > 1 {
            bail!("--output takes a single input; use --directory for several");
        }
        let if_exists = if self.force { IfExists::Replace } else { IfExists::Fail };
        Ok(Options { output: self.output, folder: self.directory, if_exists, armor })
    }
}

fn main() -> ExitCode {
    let progress = Arc::new(Progress::default());
    let on_interrupt = Arc::clone(&progress);
    let handler = ctrlc::set_handler(move || {
        // The first Ctrl+C cleans up, a second one does not wait for that.
        if on_interrupt.is_cancelled() {
            std::process::exit(130);
        }
        on_interrupt.cancel();
    });
    if let Err(e) = handler {
        eprintln!("warning: Ctrl+C may leave a partial file behind: {e}");
    }
    let result = match Cli::parse().command {
        Command::Encrypt(args) => encrypt(args, &progress),
        Command::Decrypt(args) => decrypt(args, &progress),
        Command::Keygen { output, passphrase_file } => keygen(output, passphrase_file),
        Command::Public { identity } => public(identity),
        Command::Inspect { paths } => inspect(&paths),
        Command::Generate => {
            print_line(muhur_core::generate_passphrase().expose_secret()).map(|()| true)
        }
    };
    match result {
        _ if progress.is_cancelled() => {
            eprintln!("cancelled");
            ExitCode::from(130)
        }
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Each command returns whether every input was handled.
fn encrypt(args: Encrypt, progress: &Progress) -> anyhow::Result<bool> {
    let options = args.output.options(args.paths.len(), args.armor)?;
    let mut recipients = Vec::new();
    for key in &args.recipients {
        recipients.push(key.parse::<Recipient>()?);
    }
    for path in &args.recipients_files {
        let text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
        let listed = Recipient::parse_list(&text).with_context(|| path.display().to_string())?;
        if listed.is_empty() {
            bail!("no public key in {}", path.display());
        }
        recipients.extend(listed);
    }
    if args.me {
        recipients.push(own_public_key(None)?);
    }
    let lock = if !recipients.is_empty() {
        Lock::Recipients(recipients)
    } else if args.generate {
        let passphrase = muhur_core::generate_passphrase();
        eprintln!("Passphrase, shown only once. Without it the data is lost:\n");
        print_line(passphrase.expose_secret())?;
        eprintln!();
        Lock::Passphrase(passphrase)
    } else {
        Lock::Passphrase(new_passphrase(args.passphrase_file.as_deref())?)
    };
    Ok(for_each(&args.paths, progress, |path| {
        muhur_core::encrypt_path(path, &lock, &options, progress)
    }))
}

fn decrypt(args: Decrypt, progress: &Progress) -> anyhow::Result<bool> {
    let options = args.output.options(args.paths.len(), false)?;
    // Ask for everything first, so a long batch does not stop halfway to prompt.
    let locks: Vec<_> = args.paths.iter().map(|path| muhur_core::inspect(path)).collect();
    let needs = |wanted: fn(&Locked) -> bool| {
        locks.iter().flatten().any(|info: &Info| wanted(&info.locked))
    };
    let by_key = if needs(|l| matches!(l, Locked::ToKey { .. })) {
        Some(Unlock::Key(own_key(args.identity, args.passphrase_file.as_deref())?))
    } else {
        None
    };
    let by_passphrase = if needs(|l| *l == Locked::ByPassphrase) {
        let secret = match (&args.passphrase_file, &by_key) {
            // Standard input can only be read once.
            (Some(file), Some(_)) if file.as_os_str() == "-" => {
                bail!("decrypt passphrase-locked and key-locked files separately")
            }
            (Some(file), _) => read_passphrase(file)?,
            (None, _) => prompt("Passphrase: ")?,
        };
        Some(Unlock::Passphrase(secret))
    } else {
        None
    };
    Ok(for_each(&args.paths, progress, |path| {
        let unlock = match muhur_core::inspect(path)?.locked {
            Locked::ByPassphrase => by_passphrase.as_ref().ok_or(Error::NeedsPassphrase)?,
            Locked::ToKey { .. } => by_key.as_ref().ok_or(Error::NeedsKey)?,
        };
        muhur_core::decrypt_path(path, unlock, &options, progress)
    }))
}

fn keygen(output: Option<PathBuf>, passphrase_file: Option<PathBuf>) -> anyhow::Result<bool> {
    let path = key_path(output)?;
    if path.exists() {
        bail!("{} already exists. Files locked to it need it, so it is kept", path.display());
    }
    let passphrase = new_passphrase(passphrase_file.as_deref())?;
    let public = muhur_core::generate_key(&path, &passphrase)?;
    eprintln!("Private key: {}", path.display());
    eprintln!("Back it up. Without the file and its passphrase, nothing locked to it can be read.");
    eprintln!("\nPublic key, safe to share:\n");
    print_line(&public.to_string())?;
    Ok(true)
}

fn public(identity: Option<PathBuf>) -> anyhow::Result<bool> {
    print_line(&own_public_key(identity)?.to_string())?;
    Ok(true)
}

fn inspect(paths: &[PathBuf]) -> anyhow::Result<bool> {
    let mut all = true;
    for path in paths {
        match muhur_core::inspect(path) {
            Ok(info) => {
                let lock = match info.locked {
                    Locked::ByPassphrase => "passphrase",
                    Locked::ToKey { post_quantum: true } => "public key (post-quantum)",
                    Locked::ToKey { post_quantum: false } => "public key (classic)",
                };
                let form = if info.armored { ", text" } else { "" };
                print_line(&format!("{}: age, {lock}{form}", path.display()))?;
            }
            Err(e) => {
                eprintln!("{}: {e}", path.display());
                all = false;
            }
        }
    }
    Ok(all)
}

fn for_each(
    paths: &[PathBuf],
    progress: &Progress,
    work: impl Fn(&Path) -> muhur_core::Result<Outcome> + Sync,
) -> bool {
    let mut all = true;
    for path in paths {
        if progress.is_cancelled() {
            return false;
        }
        match with_progress(path, progress, &work) {
            Ok(outcome) => {
                eprintln!("{} -> {}", path.display(), outcome.path.display());
                for skipped in outcome.skipped {
                    eprintln!("  not included (link or special file): {}", skipped.display());
                }
                for (from, to) in outcome.renamed {
                    eprintln!("  renamed: {from} -> {}", to.display());
                }
            }
            Err(Error::Cancelled) => return false,
            Err(e) => {
                eprintln!("error: {}: {e}", path.display());
                if let Error::AlreadyExists(taken) = &e
                    && !taken.is_dir()
                {
                    eprintln!("  use --force to replace it, or --output to choose another name");
                }
                all = false;
            }
        }
    }
    all
}

fn with_progress(
    path: &Path,
    progress: &Progress,
    work: impl Fn(&Path) -> muhur_core::Result<Outcome> + Sync,
) -> muhur_core::Result<Outcome> {
    if !io::stderr().is_terminal() {
        return work(path);
    }
    thread::scope(|scope| {
        let worker = scope.spawn(|| work(path));
        let mut shown = false;
        let mut ticks = 0;
        while !worker.is_finished() {
            thread::sleep(Duration::from_millis(20));
            ticks += 1;
            if ticks % 10 == 0 {
                eprint!("\r{:3.0}%", progress.fraction() * 100.0);
                shown = true;
            }
        }
        if shown {
            eprint!("\r    \r");
        }
        worker.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

fn key_path(chosen: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    chosen.or_else(muhur_core::default_key_path).context("no settings folder; give a path instead")
}

fn own_public_key(identity: Option<PathBuf>) -> anyhow::Result<Recipient> {
    let path = key_path(identity)?;
    if !path.exists() {
        bail!("no key at {}. Create one with `muhur keygen`", path.display());
    }
    Ok(muhur_core::read_public_key(&path)?)
}

fn own_key(identity: Option<PathBuf>, passphrase: Option<&Path>) -> anyhow::Result<KeyFile> {
    let path = key_path(identity)?;
    if !path.exists() {
        bail!("this needs a private key, and there is none at {}", path.display());
    }
    let ask = || match passphrase {
        Some(file) => read_passphrase(file).map_err(|e| Error::Io(io::Error::other(e))),
        None => prompt("Passphrase of your key: ").map_err(Error::Io),
    };
    muhur_core::load_key(&path, ask).with_context(|| path.display().to_string())
}

fn new_passphrase(file: Option<&Path>) -> anyhow::Result<SecretString> {
    if let Some(file) = file {
        return read_passphrase(file);
    }
    let first = prompt("New passphrase: ")?;
    if first.expose_secret().is_empty() {
        bail!(Error::EmptyPassphrase);
    }
    if muhur_core::strength(first.expose_secret()) < Strength::Fair {
        eprintln!("warning: this passphrase is easy to guess. `muhur generate` makes a strong one");
    }
    if first.expose_secret() != prompt("Repeat it: ")?.expose_secret() {
        bail!("the passphrases differ");
    }
    Ok(first)
}

fn prompt(text: &str) -> io::Result<SecretString> {
    rpassword::prompt_password(text).map(Into::into)
}

/// The first line of a file, or of standard input for "-".
fn read_passphrase(path: &Path) -> anyhow::Result<SecretString> {
    let mut text = Zeroizing::new(String::new());
    if path.as_os_str() == "-" {
        io::stdin().read_to_string(&mut text)?;
    } else {
        let mut file = fs::File::open(path).with_context(|| path.display().to_string())?;
        file.read_to_string(&mut text).with_context(|| path.display().to_string())?;
    }
    let line = text.lines().next().unwrap_or_default();
    if line.is_empty() {
        bail!(Error::EmptyPassphrase);
    }
    Ok(line.to_owned().into())
}

/// Results go to standard output, everything else to standard error.
fn print_line(text: &str) -> anyhow::Result<()> {
    writeln!(io::stdout(), "{text}").context("standard output")
}
