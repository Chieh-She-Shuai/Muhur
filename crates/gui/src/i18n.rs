use muhur_core::{Error, Locked, Strength};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Tr,
    En,
}

impl Lang {
    /// Both wordings side by side, so neither can be forgotten.
    pub fn t<'a>(self, tr: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Tr => tr,
            Self::En => en,
        }
    }

    pub fn detect() -> Self {
        let saved = settings_file().and_then(|path| std::fs::read_to_string(path).ok());
        let code = saved.or_else(sys_locale::get_locale).unwrap_or_default();
        if code.to_ascii_lowercase().starts_with("tr") { Self::Tr } else { Self::En }
    }

    /// Best effort: at worst the choice has to be made again next time.
    pub fn save(self) {
        let Some(path) = settings_file() else { return };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, self.t("tr", "en"));
    }

    pub fn strength(self, strength: Strength) -> &'static str {
        match strength {
            Strength::VeryWeak => self.t("Çok kolay tahmin edilir", "Very easy to guess"),
            Strength::Weak => self.t("Kolay tahmin edilir", "Easy to guess"),
            Strength::Fair => self.t("İdare eder", "Fair"),
            Strength::Strong => self.t("Güçlü", "Strong"),
        }
    }

    pub fn locked(self, locked: Locked) -> &'static str {
        match locked {
            Locked::ByPassphrase => self.t("parolayla kilitli", "locked with a passphrase"),
            Locked::ToKey { .. } => self.t("anahtara kilitli", "locked to a key"),
        }
    }

    pub fn error(self, error: &Error) -> String {
        let Self::Tr = self else {
            let mut text = error.to_string();
            if let Some(first) = text.get(..1) {
                let upper = first.to_uppercase();
                text.replace_range(..1, &upper);
            }
            return text;
        };
        match error {
            Error::WrongPassphrase => "Parola yanlış".into(),
            Error::WrongKey => "Bu anahtar dosyayı açamıyor".into(),
            Error::NeedsPassphrase => "Bu dosya anahtarla değil, parolayla kilitli".into(),
            Error::NeedsKey => "Bu dosya parolayla değil, anahtarla kilitli".into(),
            Error::Damaged => "Veri bozuk, eksik ya da değiştirilmiş".into(),
            Error::NotEncrypted => "Bu, age biçiminde şifrelenmiş bir dosya değil".into(),
            Error::ExcessiveWork => "Dosya, açılmak için aşırı işlem gücü istiyor".into(),
            Error::EmptyPassphrase => "Parola boş".into(),
            Error::NoRecipients => "Alıcı anahtarı girilmedi".into(),
            Error::BadPublicKey(key) => format!("Geçerli bir açık anahtar değil: {key}"),
            Error::MixedRecipients => {
                "Kuantum sonrası ve klasik anahtarlar aynı dosyada birlikte kullanılamaz".into()
            }
            Error::BadKeyFile(path) => {
                format!("Kullanılabilir bir özel anahtar yok: {}", path.display())
            }
            Error::AlreadyExists(path) => format!("Zaten var: {}", path.display()),
            Error::SameFile(path) => format!("Girdi ve çıktı aynı dosya: {}", path.display()),
            Error::OutputInsideInput => "Çıktı, şifrelenen klasörün içine yazılamaz".into(),
            Error::Unsupported(path) => {
                format!("Sıradan bir dosya ya da klasör değil: {}", path.display())
            }
            Error::ChangedWhileReading(path) => {
                format!("Okunurken değişti: {}", path.display())
            }
            Error::UnsafeArchive(entry) => format!("Arşivde güvensiz bir kayıt var: {entry}"),
            Error::Cancelled => "İptal edildi".into(),
            Error::Path { path, source } => format!("{}: {source}", path.display()),
            Error::Io(source) => source.to_string(),
        }
    }
}

fn settings_file() -> Option<std::path::PathBuf> {
    Some(muhur_core::default_key_path()?.with_file_name("language"))
}
