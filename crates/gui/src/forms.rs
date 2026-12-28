//! The two forms every screen shares: how to lock and how to unlock.

use std::path::PathBuf;

use eframe::egui::{self, Button, RichText, TextEdit, Ui, vec2};
use muhur_core::{
    Error, ExposeSecret, KeyFile, Lock, Locked, Recipient, SecretString, Strength, Unlock,
};
use zeroize::Zeroize;

use crate::{
    i18n::Lang,
    theme::{palette, strong},
};

pub fn heading(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).font(strong(20.0)));
}

pub fn quiet(ui: &mut Ui, text: impl Into<String>) {
    let color = palette(ui).quiet;
    ui.label(RichText::new(text).color(color).size(13.5));
}

pub fn problem(ui: &mut Ui, text: &str) {
    let color = palette(ui).bad;
    ui.label(RichText::new(text).color(color));
}

pub fn main_button(ui: &mut Ui, enabled: bool, text: &str) -> bool {
    let p = palette(ui);
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        widgets.inactive.weak_bg_fill = p.stamp;
        widgets.hovered.weak_bg_fill = p.stamp_hover;
        widgets.active.weak_bg_fill = p.stamp_hover;
        let text = RichText::new(text).font(strong(16.0)).color(p.on_stamp);
        let size = vec2(ui.available_width(), 42.0);
        ui.add_enabled_ui(enabled, |ui| ui.add_sized(size, Button::new(text)).clicked()).inner
    })
    .inner
}

/// A passphrase being typed or chosen for the first time.
#[derive(Default)]
pub struct NewPassphrase {
    text: String,
    repeat: String,
    shown: bool,
    generated: bool,
    strength: Option<Strength>,
}

impl Drop for NewPassphrase {
    fn drop(&mut self) {
        self.text.zeroize();
        self.repeat.zeroize();
    }
}

impl NewPassphrase {
    /// Returns true when Enter was pressed on a usable passphrase.
    pub fn ui(&mut self, ui: &mut Ui, lang: Lang) -> bool {
        let mut entered =
            passphrase_field(ui, lang.t("Parola", "Passphrase"), &mut self.text, self.shown);
        if entered.changed {
            self.generated = false;
            self.strength = (!self.text.is_empty()).then(|| muhur_core::strength(&self.text));
        }
        if let Some(strength) = self.strength {
            strength_bar(ui, lang, strength);
        }
        if !self.shown {
            let label = lang.t("Parola, tekrar", "Passphrase, again");
            entered.enter |= passphrase_field(ui, label, &mut self.repeat, false).enter;
            if !self.repeat.is_empty() && !self.text.starts_with(&self.repeat) {
                problem(ui, lang.t("Parolalar aynı değil", "The passphrases differ"));
            }
        }
        ui.horizontal(|ui| {
            if ui.button(lang.t("Güçlü parola üret", "Generate a strong one")).clicked() {
                self.text.zeroize();
                self.repeat.zeroize();
                self.text = muhur_core::generate_passphrase().expose_secret().to_owned();
                self.strength = Some(Strength::Strong);
                self.generated = true;
                self.shown = true;
            }
            if self.generated && ui.button(lang.t("Kopyala", "Copy")).clicked() {
                ui.ctx().copy_text(self.text.clone());
            }
            ui.checkbox(&mut self.shown, lang.t("Göster", "Show"));
        });
        quiet(
            ui,
            lang.t(
                "Parolayı saklayın. Unutulursa veriyi kimse geri getiremez.",
                "Keep the passphrase safe. If it is lost, nobody can recover the data.",
            ),
        );
        entered.enter && self.ready()
    }

    pub fn ready(&self) -> bool {
        !self.text.is_empty() && (self.shown || self.text == self.repeat)
    }

    pub fn secret(&self) -> SecretString {
        self.text.clone().into()
    }

    /// A last chance to save a passphrase the user never typed.
    pub fn reminder(&self, ui: &mut Ui, lang: Lang) {
        if !self.generated {
            return;
        }
        ui.label(lang.t(
            "Üretilen parola. Saklamadan geçmeyin, bir daha gösterilmez.",
            "The generated passphrase. Save it now, it will not be shown again.",
        ));
        ui.horizontal(|ui| {
            ui.label(RichText::new(&self.text).monospace());
            if ui.button(lang.t("Kopyala", "Copy")).clicked() {
                ui.ctx().copy_text(self.text.clone());
            }
        });
        ui.add_space(8.0);
    }
}

struct Typed {
    changed: bool,
    enter: bool,
}

fn passphrase_field(ui: &mut Ui, label: &str, text: &mut String, shown: bool) -> Typed {
    let label = ui.label(label);
    let field = TextEdit::singleline(text)
        .password(!shown)
        .desired_width(f32::INFINITY)
        .margin(vec2(10.0, 8.0));
    let response = ui.add(field).labelled_by(label.id);
    let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    Typed { changed: response.changed(), enter }
}

fn strength_bar(ui: &mut Ui, lang: Lang, strength: Strength) {
    let p = palette(ui);
    let (filled, color) = match strength {
        Strength::VeryWeak => (1, p.bad),
        Strength::Weak => (2, p.bad),
        Strength::Fair => (3, p.stamp),
        Strength::Strong => (4, p.good),
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for part in 0..4 {
            let (rect, _) = ui.allocate_exact_size(vec2(26.0, 5.0), egui::Sense::hover());
            ui.painter().rect_filled(rect, 1.0, if part < filled { color } else { p.line });
        }
        ui.add_space(6.0);
        ui.label(RichText::new(lang.strength(strength)).color(color).size(13.5));
    });
}

#[derive(Default)]
pub struct LockForm {
    by_key: bool,
    passphrase: NewPassphrase,
    keys: String,
    also_me: bool,
    problem: Option<String>,
}

impl LockForm {
    pub fn ui(&mut self, ui: &mut Ui, lang: Lang, own: Option<&Recipient>) -> bool {
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.by_key, false, lang.t("Parolayla", "With a passphrase"));
            ui.add_space(10.0);
            ui.radio_value(
                &mut self.by_key,
                true,
                lang.t("Kişiye özel anahtarla", "To someone's key"),
            );
        });
        ui.add_space(4.0);
        if !self.by_key {
            return self.passphrase.ui(ui, lang);
        }
        let label = ui.label(lang.t(
            "Alıcının açık anahtarı, her satıra bir tane",
            "Recipient's public key, one per line",
        ));
        egui::ScrollArea::vertical().id_salt("keys").max_height(110.0).show(ui, |ui| {
            let field = TextEdit::multiline(&mut self.keys)
                .hint_text("age1…")
                .desired_rows(4)
                .desired_width(f32::INFINITY)
                .margin(vec2(10.0, 8.0));
            ui.add(field).labelled_by(label.id);
        });
        if ui.button(lang.t("Anahtar dosyası ekle…", "Add from a file…")).clicked()
            && let Some(paths) = rfd::FileDialog::new().pick_files()
        {
            self.problem = None;
            for path in paths {
                match std::fs::read_to_string(&path) {
                    Ok(text) if Recipient::parse_list(&text).is_ok_and(|keys| !keys.is_empty()) => {
                        if !self.keys.is_empty() && !self.keys.ends_with('\n') {
                            self.keys.push('\n');
                        }
                        self.keys.push_str(text.trim());
                    }
                    _ => {
                        let text = lang.t("İçinde açık anahtar yok: ", "No public key in ");
                        self.problem = Some(format!("{text}{}", path.display()));
                    }
                }
            }
        }
        if let Some(text) = &self.problem {
            problem(ui, text);
        }
        if own.is_some() {
            ui.checkbox(&mut self.also_me, lang.t("Ben de açabileyim", "I can open it too"));
        }
        quiet(
            ui,
            lang.t(
                "Yalnızca bu anahtarların sahipleri açabilir. Parola paylaşmanız gerekmez.",
                "Only the owners of these keys can open it. No passphrase to share.",
            ),
        );
        false
    }

    pub fn ready(&self) -> bool {
        if self.by_key {
            self.also_me || !self.keys.trim().is_empty()
        } else {
            self.passphrase.ready()
        }
    }

    pub fn reminder(&self, ui: &mut Ui, lang: Lang) {
        if !self.by_key {
            self.passphrase.reminder(ui, lang);
        }
    }

    pub fn lock(&self, own: Option<&Recipient>) -> Result<Lock, Error> {
        if !self.by_key {
            return Ok(Lock::Passphrase(self.passphrase.secret()));
        }
        let mut recipients = Recipient::parse_list(&self.keys)?;
        if self.also_me {
            recipients.extend(own.cloned());
        }
        Ok(Lock::Recipients(recipients))
    }
}

/// What a worker thread needs to open something. Unlocking a key is slow, so
/// it happens there and not here.
pub enum Opener {
    Passphrase(SecretString),
    KeyFile { path: PathBuf, passphrase: SecretString },
}

impl Opener {
    pub fn unlock(self) -> Result<Unlock, Error> {
        match self {
            Self::Passphrase(secret) => Ok(Unlock::Passphrase(secret)),
            Self::KeyFile { path, passphrase } => {
                let key: KeyFile = muhur_core::load_key(&path, || Ok(passphrase))?;
                Ok(Unlock::Key(key))
            }
        }
    }
}

#[derive(Default)]
pub struct UnlockForm {
    passphrase: String,
    shown: bool,
    key_file: Option<PathBuf>,
}

impl Drop for UnlockForm {
    fn drop(&mut self) {
        self.passphrase.zeroize();
    }
}

impl UnlockForm {
    pub fn ui(&mut self, ui: &mut Ui, lang: Lang, locked: Locked, has_own_key: bool) -> bool {
        let by_key = matches!(locked, Locked::ToKey { .. });
        if by_key {
            match &self.key_file {
                Some(path) => quiet(ui, path.display().to_string()),
                None if has_own_key => {
                    quiet(ui, lang.t("Sizin anahtarınızla açılacak.", "Will be opened with your key."));
                }
                None => problem(
                    ui,
                    lang.t(
                        "Açmak için özel anahtar gerekiyor ve bu bilgisayarda kayıtlı bir tane yok.",
                        "This needs a private key, and none is stored on this computer.",
                    ),
                ),
            }
            if ui.button(lang.t("Başka anahtar dosyası seç…", "Use another key file…")).clicked()
                && let Some(path) = rfd::FileDialog::new().pick_file()
            {
                self.key_file = Some(path);
            }
        }
        let label = if by_key {
            lang.t("Anahtarınızın parolası", "Passphrase of the key")
        } else {
            lang.t("Parola", "Passphrase")
        };
        let typed = passphrase_field(ui, label, &mut self.passphrase, self.shown);
        ui.checkbox(&mut self.shown, lang.t("Göster", "Show"));
        typed.enter && self.ready(locked, has_own_key)
    }

    pub fn ready(&self, locked: Locked, has_own_key: bool) -> bool {
        match locked {
            Locked::ByPassphrase => !self.passphrase.is_empty(),
            // Key files from other tools may have no passphrase.
            Locked::ToKey { .. } => {
                self.key_file.is_some() || (has_own_key && !self.passphrase.is_empty())
            }
        }
    }

    pub fn opener(&self, locked: Locked) -> Option<Opener> {
        let passphrase: SecretString = self.passphrase.clone().into();
        Some(match locked {
            Locked::ByPassphrase => Opener::Passphrase(passphrase),
            Locked::ToKey { .. } => {
                let path = self.key_file.clone().or_else(muhur_core::default_key_path)?;
                Opener::KeyFile { path, passphrase }
            }
        })
    }
}
