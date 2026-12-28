use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
};

use eframe::egui::{
    self, Align, CentralPanel, Color32, Context, Frame, Label, Layout, Margin, Panel, RichText,
    ScrollArea, Sense, TextEdit, TextStyle, Ui, UiBuilder, vec2,
};
use muhur_core::{Error, ExposeSecret, IfExists, Info, Locked, Options, Outcome, Recipient};
use zeroize::Zeroize;

use crate::{
    forms::{LockForm, NewPassphrase, UnlockForm, heading, main_button, problem, quiet},
    i18n::Lang,
    job::Job,
    stamp::{Face, stamp},
    theme::{palette, strong},
};

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Files,
    Text,
    Keys,
}

pub struct App {
    lang: Lang,
    tab: Tab,
    own: Option<Recipient>,
    files: Files,
    text: Text,
    keys: Keys,
}

impl App {
    pub fn new(paths: Vec<PathBuf>) -> Self {
        let mut files = Files::default();
        files.add(paths);
        Self {
            lang: Lang::detect(),
            tab: Tab::Files,
            own: own_public_key(),
            files,
            text: Text::default(),
            keys: Keys::default(),
        }
    }

    fn header(&mut self, ui: &mut Ui) {
        ui.horizontal_centered(|ui| {
            let p = palette(ui);
            ui.label(RichText::new("Mühür").font(strong(22.0)).color(p.stamp));
            ui.add_space(20.0);
            for (tab, name) in [
                (Tab::Files, self.lang.t("Dosyalar", "Files")),
                (Tab::Text, self.lang.t("Metin", "Text")),
                (Tab::Keys, self.lang.t("Anahtarım", "My key")),
            ] {
                if tab_button(ui, self.tab == tab, name) {
                    self.tab = tab;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (other, name) = match self.lang {
                    Lang::Tr => (Lang::En, "English"),
                    Lang::En => (Lang::Tr, "Türkçe"),
                };
                if ui.button(name).clicked() {
                    self.lang = other;
                    other.save();
                }
            });
        });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let dropped = ui.input(|i| i.raw.dropped_files.clone());
        let dropped: Vec<PathBuf> = dropped.iter().map(|file| file.path().to_path_buf()).collect();
        if !dropped.is_empty() {
            self.tab = Tab::Files;
            self.files.add(dropped);
        }
        self.files.poll();
        self.text.poll();
        if let Some(public) = self.keys.poll() {
            self.own = Some(public);
        }

        Panel::top("header")
            .exact_size(58.0)
            .frame(Frame::new().fill(palette(ui).paper).inner_margin(Margin::symmetric(24, 0)))
            .show(ui, |ui| self.header(ui));
        let margin = Frame::new().fill(palette(ui).paper).inner_margin(Margin::same(24));
        CentralPanel::default().frame(margin).show(ui, |ui| match self.tab {
            Tab::Files => self.files.ui(ui, self.lang, self.own.as_ref()),
            Tab::Text => self.text.ui(ui, self.lang, self.own.as_ref()),
            Tab::Keys => self.keys.ui(ui, self.lang, self.own.as_ref()),
        });
    }
}

fn own_public_key() -> Option<Recipient> {
    let path = muhur_core::default_key_path()?;
    path.exists().then(|| muhur_core::read_public_key(&path).ok())?
}

fn tab_button(ui: &mut Ui, selected: bool, name: &str) -> bool {
    let p = palette(ui);
    let color = if selected { p.text } else { p.quiet };
    let label = Label::new(RichText::new(name).size(16.0).color(color)).sense(Sense::click());
    let response = ui.add(label).on_hover_cursor(egui::CursorIcon::PointingHand);
    if selected || response.has_focus() {
        let line = response.rect.translate(vec2(0.0, 6.0));
        ui.painter().hline(line.x_range(), line.bottom(), egui::Stroke::new(3.0, p.stamp));
    }
    ui.add_space(10.0);
    response.clicked()
}

/// Two halves: the subject on the left, what to do with it on the right.
fn halves<T, R>(
    ui: &mut Ui,
    state: &mut T,
    left: impl FnOnce(&mut T, &mut Ui),
    right: impl FnOnce(&mut T, &mut Ui) -> R,
) -> R {
    let area = ui.available_rect_before_wrap();
    let gap = 32.0;
    let form = (area.width() * 0.46).clamp(310.0, 420.0);
    let (left_area, right_area) = area.split_left_right_at_x(area.right() - form - gap / 2.0);
    let left_area = left_area.with_max_x(left_area.right() - gap / 2.0);
    let right_area = right_area.with_min_x(right_area.left() + gap / 2.0);
    ui.scope_builder(UiBuilder::new().max_rect(left_area), |ui| left(state, ui));
    ui.scope_builder(UiBuilder::new().max_rect(right_area), |ui| {
        ScrollArea::vertical().id_salt("form").show(ui, |ui| right(state, ui)).inner
    })
    .inner
}

// ---------------------------------------------------------------- Files

type Results = Vec<(PathBuf, Result<Outcome, Error>)>;

struct Item {
    path: PathBuf,
    info: Option<Info>,
}

#[derive(Default)]
struct Files {
    items: Vec<Item>,
    destination: Option<PathBuf>,
    lock: LockForm,
    unlock: UnlockForm,
    job: Option<Job<Results>>,
    /// How many items the running job has finished.
    finished: Arc<AtomicUsize>,
    /// Whether the last run locked or unlocked, for the wording of its results.
    locking: bool,
    failed: Vec<(PathBuf, Error)>,
    problem: Option<Error>,
    done: Option<Results>,
}

/// What can be done with the current selection.
enum Plan {
    Lock,
    Unlock(Locked),
    /// Encrypted and ordinary files, or different kinds of lock, together.
    Unclear,
}

impl Files {
    fn add(&mut self, paths: Vec<PathBuf>) {
        if self.job.is_some() {
            return;
        }
        if self.done.is_some() {
            *self = Self::default();
        }
        self.failed.clear();
        self.problem = None;
        for path in paths {
            if !self.items.iter().any(|item| item.path == path) {
                let info = if path.is_dir() { None } else { muhur_core::inspect(&path).ok() };
                self.items.push(Item { path, info });
            }
        }
    }

    fn plan(&self) -> Plan {
        let mut locks = self.items.iter().map(|item| item.info.map(|info| info.locked));
        let first = locks.next().flatten();
        let alike = locks.all(|lock| match (first, lock) {
            (None, None) => true,
            (Some(a), Some(b)) => (a == Locked::ByPassphrase) == (b == Locked::ByPassphrase),
            _ => false,
        });
        match first {
            _ if !alike => Plan::Unclear,
            Some(locked) => Plan::Unlock(locked),
            None => Plan::Lock,
        }
    }

    fn poll(&mut self) {
        let Some(results) = self.job.as_mut().and_then(Job::poll) else { return };
        self.job = None;
        if results.iter().any(|(_, result)| result.is_ok()) {
            self.done = Some(results);
        } else {
            // Nothing was written, so stay on the form for another try.
            self.failed = results
                .into_iter()
                .filter_map(|(path, result)| Some((path, result.err()?)))
                .filter(|(_, error)| !matches!(error, Error::Cancelled))
                .collect();
        }
    }

    fn ui(&mut self, ui: &mut Ui, lang: Lang, own: Option<&Recipient>) {
        if self.items.is_empty() {
            return self.empty(ui, lang);
        }
        halves(
            ui,
            self,
            |s, ui| s.subject(ui, lang),
            |s, ui| {
                if s.done.is_some() {
                    s.results(ui, lang);
                } else if s.job.is_some() {
                    s.working(ui, lang);
                } else {
                    s.form(ui, lang, own);
                }
            },
        );
    }

    fn empty(&mut self, ui: &mut Ui, lang: Lang) {
        let over = ui.input(|i| !i.raw.hovered_files.is_empty());
        let diameter = (ui.available_height() - 110.0).clamp(260.0, 420.0);
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() - diameter - 100.0).max(0.0) / 2.0);
            let title = lang.t("Buraya bırakın", "Drop it here");
            let detail = lang.t(
                "Dosya ya da klasör kilitlenir,\nkilitli dosya açılır.",
                "Files and folders get locked,\nlocked files get opened.",
            );
            let clicked = stamp(ui, diameter, Face::Empty { over }, title, detail).clicked();
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                let width = self.pickers_width(ui, lang);
                ui.add_space((ui.available_width() - width).max(0.0) / 2.0);
                self.pickers(ui, lang, clicked);
            });
        });
    }

    fn picker_names(lang: Lang) -> [&'static str; 2] {
        [lang.t("Dosya seç…", "Choose files…"), lang.t("Klasör seç…", "Choose a folder…")]
    }

    fn pickers_width(&self, ui: &Ui, lang: Lang) -> f32 {
        let font = TextStyle::Button.resolve(ui.style());
        let text: f32 = Self::picker_names(lang)
            .map(|name| ui.painter().layout_no_wrap(name.into(), font.clone(), Color32::BLACK))
            .iter()
            .map(|galley| galley.size().x)
            .sum();
        text + 4.0 * ui.spacing().button_padding.x + ui.spacing().item_spacing.x
    }

    fn pickers(&mut self, ui: &mut Ui, lang: Lang, mut files: bool) {
        let [choose_files, choose_folder] = Self::picker_names(lang);
        files |= ui.button(choose_files).clicked();
        if files && let Some(paths) = rfd::FileDialog::new().pick_files() {
            self.add(paths);
        }
        if ui.button(choose_folder).clicked()
            && let Some(paths) = rfd::FileDialog::new().pick_folders()
        {
            self.add(paths);
        }
    }

    /// The left half: the stamp, and what it is about to be pressed on.
    fn subject(&mut self, ui: &mut Ui, lang: Lang) {
        let (face, title) = if self.done.is_some() {
            let title = if self.locking {
                lang.t("Kilitlendi", "Locked")
            } else {
                lang.t("Açıldı", "Opened")
            };
            (Face::Done, title.to_owned())
        } else if let Some(job) = &self.job {
            let fraction = job.progress.fraction();
            let percent = format!("{:.0}", fraction * 100.0);
            (Face::Working(fraction), lang.t("%", "").to_owned() + &percent + lang.t("", "%"))
        } else {
            let title = match self.plan() {
                Plan::Lock => lang.t("Kilitlenecek", "To lock"),
                Plan::Unlock(_) => lang.t("Açılacak", "To unlock"),
                Plan::Unclear => "",
            };
            (Face::Ready, title.to_owned())
        };
        let total = self.items.len();
        let part = match &self.done {
            Some(results) => results.iter().filter(|(_, result)| result.is_ok()).count(),
            None if self.job.is_some() => (self.finished.load(Relaxed) + 1).min(total),
            None => total,
        };
        let count = match total {
            1 => lang.t("1 öğe", "1 item").to_owned(),
            _ if part < total || self.job.is_some() => format!("{part} / {total}"),
            _ => format!("{total} {}", lang.t("öğe", "items")),
        };
        let diameter = (ui.available_height() * 0.52).min(ui.available_width()).max(180.0);
        ui.vertical_centered(|ui| {
            if title.is_empty() {
                stamp(ui, diameter, face, &count, "");
            } else {
                stamp(ui, diameter, face, &title, &count);
            }
        });
        ui.add_space(12.0);
        let busy = self.job.is_some() || self.done.is_some();
        let mut remove = None;
        let list_height = ui.available_height() - 48.0;
        ScrollArea::vertical().id_salt("items").max_height(list_height).show(ui, |ui| {
            for (index, item) in self.items.iter().enumerate() {
                ui.horizontal(|ui| {
                    if !busy {
                        let name = lang.t("Çıkar", "Remove");
                        if ui.small_button("×").on_hover_text(name).clicked() {
                            remove = Some(index);
                        }
                    }
                    let mut text = file_name(&item.path);
                    if let Some(info) = item.info {
                        text = format!("{text}, {}", lang.locked(info.locked));
                    } else if item.path.is_dir() {
                        text = format!("{text}, {}", lang.t("klasör", "folder"));
                    }
                    let full = item.path.display().to_string();
                    ui.add(Label::new(text).truncate()).on_hover_text(full);
                });
            }
        });
        if let Some(index) = remove {
            self.items.remove(index);
            self.failed.clear();
        }
        if !busy {
            ui.horizontal(|ui| self.pickers(ui, lang, false));
        }
    }

    fn form(&mut self, ui: &mut Ui, lang: Lang, own: Option<&Recipient>) {
        let plan = self.plan();
        let go = match plan {
            Plan::Unclear => {
                heading(ui, lang.t("Bunlar birlikte işlenemez", "These do not go together"));
                ui.label(lang.t(
                    "Kilitlenecek dosyaları, parolayla kilitli dosyaları ve anahtara kilitli dosyaları ayrı ayrı ekleyin.",
                    "Add files to lock, files locked with a passphrase, and files locked to a key separately.",
                ));
                return;
            }
            Plan::Lock => {
                heading(ui, lang.t("Kilitle", "Lock"));
                let entered = self.lock.ui(ui, lang, own);
                self.destination(ui, lang);
                self.failures(ui, lang);
                main_button(ui, self.lock.ready(), lang.t("Kilitle", "Lock")) || entered
            }
            Plan::Unlock(locked) => {
                heading(ui, lang.t("Kilidi aç", "Unlock"));
                let entered = self.unlock.ui(ui, lang, locked, own.is_some());
                self.destination(ui, lang);
                self.failures(ui, lang);
                let ready = self.unlock.ready(locked, own.is_some());
                main_button(ui, ready, lang.t("Kilidi aç", "Unlock")) || entered
            }
        };
        if go {
            self.failed.clear();
            self.problem = self.start(ui.ctx(), &plan, own).err();
        }
    }

    fn destination(&mut self, ui: &mut Ui, lang: Lang) {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let place = match &self.destination {
                Some(folder) => folder.display().to_string(),
                None => lang.t("aslının yanına", "next to the original").into(),
            };
            quiet(ui, format!("{} {place}", lang.t("Kaydedilecek yer:", "Saved")));
            if ui.link(lang.t("Değiştir", "Change")).clicked()
                && let Some(folder) = rfd::FileDialog::new().pick_folder()
            {
                self.destination = Some(folder);
            }
        });
        ui.add_space(4.0);
    }

    fn failures(&self, ui: &mut Ui, lang: Lang) {
        if let Some(error) = &self.problem {
            problem(ui, &lang.error(error));
        }
        for (path, error) in &self.failed {
            let text = lang.error(error);
            if self.items.len() == 1 {
                problem(ui, &text);
            } else {
                problem(ui, &format!("{}: {text}", file_name(path)));
            }
        }
    }

    fn start(&mut self, ctx: &Context, plan: &Plan, own: Option<&Recipient>) -> Result<(), Error> {
        let paths: Vec<PathBuf> = self.items.iter().map(|item| item.path.clone()).collect();
        let options = Options {
            folder: self.destination.clone(),
            if_exists: IfExists::Rename,
            ..Options::default()
        };
        let finished = Arc::new(AtomicUsize::new(0));
        self.finished = Arc::clone(&finished);
        match plan {
            Plan::Unclear => {}
            Plan::Lock => {
                let lock = self.lock.lock(own)?;
                self.locking = true;
                self.job = Some(Job::start(ctx, move |progress| {
                    each(paths, &finished, |path| {
                        muhur_core::encrypt_path(path, &lock, &options, progress)
                    })
                }));
            }
            Plan::Unlock(locked) => {
                let Some(opener) = self.unlock.opener(*locked) else { return Ok(()) };
                self.locking = false;
                self.job = Some(Job::start(ctx, move |progress| {
                    let unlock = match opener.unlock() {
                        Ok(unlock) => unlock,
                        Err(e) => return vec![(paths[0].clone(), Err(e))],
                    };
                    each(paths, &finished, |path| {
                        muhur_core::decrypt_path(path, &unlock, &options, progress)
                    })
                }));
            }
        }
        Ok(())
    }

    fn working(&self, ui: &mut Ui, lang: Lang) {
        let Some(job) = &self.job else { return };
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
        heading(
            ui,
            if self.locking {
                lang.t("Kilitleniyor", "Locking")
            } else {
                lang.t("Kilit açılıyor", "Unlocking")
            },
        );
        quiet(
            ui,
            lang.t(
                "Paroladan anahtar üretmek, tahmin denemelerini zorlaştırmak için bilerek yaklaşık bir saniye sürer.",
                "Turning a passphrase into a key takes about a second on purpose, to slow down guessing.",
            ),
        );
        ui.add_space(8.0);
        if ui.button(lang.t("İptal", "Cancel")).clicked() {
            job.progress.cancel();
        }
    }

    fn results(&mut self, ui: &mut Ui, lang: Lang) {
        let Some(results) = &self.done else { return };
        let mut folder = None;
        for (path, result) in results {
            match result {
                Ok(outcome) => {
                    ui.label(RichText::new(file_name(&outcome.path)).font(strong(16.0)));
                    folder = outcome.path.parent().map(Path::to_path_buf);
                    if let Some(folder) = &folder {
                        quiet(ui, folder.display().to_string());
                    }
                    if !outcome.skipped.is_empty() {
                        let text = lang.t(
                            "Bağlantı ya da özel dosya oldukları için alınmadı:",
                            "Left out, because they are links or special files:",
                        );
                        problem(ui, text);
                        for path in &outcome.skipped {
                            quiet(ui, path.display().to_string());
                        }
                    }
                    for (from, to) in &outcome.renamed {
                        let text = lang.t("Adı değişti:", "Renamed:");
                        quiet(ui, format!("{text} {from}, {}", to.display()));
                    }
                }
                Err(error) => {
                    ui.label(RichText::new(file_name(path)).font(strong(16.0)));
                    problem(ui, &lang.error(error));
                }
            }
            ui.add_space(6.0);
        }
        if self.locking {
            self.lock.reminder(ui, lang);
            quiet(
                ui,
                lang.t(
                    "Aslı yerinde duruyor. Silmeden önce kilitli dosyayı bir kez açmayı deneyin.",
                    "The original is still there. Try opening the locked file once before deleting it.",
                ),
            );
        }
        ui.add_space(8.0);
        let again = main_button(ui, true, lang.t("Yeni işlem", "Start again"));
        if let Some(folder) = folder
            && ui.button(lang.t("Klasörü aç", "Open the folder")).clicked()
        {
            // Failing to open a file manager needs no message: nothing happens
            // on screen, and the path is shown above.
            let _ = open::that_detached(folder);
        }
        if again {
            *self = Self::default();
        }
    }
}

fn each(
    paths: Vec<PathBuf>,
    finished: &AtomicUsize,
    mut work: impl FnMut(&Path) -> Result<Outcome, Error>,
) -> Results {
    let mut results = Results::new();
    for path in paths {
        let result = work(&path);
        let stop = matches!(result, Err(Error::Cancelled));
        results.push((path, result));
        finished.fetch_add(1, Relaxed);
        if stop {
            break;
        }
    }
    results
}

fn file_name(path: &Path) -> String {
    path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned()
}

// ---------------------------------------------------------------- Text

#[derive(Default)]
struct Text {
    text: String,
    info: Option<Info>,
    lock: LockForm,
    unlock: UnlockForm,
    job: Option<Job<Result<String, Error>>>,
    locking: bool,
    problem: Option<Error>,
    done: bool,
}

impl Drop for Text {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl Text {
    fn poll(&mut self) {
        let Some(result) = self.job.as_mut().and_then(Job::poll) else { return };
        self.job = None;
        match result {
            Ok(text) => {
                self.text.zeroize();
                self.text = text;
                self.done = true;
            }
            Err(error) => self.problem = Some(error),
        }
    }

    fn ui(&mut self, ui: &mut Ui, lang: Lang, own: Option<&Recipient>) {
        halves(ui, self, |s, ui| s.editor(ui, lang), |s, ui| s.form(ui, lang, own));
    }

    fn editor(&mut self, ui: &mut Ui, lang: Lang) {
        let label = if !self.done {
            lang.t(
                "Mesajınız ya da size gelen kilitli metin",
                "Your message, or a locked text you received",
            )
        } else if self.locking {
            lang.t("Kilitli metin", "Locked text")
        } else {
            lang.t("Mesaj", "Message")
        };
        let label = ui.label(label);
        let editable = self.job.is_none() && !self.done;
        let locked = if editable { self.info.is_some() } else { self.locking == self.done };
        let height = ui.available_height() - if self.done { 44.0 } else { 0.0 };
        ScrollArea::vertical().id_salt("text").max_height(height).show(ui, |ui| {
            let mut unchanging = self.text.as_str();
            let buffer: &mut dyn egui::TextBuffer =
                if editable { &mut self.text } else { &mut unchanging };
            let mut field = TextEdit::multiline(buffer)
                .desired_width(f32::INFINITY)
                .margin(vec2(12.0, 10.0))
                .min_size(vec2(0.0, height - 4.0));
            if locked {
                field = field.font(TextStyle::Monospace);
            }
            if ui.add(field).labelled_by(label.id).changed() {
                self.info = muhur_core::inspect_text(&self.text).ok().filter(|i| i.armored);
                self.problem = None;
            }
        });
        if self.done {
            ui.horizontal(|ui| {
                if ui.button(lang.t("Kopyala", "Copy")).clicked() {
                    ui.ctx().copy_text(self.text.clone());
                }
            });
        }
    }

    fn form(&mut self, ui: &mut Ui, lang: Lang, own: Option<&Recipient>) {
        if self.done {
            if self.locking {
                heading(ui, lang.t("Metin kilitlendi", "The text is locked"));
                ui.label(lang.t(
                    "Kopyalayıp e-posta ya da mesajla gönderebilirsiniz. Parolayı aynı yoldan göndermeyin.",
                    "Copy it into an e-mail or a chat. Do not send the passphrase the same way.",
                ));
                ui.add_space(8.0);
                self.lock.reminder(ui, lang);
            } else {
                heading(ui, lang.t("Metin açıldı", "The text is open"));
                ui.label(lang.t("Hiçbir yere kaydedilmedi.", "It was not saved anywhere."));
            }
            ui.add_space(8.0);
            if main_button(ui, true, lang.t("Yeni metin", "New text")) {
                *self = Self::default();
            }
            return;
        }
        if self.job.is_some() {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(lang.t("Çalışıyor…", "Working…"));
            });
            return;
        }
        let has_key = own.is_some();
        let has_text = !self.text.trim().is_empty();
        let locked = self.info.map(|info| info.locked);
        let action = match locked {
            None => lang.t("Kilitle", "Lock"),
            Some(_) => lang.t("Kilidi aç", "Unlock"),
        };
        heading(ui, action);
        let (entered, ready) = match locked {
            None => (self.lock.ui(ui, lang, own), self.lock.ready()),
            Some(locked) => {
                (self.unlock.ui(ui, lang, locked, has_key), self.unlock.ready(locked, has_key))
            }
        };
        if let Some(error) = &self.problem {
            problem(ui, &lang.error(error));
        }
        ui.add_space(4.0);
        let clicked = main_button(ui, ready && has_text, action);
        if (clicked || entered) && has_text {
            self.problem = self.start(ui.ctx(), own).err();
        }
    }

    fn start(&mut self, ctx: &Context, own: Option<&Recipient>) -> Result<(), Error> {
        let text = zeroize::Zeroizing::new(self.text.clone());
        self.locking = self.info.is_none();
        match self.info {
            None => {
                let lock = self.lock.lock(own)?;
                self.job = Some(Job::start(ctx, move |_| muhur_core::encrypt_text(&text, &lock)));
            }
            Some(info) => {
                let Some(opener) = self.unlock.opener(info.locked) else { return Ok(()) };
                self.job = Some(Job::start(ctx, move |_| {
                    let message = muhur_core::decrypt_text(&text, &opener.unlock()?)?;
                    Ok(message.expose_secret().to_owned())
                }));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- Keys

#[derive(Default)]
struct Keys {
    passphrase: NewPassphrase,
    job: Option<Job<Result<Recipient, Error>>>,
    problem: Option<Error>,
}

impl Keys {
    fn poll(&mut self) -> Option<Recipient> {
        let result = self.job.as_mut()?.poll()?;
        self.job = None;
        result.map_err(|error| self.problem = Some(error)).ok()
    }

    fn ui(&mut self, ui: &mut Ui, lang: Lang, own: Option<&Recipient>) {
        ScrollArea::vertical().show(ui, |ui| {
            ui.set_max_width(520.0);
            match own {
                Some(public) => self.show(ui, lang, public),
                None => self.create(ui, lang),
            }
            if let Some(error) = &self.problem {
                problem(ui, &lang.error(error));
            }
        });
    }

    fn create(&mut self, ui: &mut Ui, lang: Lang) {
        heading(ui, lang.t("Anahtarınızı oluşturun", "Create your key"));
        ui.label(lang.t(
            "Anahtarın iki yarısı olur. Açık yarısını herkese verebilirsiniz: onunla kilitlenen dosyayı yalnızca siz açarsınız. Özel yarısı bu bilgisayarda, seçeceğiniz parolayla kilitli durur.",
            "A key has two halves. Give the public half to anyone: only you can open what they lock with it. The private half stays on this computer, locked with a passphrase you choose.",
        ));
        ui.add_space(8.0);
        ui.add_enabled_ui(self.job.is_none(), |ui| {
            let entered = self.passphrase.ui(ui, lang);
            ui.add_space(4.0);
            let clicked =
                main_button(ui, self.passphrase.ready(), lang.t("Anahtar oluştur", "Create key"));
            if (clicked || entered)
                && let Some(path) = muhur_core::default_key_path()
            {
                let secret = self.passphrase.secret();
                self.problem = None;
                self.job =
                    Some(Job::start(ui.ctx(), move |_| muhur_core::generate_key(&path, &secret)));
            }
        });
    }

    fn show(&mut self, ui: &mut Ui, lang: Lang, public: &Recipient) {
        self.passphrase.reminder(ui, lang);
        let text = public.to_string();
        heading(ui, lang.t("Açık anahtarınız", "Your public key"));
        ui.label(lang.t(
            "Size dosya göndermek isteyenlere verin. Gizli değildir.",
            "Give it to anyone who wants to send you files. It is not secret.",
        ));
        Frame::new().fill(palette(ui).inset).inner_margin(Margin::same(12)).show(ui, |ui| {
            let short = format!("{}…{}", &text[..40], &text[text.len() - 12..]);
            ui.add(Label::new(RichText::new(short).monospace()).truncate());
        });
        ui.horizontal(|ui| {
            if ui.button(lang.t("Kopyala", "Copy")).clicked() {
                ui.ctx().copy_text(text.clone());
            }
            if ui.button(lang.t("Dosya olarak kaydet…", "Save as a file…")).clicked()
                && let Some(path) =
                    rfd::FileDialog::new().set_file_name("muhur-public-key.txt").save_file()
            {
                self.problem = std::fs::write(path, format!("{text}\n")).map_err(Error::from).err();
            }
        });
        ui.add_space(20.0);
        heading(ui, lang.t("Özel anahtarınız", "Your private key"));
        ui.label(lang.t(
            "Bu dosyanın yedeğini alın. Dosya ya da parolası kaybolursa, size kilitlenmiş hiçbir şey açılamaz.",
            "Back this file up. If the file or its passphrase is lost, nothing locked to you can be opened.",
        ));
        if let Some(path) = muhur_core::default_key_path() {
            ui.add(Label::new(RichText::new(path.display().to_string()).color(palette(ui).quiet)));
            if let Some(folder) = path.parent()
                && ui.button(lang.t("Klasörü aç", "Open the folder")).clicked()
            {
                let _ = open::that_detached(folder);
            }
        }
    }
}
