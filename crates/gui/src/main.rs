#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod forms;
mod i18n;
mod job;
mod stamp;
mod theme;

use eframe::egui;

fn main() -> eframe::Result {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png"))
        .expect("bundled icon is valid");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Mühür")
            .with_app_id("muhur")
            .with_inner_size([860.0, 620.0])
            .with_min_inner_size([700.0, 540.0])
            .with_icon(icon),
        ..Default::default()
    };
    // Files opened with Muhur, or dropped on its icon, arrive as arguments.
    let paths = std::env::args_os().skip(1).map(Into::into).collect();
    eframe::run_native(
        "Mühür",
        options,
        Box::new(|cc| {
            theme::apply(&cc.egui_ctx);
            Ok(Box::new(app::App::new(paths)))
        }),
    )
}
