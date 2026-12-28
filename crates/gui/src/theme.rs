//! White paper and violet-blue stamp ink, the colours of a stamped document.

use std::sync::Arc;

use eframe::egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Theme, Ui, Visuals, vec2,
};

#[derive(Clone, Copy)]
pub struct Palette {
    pub paper: Color32,
    /// Fields, side panels and anything set into the paper.
    pub inset: Color32,
    pub line: Color32,
    pub text: Color32,
    pub quiet: Color32,
    pub stamp: Color32,
    pub stamp_hover: Color32,
    pub on_stamp: Color32,
    pub good: Color32,
    pub bad: Color32,
}

const LIGHT: Palette = Palette {
    paper: Color32::from_rgb(0xff, 0xff, 0xff),
    inset: Color32::from_rgb(0xf0, 0xf2, 0xfa),
    line: Color32::from_rgb(0xc9, 0xce, 0xe4),
    text: Color32::from_rgb(0x17, 0x1c, 0x3f),
    quiet: Color32::from_rgb(0x58, 0x5f, 0x85),
    stamp: Color32::from_rgb(0x3d, 0x35, 0xb5),
    stamp_hover: Color32::from_rgb(0x2f, 0x28, 0x94),
    on_stamp: Color32::WHITE,
    good: Color32::from_rgb(0x1a, 0x73, 0x50),
    bad: Color32::from_rgb(0xb0, 0x23, 0x34),
};

const DARK: Palette = Palette {
    paper: Color32::from_rgb(0x1b, 0x1f, 0x38),
    inset: Color32::from_rgb(0x26, 0x2b, 0x4a),
    line: Color32::from_rgb(0x45, 0x4c, 0x76),
    text: Color32::from_rgb(0xec, 0xee, 0xfa),
    quiet: Color32::from_rgb(0xa9, 0xb0, 0xd4),
    stamp: Color32::from_rgb(0xa9, 0xa4, 0xff),
    stamp_hover: Color32::from_rgb(0xc4, 0xc0, 0xff),
    on_stamp: Color32::from_rgb(0x17, 0x1c, 0x3f),
    good: Color32::from_rgb(0x74, 0xd3, 0xaa),
    bad: Color32::from_rgb(0xff, 0x9a, 0xa2),
};

pub fn palette(ui: &Ui) -> Palette {
    if ui.visuals().dark_mode { DARK } else { LIGHT }
}

pub fn strong(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("strong".into()))
}

pub fn apply(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    for (name, bytes) in [
        ("fira", &include_bytes!("../assets/FiraSans-Regular.ttf")[..]),
        ("fira-strong", include_bytes!("../assets/FiraSans-SemiBold.ttf")),
    ] {
        fonts.font_data.insert(name.into(), Arc::new(FontData::from_static(bytes)));
    }
    let regular = fonts.families.entry(FontFamily::Proportional).or_default();
    let fallbacks = regular.clone();
    regular.insert(0, "fira".into());
    let mut strong = vec!["fira-strong".to_owned()];
    strong.extend(fallbacks);
    fonts.families.insert(FontFamily::Name("strong".into()), strong);
    ctx.set_fonts(fonts);

    // Follows the system. This is for systems that do not say.
    ctx.options_mut(|options| options.fallback_theme = Theme::Light);
    ctx.all_styles_mut(|style| {
        style.text_styles.insert(TextStyle::Body, FontId::proportional(15.0));
        style.text_styles.insert(TextStyle::Button, FontId::proportional(15.0));
        style.text_styles.insert(TextStyle::Small, FontId::proportional(13.0));
        style.text_styles.insert(TextStyle::Heading, self::strong(24.0));
        style.spacing.item_spacing = vec2(8.0, 8.0);
        style.spacing.button_padding = vec2(12.0, 6.0);
        style.spacing.icon_spacing = 7.0;
        style.spacing.interact_size.y = 30.0;
        style.spacing.window_margin = Margin::same(16);
    });
    ctx.set_visuals_of(Theme::Light, visuals(Visuals::light(), LIGHT));
    ctx.set_visuals_of(Theme::Dark, visuals(Visuals::dark(), DARK));
}

fn visuals(mut v: Visuals, p: Palette) -> Visuals {
    v.panel_fill = p.paper;
    v.window_fill = p.paper;
    v.extreme_bg_color = p.inset;
    v.text_edit_bg_color = Some(p.inset);
    v.faint_bg_color = p.inset;
    v.weak_text_color = Some(p.quiet);
    v.hyperlink_color = p.stamp;
    v.error_fg_color = p.bad;
    v.selection.bg_fill = p.stamp.gamma_multiply(0.3);
    v.selection.stroke = Stroke::new(2.0, p.stamp);
    let radius = CornerRadius::same(4);
    for (state, fill, line) in [
        (&mut v.widgets.noninteractive, p.paper, p.line),
        (&mut v.widgets.inactive, p.inset, p.line),
        (&mut v.widgets.hovered, p.inset, p.stamp),
        (&mut v.widgets.active, p.inset, p.stamp),
        (&mut v.widgets.open, p.inset, p.stamp),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = Stroke::new(1.0, line);
        state.fg_stroke = Stroke::new(1.0, p.text);
        state.corner_radius = radius;
        state.expansion = 0.0;
    }
    v
}
