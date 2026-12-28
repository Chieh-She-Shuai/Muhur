//! The round stamp: where files are dropped, how progress is shown, and the
//! mark left when the work is done.

use std::{f32::consts::TAU, sync::Arc};

use eframe::egui::{
    Align, CursorIcon, FontId, Galley, Response, Role, Sense, Stroke, Ui, Vec2, WidgetInfo,
    epaint::TextShape,
    text::{LayoutJob, TextFormat},
    vec2,
};

use crate::theme::{palette, strong};

#[derive(Clone, Copy, PartialEq)]
pub enum Face {
    /// Waiting for files. `over` is true while something is dragged above.
    Empty {
        over: bool,
    },
    Ready,
    Working(f32),
    /// Pressed onto the paper: solid ink, a little askew.
    Done,
}

const TICKS: usize = 96;

pub fn stamp(ui: &mut Ui, diameter: f32, face: Face, title: &str, detail: &str) -> Response {
    let sense = if matches!(face, Face::Empty { .. }) { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(diameter, diameter), sense);
    let spoken = format!("{title} {detail}");
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, &spoken));

    let p = palette(ui);
    let painter = ui.painter();
    let center = rect.center();
    let outer = diameter / 2.0 - 4.0;
    let inner = outer * 0.84;
    let lively = matches!(face, Face::Empty { over: true })
        || (matches!(face, Face::Empty { .. }) && (response.hovered() || response.has_focus()));

    if face == Face::Done {
        painter.circle_filled(center, outer, p.stamp);
        painter.circle_stroke(center, inner, Stroke::new(1.5, p.on_stamp));
    } else {
        if lively {
            painter.circle_filled(center, inner, p.inset);
        }
        painter.circle_stroke(center, outer, Stroke::new(3.0, p.stamp));
        painter.circle_stroke(center, inner, Stroke::new(1.5, p.stamp));
    }

    // The milled edge. While working it inks itself in, clockwise from the top.
    let inked = match face {
        Face::Working(fraction) => (fraction * TICKS as f32).round() as usize,
        _ => TICKS,
    };
    for tick in 0..TICKS {
        let direction = Vec2::angled(TAU * (tick as f32 / TICKS as f32 - 0.25));
        let color = match face {
            Face::Done => p.on_stamp,
            _ if tick < inked => p.stamp,
            _ => p.line,
        };
        painter.line_segment(
            [
                center + direction * (inner + (outer - inner) * 0.28),
                center + direction * (inner + (outer - inner) * 0.72),
            ],
            Stroke::new(2.0, color),
        );
    }

    let (title_color, detail_color) = match face {
        Face::Done => (p.on_stamp, p.on_stamp),
        _ => (p.stamp, p.quiet),
    };
    let mut job = LayoutJob { halign: Align::Center, ..Default::default() };
    job.wrap.max_width = inner * 1.5;
    let mut format = TextFormat::simple(strong(diameter / 12.0), title_color);
    format.line_height = Some(diameter / 8.0);
    job.append(title, 0.0, format);
    if !detail.is_empty() {
        let mut format = TextFormat::simple(FontId::proportional(15.0), detail_color);
        format.line_height = Some(21.0);
        job.append(&format!("\n{detail}"), 0.0, format);
    }
    let galley: Arc<Galley> = painter.layout_job(job);
    let angle = if face == Face::Done { -0.12 } else { 0.0 };
    // Centred text hangs from the middle of its top edge.
    let offset = vec2(-galley.rect.center().x, -galley.rect.center().y);
    let turned = eframe::egui::emath::Rot2::from_angle(angle) * offset;
    painter.add(TextShape::new(center + turned, galley, title_color).with_angle(angle));

    if matches!(face, Face::Empty { .. }) {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}
