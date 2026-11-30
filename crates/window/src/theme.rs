//! The colours, type and spacing the window draws with: the sibling app's dark theme, copied
//! value for value (no code is shared with the app), and the few controls every part of
//! the window uses.

use rune::{Align, Color, Cursor, El, PointerPress, Side, TextStyle, el, text};
use rune_kit::{Kit, PaletteSeed, ScrollBar, ScrollBarStyle};

/// Inter, which Rune embeds. No extra font files.
pub const FONTS: &[&[u8]] = &[];
pub const FAMILIES: (&str, &str) = ("Inter", "ui-monospace");

/// Lists and panels reflowing: quicker than Rune's default, which is made for documents.
pub const LAYOUT: rune::Spring = rune::tok::motion::SNAPPY;

// The app's "dark" theme.
const BG_PRIMARY: &str = "#0e0e0e";
const BG_SECONDARY: &str = "#141414";
const ACCENT_BLUE: &str = "#5593d9";
const ACCENT_PURPLE: &str = "#a992ff";
const ACCENT_GREEN: &str = "#4ac46c";
const ACCENT_RED: &str = "#ff5e5e";
const ACCENT_AMBER: &str = "#f5a524";
const SCROLLBAR: &str = "#5593d9";

/// `#rgb`, `#rrggbb` or `#rrggbbaa`; white when it does not parse.
pub fn hex(s: &str) -> Color {
    rune::color::hex(s).unwrap_or(Color::WHITE)
}

/// The tokens views draw with, plus a kit for the kit's own controls (scroll bars).
pub struct Ui {
    pub k: Kit,
    pub bg_primary: Color,
    pub bg_secondary: Color,
    pub bg_tertiary: Color,
    pub bg_elevated: Color,
    pub border: Color,
    pub border_subtle: Color,
    pub text_primary: Color,
    pub text_muted: Color,
    pub accent_blue: Color,
    pub accent_purple: Color,
    pub accent_green: Color,
    pub accent_red: Color,
    pub accent_amber: Color,
    pub scrollbar: Color,
}

impl Ui {
    /// The neutral steps are built on one scale, after the step model of Radix Colors (app
    /// background, subtle background, element background, hovered element, borders, low-
    /// and high-contrast text), tinted with the hue of the panel colour.
    pub fn new() -> Ui {
        let [_, a, b, _] = hex(BG_SECONDARY).to_oklab();
        let chroma = a.hypot(b);
        let scale = if chroma > 0.0 { chroma.min(0.022) / chroma } else { 0.0 };
        let (a, b) = (a * scale, b * scale);
        let tone = |l: f32, tint: f32| Color::from_oklab([l, a * tint, b * tint, 1.0]);
        let base = hex(BG_PRIMARY).to_oklab()[0].clamp(0.145, 0.185);
        let (bg_secondary, text_primary) = (tone(base + 0.032, 1.0), tone(0.955, 0.3));
        let mut k = Kit::from_palette(PaletteSeed { bg: bg_secondary, fg: text_primary, accent: hex(ACCENT_BLUE) });
        k.c.border_focus = hex(ACCENT_BLUE);
        Ui {
            k,
            bg_primary: tone(base, 1.0),
            bg_secondary,
            bg_tertiary: tone(base + 0.062, 1.0),
            bg_elevated: tone(base + 0.092, 1.0),
            border: tone(base + 0.105, 1.0),
            border_subtle: tone(base + 0.165, 1.0),
            text_primary,
            text_muted: tone(0.70, 0.6),
            accent_blue: hex(ACCENT_BLUE),
            accent_purple: hex(ACCENT_PURPLE),
            accent_green: hex(ACCENT_GREEN),
            accent_red: hex(ACCENT_RED),
            accent_amber: hex(ACCENT_AMBER),
            scrollbar: hex(SCROLLBAR),
        }
    }

    /// The colour a highlight of `marks.json` is drawn in (`red` … `gray`).
    pub fn highlight(&self, colour: &str) -> Color {
        match colour {
            "red" => self.accent_red,
            "orange" => hex("#f58a3c"),
            "yellow" => hex("#f2c94c"),
            "green" => self.accent_green,
            "blue" => self.accent_blue,
            "purple" => self.accent_purple,
            "pink" => hex("#f472b6"),
            _ => hex("#8b8f98"),
        }
    }
}

/// The colour of text and of the faint washes laid over surfaces (hover, rules).
pub fn ink() -> Color {
    Color::WHITE
}

/// Weight, size and line height. Three weights: regular for running text, medium for
/// names and labels, semibold for headings. A line height of 0 takes 1.45 times the size.
pub fn font(weight: f32, size: f32, line_height: f32) -> TextStyle {
    let weight = if weight < 500.0 { 400.0 } else if weight < 600.0 { 500.0 } else { 600.0 };
    TextStyle::new(size, weight).lh(if line_height > 0.0 { line_height } else { size * 1.45 })
}

/// Monospaced, for everything that is data: methods, URLs, numbers.
pub fn mono(size: f32) -> TextStyle {
    font(400.0, size, size * 1.5).mono()
}

/// Content that takes the place of other content: a page, a tab's body, another exchange.
/// `key` names what it shows, so that nothing of what was there before is taken for the
/// same element (the toolkit would move it to its new place, and fade one page through
/// the other), and it is there the frame it is shown and gone the frame it is replaced.
/// Motion is for what stays and changes in place: a list that reflows, a folder that opens.
pub fn swapped(key: impl Into<String>, content: El) -> El {
    content.key(key).transition(rune::Transition::none())
}

/// A scrolling box: the content scrolls behind a 4-point bar. Bound its height.
pub fn scroll(ui: &Ui, content: El) -> El {
    let style = ScrollBarStyle::from_kit(&ui.k).thumb(ui.scrollbar).thumb_hover(ui.scrollbar).width(4.0).hover_width(4.0);
    content.min_h(0.0).motion(LAYOUT).scroll(Default::default()).scroll_bar_styled(style)
}

/// A menu where the pointer was pressed, kept inside the window: `menu` opens below and to
/// the right of the point, above or to the left of it where there is no room, and never
/// nearer than 8 points to the window's edge. The first of the two is the point itself;
/// both go into the layer over the window.
pub fn at_pointer(menu: El, key: &str, at: PointerPress) -> [El; 2] {
    let point = format!("{key}-point");
    [el().key(point.clone()).absolute(at.x, at.y).size(1.0, 1.0), menu.anchored(point, Side::Bottom, Align::Start, 0.0)]
}

/// A small flat button of a bar.
pub fn tool_button(ui: &Ui, label: &str, active: bool) -> El {
    el().h(26.0).px(10.0).center().radius(5.0)
        .fill(if active { ui.accent_blue.alpha(0.22) } else { ui.bg_tertiary })
        .border(1.0, if active { ui.accent_blue } else { ui.border })
        .hover(ink().alpha(0.05))
        .cursor(Cursor::Pointer).role("button").label(label).no_window_drag()
        .child(text(label).font(font(500.0, 12.0, 16.0)).color(if active { ink() } else { ui.text_primary }))
}
