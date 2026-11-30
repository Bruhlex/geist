//! The colours, type and spacing the window draws with, in the family of the sibling app's
//! blue-black scheme (no code is shared with the app): the surfaces and inks, the scale
//! every size and every gap is a step of, and the type scale by name. The controls built
//! from them are in `parts`.

use rune::{Align, Color, Cursor, El, PointerPress, Side, TextStyle, el, text};
use rune_kit::{Kit, PaletteSeed, ScrollBar, ScrollBarStyle};

/// Inter, which Rune embeds. No extra font files.
pub const FONTS: &[&[u8]] = &[];
pub const FAMILIES: (&str, &str) = ("Inter", "ui-monospace");

/// Lists and panels reflowing: quicker than Rune's default, which is made for documents.
pub const LAYOUT: rune::Spring = rune::tok::motion::SNAPPY;

// The surfaces of the sibling app's blue-black scheme ("abyss"): a near-black with a blue cast,
// slate text, and one restrained accent. Set by hand, a step apart each, so that a bar, a
// control and a menu are told from the content they stand on without a heavy border.
const BG_PRIMARY: &str = "#070b16";
const BG_SECONDARY: &str = "#0b1020";
const BG_TERTIARY: &str = "#121930";
const BG_ELEVATED: &str = "#182039";
const BORDER: &str = "#1a2238";
const BORDER_SUBTLE: &str = "#2b3654";
const TEXT_PRIMARY: &str = "#e7ecf6";
const TEXT_SECONDARY: &str = "#b3bdd1";
// 6.3:1 on the content surface, 5.9:1 on a bar: small text stays readable.
const TEXT_MUTED: &str = "#8693ad";
// Placeholders and what is switched off: not text anybody must read.
const TEXT_FAINT: &str = "#5c6883";
// The accent as ink and line (8:1 on the content surface) and as the fill of the one
// button that is not quiet (white on it is 4.9:1).
const ACCENT_BLUE: &str = "#6ea8fb";
const ACCENT_FILL: &str = "#2f6fdb";
const ACCENT_PURPLE: &str = "#a992ff";
const ACCENT_GREEN: &str = "#45c486";
const ACCENT_RED: &str = "#f4656f";
const ACCENT_AMBER: &str = "#eea43c";
const SCROLLBAR: &str = "#3a4768";

// ── Spacing, sizes, corners ─────────────────────────────────────────────────────────────────

/// The spacing scale: 4, 8, 12, 16, 24. Everything stands a step of it apart.
pub const S1: f32 = 4.0;
pub const S2: f32 = 8.0;
pub const S3: f32 = 12.0;
pub const S4: f32 = 16.0;
pub const S5: f32 = 24.0;
/// What a pane keeps between its edge and its content.
pub const PAD: f32 = S4;
/// The height of a button, a tab of a switch, a chip: nothing pressed is lower than 24.
pub const CONTROL_H: f32 = 26.0;
/// The height of a field one types into.
pub const FIELD_H: f32 = 28.0;
/// The height of the toolbar, and of the bar a pane begins with.
pub const BAR_H: f32 = 44.0;
/// Corners: of a tag, of a control, of a menu, of a dialog.
pub const R_S: f32 = 4.0;
pub const R_M: f32 = 6.0;
pub const R_L: f32 = 8.0;
pub const R_XL: f32 = 12.0;

/// `#rgb`, `#rrggbb` or `#rrggbbaa`; white when it does not parse.
pub fn hex(s: &str) -> Color {
    rune::color::hex(s).unwrap_or(Color::WHITE)
}

/// The tokens views draw with, plus a kit for the kit's own controls (scroll bars).
pub struct Ui {
    pub k: Kit,
    /// The surface content stands on.
    pub bg_primary: Color,
    /// Bars and side columns.
    pub bg_secondary: Color,
    /// Controls.
    pub bg_tertiary: Color,
    /// What floats: menus, tooltips.
    pub bg_elevated: Color,
    /// Hairlines between things.
    pub border: Color,
    /// The edge of a control.
    pub border_subtle: Color,
    /// Values, names, what is read first.
    pub text_primary: Color,
    /// Labels beside a value.
    pub text_secondary: Color,
    /// Hints, notes, column titles.
    pub text_muted: Color,
    /// Placeholders and what is switched off.
    pub text_faint: Color,
    pub accent_blue: Color,
    /// The fill of a primary button.
    pub accent_fill: Color,
    pub accent_purple: Color,
    pub accent_green: Color,
    pub accent_red: Color,
    pub accent_amber: Color,
    pub scrollbar: Color,
}

impl Ui {
    pub fn new() -> Ui {
        let (bg_secondary, text_primary) = (hex(BG_SECONDARY), hex(TEXT_PRIMARY));
        let mut k = Kit::from_palette(PaletteSeed { bg: bg_secondary, fg: text_primary, accent: hex(ACCENT_BLUE) });
        k.c.border_focus = hex(ACCENT_BLUE);
        Ui {
            k,
            bg_primary: hex(BG_PRIMARY),
            bg_secondary,
            bg_tertiary: hex(BG_TERTIARY),
            bg_elevated: hex(BG_ELEVATED),
            border: hex(BORDER),
            border_subtle: hex(BORDER_SUBTLE),
            text_primary,
            text_secondary: hex(TEXT_SECONDARY),
            text_muted: hex(TEXT_MUTED),
            text_faint: hex(TEXT_FAINT),
            accent_blue: hex(ACCENT_BLUE),
            accent_fill: hex(ACCENT_FILL),
            accent_purple: hex(ACCENT_PURPLE),
            accent_green: hex(ACCENT_GREEN),
            accent_red: hex(ACCENT_RED),
            accent_amber: hex(ACCENT_AMBER),
            scrollbar: hex(SCROLLBAR),
        }
    }

    /// The fill of a line that is selected, and of a choice that is made.
    pub fn selected(&self) -> Color {
        self.accent_blue.alpha(0.16)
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

// ── Type ────────────────────────────────────────────────────────────────────────────────────
//
// One scale, and a name for every step of it: what is a title, a name, a value, a hint is
// said by the step, not by a size chosen where it is drawn.

/// Weight, size and line height. Three weights: regular for running text, medium for
/// names and labels, semibold for headings.
fn font(weight: f32, size: f32, line_height: f32) -> TextStyle {
    TextStyle::new(size, weight).lh(line_height)
}

/// The title of a dialog, of a state that fills a pane.
pub fn title() -> TextStyle {
    font(600.0, 15.0, 22.0)
}

/// The heading of a pane or of a part of a dialog.
pub fn heading() -> TextStyle {
    font(600.0, 13.0, 18.0)
}

/// Running text: what a dialog says, what a field holds.
pub fn body() -> TextStyle {
    font(400.0, 12.5, 18.0)
}

/// A name in running text.
pub fn body_strong() -> TextStyle {
    font(500.0, 12.5, 18.0)
}

/// What a button, a tab, a line of a menu says.
pub fn label() -> TextStyle {
    font(500.0, 12.0, 16.0)
}

pub fn label_strong() -> TextStyle {
    font(600.0, 12.0, 16.0)
}

/// Hints and notes: what is read second.
pub fn small() -> TextStyle {
    font(400.0, 11.5, 16.0)
}

pub fn small_strong() -> TextStyle {
    font(500.0, 11.5, 16.0)
}

/// The title of a section or of a column, set in capitals; the word of a tag.
pub fn caption() -> TextStyle {
    font(600.0, 10.5, 14.0)
}

/// Monospaced, for everything that is data: URLs, header values, bodies. Its figures are
/// all one width, so numbers in a column line up.
pub fn data() -> TextStyle {
    font(400.0, 12.0, 18.0).mono()
}

/// Data in a list's line, and beside other data.
pub fn data_small() -> TextStyle {
    font(400.0, 11.0, 16.0).mono()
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

/// A quiet button: what most buttons are. `active` for one that is a switch and is on.
pub fn tool_button(ui: &Ui, label: &str, active: bool) -> El {
    el().h(CONTROL_H).px(10.0).center().radius(R_M)
        .fill(if active { ui.selected() } else { ui.bg_tertiary })
        .border(1.0, if active { ui.accent_blue.alpha(0.55) } else { ui.border_subtle.alpha(0.7) })
        .hover(ink().alpha(0.06)).press(ink().alpha(0.03))
        .cursor(Cursor::Pointer).role("button").label(label).no_window_drag()
        .child(text(label).font(self::label()).color(if active { ink() } else { ui.text_primary }))
}
