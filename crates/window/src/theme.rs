//! The colours, type and spacing the window draws with, in a navy and pink scheme: the
//! surfaces and inks, the scale every size and every gap is a step of, and the type scale
//! by name. The controls built from them are in `parts`.

use rune::{Align, Color, Cursor, El, Family, PointerPress, Side, TextStyle, el, text};
use rune_kit::{Kit, PaletteSeed, ScrollBar, ScrollBarStyle};

/// Inter, which Rune embeds. No extra font files.
pub const FONTS: &[&[u8]] = &[];
pub const FAMILIES: (&str, &str) = ("Inter", "ui-monospace");

/// Lists and panels reflowing: quicker than Rune's default, which is made for documents.
pub const LAYOUT: rune::Spring = rune::tok::motion::SNAPPY;

// The navy scheme: a dark navy with pink for the accent. The surfaces keep one hue (a blue
// violet, Oklab chroma held to 0.022, so it reads as navy and not as blue) and step up in
// lightness, 0.151, 0.183, 0.213, 0.243 for the four surfaces and 0.256 and 0.316 for the
// two kinds of line, so that a bar, a control and a menu are told from the content they
// stand on without a heavy border. Text carries less of the hue the lighter it is.
const BG_PRIMARY: &str = "#080b15";
const BG_SECONDARY: &str = "#0f121c";
const BG_TERTIARY: &str = "#151823";
const BG_ELEVATED: &str = "#1c1f2b";
const BORDER: &str = "#1f232e";
const BORDER_SUBTLE: &str = "#2e313d";
// 17:1 on the content surface, 14:1 on a menu and on a selected line.
const TEXT_PRIMARY: &str = "#eef0f5";
// 11:1 on the content surface, 9.3:1 on a menu: still running text.
const TEXT_SECONDARY: &str = "#c2c4cb";
// 6.8:1 on the content surface, 5.7:1 on a menu and on a selected line, 5.2:1 on a chosen
// segment: small text stays readable.
const TEXT_MUTED: &str = "#9598a1";
// Placeholders and what is switched off: not text anybody must read.
const TEXT_FAINT: &str = "#686b76";
// The accent, pink: as line and as the fill of the one button that is not quiet (navy on
// it is 7.1:1), and in its deep form for washes, under which every ink keeps its contrast.
const ACCENT: &str = "#ed73a6";
const ACCENT_DEEP: &str = "#e91e8c";
// The accent as ink: links, notes in the accent, the rules' colour (8.5:1).
const ACCENT_LIGHT: &str = "#f687b3";
// The second hue, where two things are told apart (a request from its response): 6:1.
const ACCENT_PURPLE: &str = "#9f7aea";
const ACCENT_GREEN: &str = "#48bb78";
const ACCENT_RED: &str = "#fc8181";
const ACCENT_AMBER: &str = "#f6ad55";
const SCROLLBAR: &str = "#f050aa";
// What is under the window's surfaces: shadows, the dimming behind a dialog.
const SHADOW: &str = "#000000";
// The colours of a highlight (`marks.json`) that are no accent of the scheme.
const MARK_ORANGE: &str = "#ed8936";
const MARK_YELLOW: &str = "#ecc94b";
const MARK_BLUE: &str = "#63b3ed";
const MARK_GRAY: &str = "#a0a4ad";
// A QR code is black on white whatever the window looks like: what a camera expects.
const QR_LIGHT: &str = "#ffffff";
const QR_DARK: &str = "#000000";

// ── Spacing, sizes, corners ─────────────────────────────────────────────────────────────────

/// The spacing scale: 4, 8, 12, 16, 24. Everything stands a step of it apart.
pub const S1: f32 = 4.0;
pub const S2: f32 = 8.0;
pub const S3: f32 = 12.0;
pub const S4: f32 = 16.0;
pub const S5: f32 = 24.0;
/// What a pane keeps between its edge and its content.
pub const PAD: f32 = S4;
/// What a cell of a table keeps between the edge of its column and its content, on the
/// side the content is aligned to: words after the column's start, numbers before its end.
pub const CELL_INSET: f32 = S2;
/// The least a cell keeps on the other side, where its content ends wherever it ends (and a
/// tag in the middle of its column on both).
pub const CELL_CLEAR: f32 = S1;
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
    /// The accent: the open tab, the keyboard's focus, what is switched on, the fill of the
    /// primary button.
    pub accent: Color,
    /// The accent under a wash: what is selected, the choice that is made.
    pub accent_deep: Color,
    /// The accent as ink: links, notes said in the accent, the rules' colour.
    pub accent_light: Color,
    /// The second hue: the request beside the response, a redirect, a PUT.
    pub accent_purple: Color,
    pub accent_green: Color,
    pub accent_red: Color,
    pub accent_amber: Color,
    /// What is written and drawn on the accent's fill: the primary button's word, a tick.
    pub on_accent: Color,
    pub scrollbar: Color,
    /// Shadows, the press of a coloured button, the dimming behind a dialog.
    pub shadow: Color,
    /// The ground and the modules of a QR code.
    pub qr_light: Color,
    pub qr_dark: Color,
}

impl Ui {
    pub fn new() -> Ui {
        let (bg_secondary, text_primary, accent) = (hex(BG_SECONDARY), hex(TEXT_PRIMARY), hex(ACCENT));
        let mut k = Kit::from_palette(PaletteSeed { bg: bg_secondary, fg: text_primary, accent });
        k.c.border_focus = accent;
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
            accent,
            accent_deep: hex(ACCENT_DEEP),
            accent_light: hex(ACCENT_LIGHT),
            accent_purple: hex(ACCENT_PURPLE),
            accent_green: hex(ACCENT_GREEN),
            accent_red: hex(ACCENT_RED),
            accent_amber: hex(ACCENT_AMBER),
            on_accent: hex(BG_PRIMARY),
            scrollbar: hex(SCROLLBAR),
            shadow: hex(SHADOW),
            qr_light: hex(QR_LIGHT),
            qr_dark: hex(QR_DARK),
        }
    }

    /// The fill of a line that is selected, and of a choice that is made: the accent's wash,
    /// more than twice as strong as a highlight's (see [`Ui::highlight`]).
    pub fn selected(&self) -> Color {
        self.accent_deep.alpha(0.22)
    }

    /// The fill of the choice of a switch or of a chip that is made: a deeper wash.
    pub fn chosen(&self) -> Color {
        self.accent_deep.alpha(0.24)
    }

    /// The colour a highlight of `marks.json` is drawn in (`red` … `gray`): an edge at the
    /// start of the line, and a wash of [`HIGHLIGHT_WASH`] over it.
    pub fn highlight(&self, colour: &str) -> Color {
        match colour {
            "red" => self.accent_red,
            "orange" => hex(MARK_ORANGE),
            "yellow" => hex(MARK_YELLOW),
            "green" => self.accent_green,
            "blue" => hex(MARK_BLUE),
            "purple" => self.accent_purple,
            "pink" => self.accent_light,
            _ => hex(MARK_GRAY),
        }
    }
}

/// How strong the wash of a highlight is: under half the selection's, which has no edge.
pub const HIGHLIGHT_WASH: f32 = 0.09;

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

// Where the capitals stand in a line. Every one-line text is centred in its control by its
// line box, and Inter's metrics put its capitals in the middle of that box. But the line is
// laid out in device pixels with its ascent and descent rounded and the leading above the
// text floored: where the leading is an odd number of pixels, the odd one goes under the
// text, and the capitals stand above the middle. On a 2x screen that is 0.73 px for the
// labels (12/16) and 0.64 px for the captions (10.5/14), a pixel to the eye; the other
// steps are within half a pixel, and the monospaced face stands in the middle.

/// Inter's vertical metrics, in its units per em.
const INTER_EM: f32 = 2048.0;
const INTER_ASCENT: f32 = 1984.0;
const INTER_DESCENT: f32 = 494.0;
const INTER_CAP: f32 = 1490.0;
/// What text is moved down by where its capitals stand a pixel above the middle: over half
/// a pixel of a 2x screen, so that it moves one pixel there, and under half a pixel of a 1x
/// one, where it rounds away.
pub const OPTICAL_DROP: f32 = 0.35;

/// How far the middle of the capitals of a line of `style` stands from the middle of its
/// line box on a screen of `scale`, in device pixels; above it is negative.
pub fn cap_offset(style: TextStyle, scale: f32) -> f32 {
    let px = |units: f32| units / INTER_EM * style.size * scale;
    let (ascent, descent, line) = (px(INTER_ASCENT).round(), px(INTER_DESCENT).round(), style.line_px() * scale);
    let baseline = ascent + ((line - ascent - descent) / 2.0).floor();
    baseline - px(INTER_CAP) / 2.0 - line / 2.0
}

/// How far text of `style` is moved down so that its capitals stand in the middle of its
/// line on the window's screens: [`OPTICAL_DROP`] where they would stand a pixel above it.
pub fn cap_drop(style: TextStyle) -> f32 {
    if style.family == Family::Sans && cap_offset(style, 2.0) <= -0.5 { OPTICAL_DROP } else { 0.0 }
}

/// Text set in a step of the scale: [`El::font`], and the step's [`cap_drop`].
pub trait SetIn {
    fn set_in(self, style: TextStyle) -> Self;
    /// In `style`, on one line with words in `with` (a shortcut beside a button's word, a
    /// note at the end of a menu's line): it keeps their baseline, so it takes their drop.
    fn set_beside(self, style: TextStyle, with: TextStyle) -> Self;
}

impl SetIn for El {
    fn set_in(self, style: TextStyle) -> El {
        self.set_beside(style, style)
    }

    fn set_beside(self, style: TextStyle, with: TextStyle) -> El {
        let set = self.font(style);
        match cap_drop(with) {
            0.0 => set,
            down => set.offset(0.0, down),
        }
    }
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
        .border(1.0, if active { ui.accent.alpha(0.55) } else { ui.border_subtle.alpha(0.7) })
        .hover(ink().alpha(0.06)).press(ink().alpha(0.03))
        .cursor(Cursor::Pointer).role("button").label(label).no_window_drag()
        .child(text(label).set_in(self::label()).color(if active { ink() } else { ui.text_primary }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::color::{srgb_decode, srgb_encode};

    /// `top` at `alpha` over the opaque `under`, blended in sRGB as the window blends.
    fn over(top: Color, alpha: f32, under: Color) -> Color {
        let mix = |t: f32, u: f32| srgb_decode(srgb_encode(t) * alpha + srgb_encode(u) * (1.0 - alpha));
        Color { r: mix(top.r, under.r), g: mix(top.g, under.g), b: mix(top.b, under.b), a: 1.0 }
    }

    /// The WCAG contrast of two opaque colours.
    fn contrast(a: Color, b: Color) -> f32 {
        let (a, b) = (a.luminance() + 0.05, b.luminance() + 0.05);
        a.max(b) / a.min(b)
    }

    #[test]
    fn text_keeps_its_contrast_on_every_surface_it_stands_on() {
        let ui = Ui::new();
        let mut grounds = vec![ui.bg_primary, ui.bg_secondary, ui.bg_tertiary, ui.bg_elevated];
        // A selected line on the content, a chosen segment on a bar.
        grounds.push(over(ui.accent_deep, ui.selected().a, ui.bg_primary));
        grounds.push(over(ui.accent_deep, ui.chosen().a, ui.bg_secondary));
        for ground in grounds {
            for (name, ink, least) in [("primary", ui.text_primary, 7.0), ("secondary", ui.text_secondary, 7.0), ("muted", ui.text_muted, 4.5)] {
                let have = contrast(ink, ground);
                assert!(have >= least, "{name} text on {}: {have:.2}", ground.hex());
            }
            for (name, ink) in [("light", ui.accent_light), ("purple", ui.accent_purple), ("green", ui.accent_green), ("red", ui.accent_red), ("amber", ui.accent_amber)] {
                let have = contrast(ink, ground);
                assert!(have >= 4.5, "{name} on {}: {have:.2}", ground.hex());
            }
        }
        assert!(contrast(ui.on_accent, ui.accent) >= 7.0, "the primary button's word");
    }

    #[test]
    fn capitals_stand_in_the_middle_of_their_line() {
        let steps = [
            ("title", title()), ("heading", heading()), ("body", body()), ("body_strong", body_strong()), ("label", label()),
            ("label_strong", label_strong()), ("small", small()), ("small_strong", small_strong()), ("caption", caption()),
            ("data", data()), ("data_small", data_small()),
        ];
        for (name, style) in steps {
            // On a 2x screen the drop is one pixel; the capitals end within half a pixel of the
            // middle of the line (the monospaced face is in the middle of its own).
            let moved = (cap_drop(style) * 2.0).round();
            if style.family == Family::Sans {
                let at = cap_offset(style, 2.0) + moved;
                assert!(at.abs() <= 0.5, "{name}: {at:+.2} px from the middle");
            }
            assert!(moved == 0.0 || moved == 1.0, "{name}: moved {moved} px");
            // On a 1x screen it rounds away: nothing is moved there.
            assert_eq!(cap_drop(style).round(), 0.0, "{name}");
        }
        // The two steps that stood a pixel high, as the snapshots measured them.
        assert!((cap_offset(label(), 2.0) + 0.73).abs() < 0.01 && (cap_offset(caption(), 2.0) + 0.64).abs() < 0.01);
        assert_eq!((cap_drop(label()), cap_drop(label_strong()), cap_drop(caption())), (OPTICAL_DROP, OPTICAL_DROP, OPTICAL_DROP));
        assert_eq!((cap_drop(small()), cap_drop(heading()), cap_drop(body()), cap_drop(data())), (0.0, 0.0, 0.0, 0.0));
    }

    #[test]
    fn the_pink_highlight_is_not_the_selection() {
        let ui = Ui::new();
        // The selection has no edge and a wash more than twice as strong as a highlight's.
        assert!(ui.selected().a >= 2.0 * HIGHLIGHT_WASH);
        let (pink, selected) = (over(ui.highlight("pink"), HIGHLIGHT_WASH, ui.bg_primary), over(ui.accent_deep, ui.selected().a, ui.bg_primary));
        // Apart in Oklab by well over twice what is just seen (0.02): the selection is the
        // stronger and the redder.
        let ([l1, a1, b1, _], [l2, a2, b2, _]) = (pink.to_oklab(), selected.to_oklab());
        let apart = ((l1 - l2).powi(2) + (a1 - a2).powi(2) + (b1 - b2).powi(2)).sqrt();
        assert!(apart >= 0.05, "{} and {}: {apart:.3}", pink.hex(), selected.hex());
        // Every highlight's edge stands out from the content and from the selection.
        for colour in ["red", "orange", "yellow", "green", "blue", "purple", "pink", "gray"] {
            assert!(contrast(ui.highlight(colour), ui.bg_primary) >= 4.5, "{colour}");
            assert!(contrast(ui.highlight(colour), selected) >= 4.5, "{colour} on the selection");
        }
    }
}
