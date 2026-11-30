//! How the window is laid out, as plain numbers: where its dividers stand, which columns
//! the list shows and how wide, and whether the detail pane is beside the list or under
//! it. Remembered in `layout.json` in the proxy's config directory.
//!
//! Nothing here knows of the toolkit: a drag is a number added, a window that was resized
//! another extent to resolve against.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The file the layout is remembered in.
pub const FILE: &str = "layout.json";

/// A size that is so many points, or a share of what there is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Size {
    Points(f32),
    Share(f32),
}

/// What a divider may do: the size of its pane when nobody has moved it, the least that
/// pane may have, and the least that must be left for what is on the divider's other side.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Bounds {
    pub default: Size,
    pub min: f32,
    pub rest: f32,
}

impl Bounds {
    /// The size of the pane when nobody has moved its divider, in `extent`.
    #[cfg(test)]
    pub fn resolve_default(&self, extent: f32) -> f32 {
        Split::default().resolve(extent, *self)
    }

    /// `size` within what both sides must keep. Before anything was measured (`extent` 0)
    /// only this side's minimum is known.
    pub fn clamp(&self, size: f32, extent: f32) -> f32 {
        if extent <= 0.0 {
            return size.max(self.min);
        }
        size.clamp(self.min, (extent - self.rest).max(self.min)).min(extent)
    }
}

/// The list beside the detail pane.
pub const LIST_W: Bounds = Bounds { default: Size::Points(600.0), min: 320.0, rest: 360.0 };
/// The list over the detail pane.
pub const LIST_H: Bounds = Bounds { default: Size::Share(0.42), min: 96.0, rest: 180.0 };
/// Find's panel under the list.
pub const FIND_H: Bounds = Bounds { default: Size::Points(264.0), min: 110.0, rest: 90.0 };
/// The saved requests and the history, left of Compose's editor.
pub const COMPOSE_SIDE: Bounds = Bounds { default: Size::Points(264.0), min: 200.0, rest: EDITOR_MIN + 300.0 };
/// The answer, right of Compose's editor.
pub const COMPOSE_ANSWER: Bounds = Bounds { default: Size::Share(0.36), min: 300.0, rest: EDITOR_MIN + 200.0 };
/// The least Compose's editor is left with.
pub const EDITOR_MIN: f32 = 420.0;

pub const HELD_BODY_DEFAULT: f32 = 220.0;
pub const HELD_BODY_MIN: f32 = 80.0;
pub const HELD_BODY_MAX: f32 = 1200.0;

/// The height of the body's box in the pane of a held exchange.
pub fn held_body(height: f32) -> f32 {
    if height.is_finite() { height.clamp(HELD_BODY_MIN, HELD_BODY_MAX) } else { HELD_BODY_DEFAULT }
}

/// Where a divider stands: the size of its pane, and the extent that size was set in, so
/// that a window of another size keeps the proportion. `of` 0: nobody has moved it.
#[derive(Clone, Copy, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Split {
    pub size: f32,
    pub of: f32,
}

impl Split {
    /// Nobody has moved it, or what was remembered of it is no size.
    pub fn is_default(&self) -> bool {
        !(self.size.is_finite() && self.of.is_finite() && self.size > 0.0 && self.of > 0.0 && self.size <= SANE && self.of <= SANE)
    }

    /// The size of the pane in `extent`: the default, or what it was set to in the
    /// proportion it was set in, and either way within both sides' minimums.
    pub fn resolve(&self, extent: f32, bounds: Bounds) -> f32 {
        let wanted = if self.is_default() {
            match bounds.default {
                Size::Points(points) => points,
                Size::Share(share) => extent.max(0.0) * share,
            }
        } else if extent > 0.0 {
            self.size * extent / self.of
        } else {
            self.size
        };
        bounds.clamp(wanted, extent)
    }

    /// Where a drag has put it: `size` in `extent`, kept within both sides' minimums.
    pub fn set(&mut self, size: f32, extent: f32, bounds: Bounds) {
        if !size.is_finite() || extent <= 0.0 {
            return self.reset();
        }
        *self = Split { size: bounds.clamp(size, extent), of: extent };
    }

    /// Back to the default.
    pub fn reset(&mut self) {
        *self = Split::default();
    }

    fn sane(self) -> Split {
        if self.is_default() { Split::default() } else { self }
    }
}

/// The widths of Compose's left and right columns in a window `extent` wide.
pub fn compose_widths(extent: f32, side: Split, answer: Split) -> (f32, f32) {
    let (mut side, mut answer) = (side.resolve(extent, COMPOSE_SIDE), answer.resolve(extent, COMPOSE_ANSWER));
    if extent > 0.0 {
        // Each alone leaves the editor its minimum; the two together may not. The answer
        // gives way first, then the list.
        let over = side + answer + EDITOR_MIN - extent;
        if over > 0.0 {
            let give = over.min(answer - COMPOSE_ANSWER.min).max(0.0);
            answer -= give;
            side -= (over - give).min(side - COMPOSE_SIDE.min).max(0.0);
        }
    }
    (side, answer)
}

/// Beyond this a remembered number is not a size of anything on a screen.
const SANE: f32 = 100_000.0;

/// Where the detail pane is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    #[default]
    Right,
    Bottom,
}

/// A column of the list, in the order they stand in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Col {
    Seq,
    Start,
    Method,
    Host,
    Path,
    Status,
    Type,
    Time,
    Size,
    Sent,
    Via,
    Client,
    Identity,
}

/// Where the content of a column stands across its cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellAlign {
    Start,
    Middle,
    End,
}

/// The widest a column is made.
pub const COL_MAX: f32 = 480.0;
/// What stands between two columns.
pub const COL_GAP: f32 = 10.0;
/// The least the path is left with.
pub const PATH_MIN: f32 = 96.0;

impl Col {
    pub const ALL: [Col; 13] = [Col::Seq, Col::Start, Col::Method, Col::Host, Col::Path, Col::Status, Col::Type, Col::Time, Col::Size, Col::Sent, Col::Via, Col::Client, Col::Identity];

    /// The columns a list shows when nobody has chosen.
    pub const DEFAULT: [Col; 6] = [Col::Method, Col::Path, Col::Status, Col::Time, Col::Size, Col::Via];

    /// What is left out first when the list is too narrow for all of them, the least
    /// needed first. The path is never left out.
    const LEAST_NEEDED: [Col; 12] = [Col::Via, Col::Sent, Col::Identity, Col::Client, Col::Seq, Col::Type, Col::Start, Col::Size, Col::Time, Col::Host, Col::Method, Col::Status];

    /// The word over the column.
    pub fn title(self) -> &'static str {
        match self {
            Col::Seq => "#",
            Col::Start => "Start",
            Col::Method => "Method",
            Col::Host => "Host",
            Col::Path => "Path",
            Col::Status => "Code",
            Col::Type => "Type",
            Col::Time => "Time",
            Col::Size => "Size",
            Col::Sent => "Sent",
            Col::Via => "Via",
            Col::Client => "Client",
            Col::Identity => "Identity",
        }
    }

    /// What the column holds, for the menu that switches it.
    pub fn says(self) -> &'static str {
        match self {
            Col::Seq => "Number",
            Col::Start => "Start time",
            Col::Method => "Method",
            Col::Host => "Host",
            Col::Path => "Path",
            Col::Status => "Status code",
            Col::Type => "Content type",
            Col::Time => "Duration",
            Col::Size => "Response size",
            Col::Sent => "Request size",
            Col::Via => "Protocol",
            Col::Client => "Client / process / device",
            Col::Identity => "Identity",
        }
    }

    pub fn default_width(self) -> f32 {
        match self {
            Col::Seq => 40.0,
            Col::Start => 88.0,
            Col::Method => 62.0,
            Col::Host => 168.0,
            Col::Path => 240.0,
            Col::Status => 40.0,
            Col::Type => 104.0,
            Col::Time => 60.0,
            Col::Size => 64.0,
            Col::Sent => 64.0,
            Col::Via => 26.0,
            Col::Client => 132.0,
            Col::Identity => 104.0,
        }
    }

    pub fn min_width(self) -> f32 {
        match self {
            Col::Via => 24.0,
            Col::Seq => 28.0,
            Col::Status => 34.0,
            Col::Path => PATH_MIN,
            _ => 40.0,
        }
    }

    /// Where its content stands in a cell, the title above it alike: words at the start,
    /// numbers and times at the end (their figures line up), and the short tags, the status
    /// code and the protocol, in the middle.
    pub fn align(self) -> CellAlign {
        match self {
            Col::Seq | Col::Start | Col::Time | Col::Size | Col::Sent => CellAlign::End,
            Col::Status | Col::Via => CellAlign::Middle,
            Col::Method | Col::Host | Col::Path | Col::Type | Col::Client | Col::Identity => CellAlign::Start,
        }
    }

    /// Left of the path a column is resized by its right edge, right of it by its left:
    /// the path between them takes or gives what the drag moves.
    pub fn before_path(self) -> bool {
        self < Col::Path
    }
}

/// Which columns the list shows, and how wide those are that somebody has resized.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Columns {
    pub shown: Vec<Col>,
    pub widths: BTreeMap<Col, f32>,
}

impl Default for Columns {
    fn default() -> Self {
        Columns { shown: Col::DEFAULT.to_vec(), widths: BTreeMap::new() }
    }
}

impl Columns {
    pub fn is_on(&self, col: Col) -> bool {
        col == Col::Path || self.shown.contains(&col)
    }

    /// The columns that are switched on, in the order they stand in.
    pub fn visible(&self) -> Vec<Col> {
        Col::ALL.into_iter().filter(|col| self.is_on(*col)).collect()
    }

    /// Switches a column on or off. The path is the list: it stays.
    pub fn toggle(&mut self, col: Col) {
        if col == Col::Path {
            return;
        }
        match self.shown.iter().position(|have| *have == col) {
            Some(at) => {
                self.shown.remove(at);
            }
            None => self.shown.push(col),
        }
        self.shown = self.visible();
    }

    pub fn width(&self, col: Col) -> f32 {
        self.widths.get(&col).copied().filter(|width| width.is_finite()).map_or(col.default_width(), |width| width.clamp(col.min_width(), COL_MAX))
    }

    /// Where a drag has put a column's edge.
    pub fn set_width(&mut self, col: Col, width: f32) {
        if width.is_finite() {
            self.widths.insert(col, width.clamp(col.min_width(), COL_MAX));
        } else {
            self.widths.remove(&col);
        }
    }

    pub fn reset_width(&mut self, col: Col) {
        self.widths.remove(&col);
    }

    /// The columns and widths a list has when nobody has chosen.
    pub fn reset(&mut self) {
        *self = Columns::default();
    }

    /// The columns a list `extent` wide shows, each with its width: the path takes what
    /// the others leave, and where that would be less than [`PATH_MIN`], columns are left
    /// out, the least needed first. Between two columns stands [`COL_GAP`].
    pub fn fitted(&self, extent: f32) -> Vec<(Col, f32)> {
        let mut shown = self.visible();
        let others = |shown: &[Col]| shown.iter().filter(|col| **col != Col::Path).map(|col| self.width(*col) + COL_GAP).sum::<f32>();
        if extent > 0.0 {
            for col in Col::LEAST_NEEDED {
                if others(&shown) + PATH_MIN <= extent {
                    break;
                }
                shown.retain(|have| *have != col);
            }
        }
        let path = (extent - others(&shown)).max(PATH_MIN);
        shown.into_iter().map(|col| (col, if col == Col::Path { path } else { self.width(col) })).collect()
    }

    fn sane(mut self) -> Columns {
        self.shown = self.visible();
        self.widths = self.widths.into_iter().filter(|(col, width)| *col != Col::Path && width.is_finite()).map(|(col, width)| (col, width.clamp(col.min_width(), COL_MAX))).collect();
        self
    }
}

/// Everything about the window's layout that is remembered.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Layout {
    pub detail: Placement,
    pub list_w: Split,
    pub list_h: Split,
    pub find_h: Split,
    pub compose_side: Split,
    pub compose_answer: Split,
    pub held_body: f32,
    pub columns: Columns,
}

impl Default for Layout {
    fn default() -> Self {
        Layout {
            detail: Placement::Right,
            list_w: Split::default(),
            list_h: Split::default(),
            find_h: Split::default(),
            compose_side: Split::default(),
            compose_answer: Split::default(),
            held_body: HELD_BODY_DEFAULT,
            columns: Columns::default(),
        }
    }
}

impl Layout {
    /// The detail pane goes from beside the list to under it, or back.
    pub fn toggle_detail(&mut self) {
        self.detail = match self.detail {
            Placement::Right => Placement::Bottom,
            Placement::Bottom => Placement::Right,
        };
    }

    /// What is remembered of it is taken as far as it makes sense.
    fn sane(self) -> Layout {
        Layout {
            detail: self.detail,
            list_w: self.list_w.sane(),
            list_h: self.list_h.sane(),
            find_h: self.find_h.sane(),
            compose_side: self.compose_side.sane(),
            compose_answer: self.compose_answer.sane(),
            held_body: held_body(self.held_body),
            columns: self.columns.sane(),
        }
    }

    /// The layout remembered in `dir`. With no file there it is the default one, and
    /// nothing is written. A file that is no layout is ignored and replaced by the default.
    pub fn load(dir: &Path) -> Layout {
        let Ok(bytes) = std::fs::read(dir.join(FILE)) else { return Layout::default() };
        match serde_json::from_slice::<Layout>(&bytes) {
            Ok(layout) => layout.sane(),
            Err(_) => {
                let layout = Layout::default();
                // If it cannot be replaced either, the next change that is saved tries again.
                let _ = layout.save(dir);
                layout
            }
        }
    }

    /// Remembers the layout in `dir`: written beside the file and moved into its place, so
    /// that the file is always a whole one.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        use std::io::Write as _;
        std::fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(serde_json::to_string_pretty(self).map_err(io::Error::other)?.as_bytes())?;
        file.write_all(b"\n")?;
        file.persist(dir.join(FILE)).map_err(|e| e.error)?;
        Ok(())
    }
}
