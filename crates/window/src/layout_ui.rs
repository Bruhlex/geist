//! The window's layout in the window: the dividers that are dragged, what a drag does to
//! [`Layout`], and when that is written to `layout.json`.
//!
//! The numbers are `layout`'s; here is only which divider is which, how large the thing it
//! divides was last measured, and the element a divider is.

use rune::{Drag, El, Phase, Tx};

use crate::layout::{Bounds, COMPOSE_ANSWER, COMPOSE_SIDE, Col, EDITOR_MIN, FIND_H, LIST_H, LIST_W, Layout, Placement, compose_widths, held_body};
use crate::parts::{self, Axis, GRIP};
use crate::theme::Ui;
use crate::window::WinState;

/// A divider of the window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Handle {
    /// Between the list and the detail pane beside it.
    ListW,
    /// Between the list and the detail pane under it.
    ListH,
    /// Between the list and Find's panel.
    FindH,
    /// Between Compose's saved requests and its editor.
    ComposeSide,
    /// Between Compose's editor and the answer.
    ComposeAnswer,
    /// Under the body of a held exchange.
    HeldBody,
    /// The edge of a column of the list.
    Column(Col),
}

impl Handle {
    fn axis(self) -> Axis {
        match self {
            Handle::ListH | Handle::FindH | Handle::HeldBody => Axis::Rows,
            _ => Axis::Columns,
        }
    }

    /// Whether the pointer going right or down makes the pane larger (`1`) or smaller (`-1`).
    fn sign(self) -> f32 {
        match self {
            Handle::FindH | Handle::ComposeAnswer => -1.0,
            Handle::Column(col) if !col.before_path() => -1.0,
            _ => 1.0,
        }
    }

    fn label(self) -> String {
        match self {
            Handle::ListW | Handle::ListH => "Resize the list".into(),
            Handle::FindH => "Resize Find".into(),
            Handle::ComposeSide => "Resize the saved requests".into(),
            Handle::ComposeAnswer => "Resize the answer".into(),
            Handle::HeldBody => "Resize the body".into(),
            Handle::Column(col) => format!("Resize the column {}", col.says()),
        }
    }
}

/// What was last measured of the window: how much there is to divide.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Sizes {
    /// The width and height of the screen under the toolbar.
    pub panes: [f32; 2],
    /// The width and height of the list's column, Find's panel included.
    pub left: [f32; 2],
}

/// A divider that is held: which, how large its pane was when it was taken, and the layout
/// as it was, for a drag that is given up.
#[derive(Clone, Debug, PartialEq)]
pub struct Grip {
    pub handle: Handle,
    start: f32,
    before: Layout,
}

impl Sizes {
    /// How much there is of what `handle` divides. 0 before anything was measured.
    fn extent(&self, handle: Handle) -> f32 {
        match handle {
            Handle::ListW | Handle::ComposeSide | Handle::ComposeAnswer => self.panes[0],
            Handle::ListH => self.panes[1],
            Handle::FindH => self.left[1],
            Handle::HeldBody | Handle::Column(_) => 0.0,
        }
    }
}

impl WinState {
    /// How much there is of what `handle` divides, as last measured. 0 before that.
    fn extent(&self, handle: Handle) -> f32 {
        self.sizes.extent(handle)
    }

    /// The sizes a frame is laid out in: the screen under the toolbar as layout has it in
    /// this frame (`panes`, read by the view, so that a window that was resized is followed
    /// in the frame it lands in, not one later), and the list's column as the view divides
    /// that. Without `panes` (nothing laid out yet), what was last measured.
    pub fn sizes_now(&self, panes: Option<[f32; 2]>) -> Sizes {
        let Some(panes) = panes.filter(|[w, h]| w.is_finite() && h.is_finite() && *w > 0.0 && *h > 0.0) else { return self.sizes };
        let mut now = Sizes { panes, left: panes };
        if self.detail_below() {
            now.left[1] = self.split_size_in(Handle::ListH, &now);
        } else {
            now.left[0] = self.split_size_in(Handle::ListW, &now);
        }
        now
    }

    /// The size of the pane `handle` resizes, as it is drawn now.
    pub fn split_size(&self, handle: Handle) -> f32 {
        self.split_size_in(handle, &self.sizes)
    }

    /// [`Self::split_size`] in a window of `sizes`.
    pub fn split_size_in(&self, handle: Handle, sizes: &Sizes) -> f32 {
        let layout = &self.layout;
        let extent = sizes.extent(handle);
        match handle {
            Handle::ListW => layout.list_w.resolve(extent, LIST_W),
            Handle::ListH => layout.list_h.resolve(extent, LIST_H),
            Handle::FindH => layout.find_h.resolve(extent, FIND_H),
            Handle::ComposeSide => compose_widths(extent, layout.compose_side, layout.compose_answer).0,
            Handle::ComposeAnswer => compose_widths(extent, layout.compose_side, layout.compose_answer).1,
            Handle::HeldBody => held_body(layout.held_body),
            Handle::Column(col) => layout.columns.width(col),
        }
    }

    fn set_split(&mut self, handle: Handle, size: f32) {
        let extent = self.extent(handle);
        let (side, answer) = compose_widths(extent, self.layout.compose_side, self.layout.compose_answer);
        let layout = &mut self.layout;
        match handle {
            Handle::ListW => layout.list_w.set(size, extent, LIST_W),
            Handle::ListH => layout.list_h.set(size, extent, LIST_H),
            Handle::FindH => layout.find_h.set(size, extent, FIND_H),
            // Each of Compose's two leaves the editor its minimum beside the other as it is.
            Handle::ComposeSide => layout.compose_side.set(size, extent, Bounds { rest: EDITOR_MIN + answer, ..COMPOSE_SIDE }),
            Handle::ComposeAnswer => layout.compose_answer.set(size, extent, Bounds { rest: EDITOR_MIN + side, ..COMPOSE_ANSWER }),
            Handle::HeldBody => layout.held_body = held_body(size),
            Handle::Column(col) => layout.columns.set_width(col, size),
        }
    }

    /// A divider is taken hold of.
    pub fn grip_down(&mut self, handle: Handle) {
        self.grip = Some(Grip { handle, start: self.split_size(handle), before: self.layout.clone() });
    }

    /// The pointer has gone `travel` points (right or down) since the divider was taken.
    pub fn grip_move(&mut self, handle: Handle, travel: f32) {
        // A move with no press seen: the divider is taken where it stands.
        if self.grip.as_ref().is_none_or(|grip| grip.handle != handle) {
            self.grip_down(handle);
        }
        let start = self.grip.as_ref().map_or(0.0, |grip| grip.start);
        self.set_split(handle, start + handle.sign() * travel);
    }

    /// The divider is let go: where it stands is remembered. A drag that was given up
    /// (Escape, the window lost the pointer) puts everything back.
    pub fn grip_up(&mut self, cancelled: bool) {
        let Some(grip) = self.grip.take() else { return };
        if cancelled {
            self.layout = grip.before;
        } else if self.layout != grip.before {
            self.save_layout();
        }
    }

    /// A double click on a divider: its pane has its default size again.
    pub fn reset_split(&mut self, handle: Handle) {
        self.grip = None;
        let layout = &mut self.layout;
        match handle {
            Handle::ListW => layout.list_w.reset(),
            Handle::ListH => layout.list_h.reset(),
            Handle::FindH => layout.find_h.reset(),
            Handle::ComposeSide => layout.compose_side.reset(),
            Handle::ComposeAnswer => layout.compose_answer.reset(),
            Handle::HeldBody => layout.held_body = crate::layout::HELD_BODY_DEFAULT,
            Handle::Column(col) => layout.columns.reset_width(col),
        }
        self.save_layout();
    }

    /// The detail pane goes from beside the list to under it, or back.
    pub fn toggle_detail_placement(&mut self) {
        self.menu = false;
        self.layout.toggle_detail();
        self.save_layout();
    }

    /// Switches a column of the list on or off.
    pub fn toggle_column(&mut self, col: Col) {
        self.layout.columns.toggle(col);
        self.save_layout();
    }

    /// The columns and their widths as they are when nobody has chosen.
    pub fn reset_columns(&mut self) {
        self.columns_menu = None;
        self.layout.columns.reset();
        self.save_layout();
    }

    /// Everything where it is when nobody has moved anything.
    pub fn reset_layout(&mut self) {
        self.menu = false;
        self.layout = Layout::default();
        self.save_layout();
    }

    /// Writes the layout to `layout.json`, where the window has a directory for it: a scene
    /// and a test that names none write nothing.
    pub fn save_layout(&mut self) {
        if let Some(dir) = &self.layout_dir
            && let Err(e) = self.layout.save(dir)
        {
            self.status.error = format!("the layout could not be written to {}: {e}", dir.join(crate::layout::FILE).display());
        }
    }

    /// Whether the detail pane is under the list.
    pub fn detail_below(&self) -> bool {
        self.layout.detail == Placement::Bottom
    }
}

/// The divider `handle`, with its drag and its double click. It takes no room: the caller
/// pins it over the boundary it moves.
pub fn grip(s: &WinState, ui: &Ui, handle: Handle) -> El {
    let held = s.grip.as_ref().is_some_and(|grip| grip.handle == handle);
    let axis = handle.axis();
    let key = match handle {
        Handle::Column(col) => format!("grip-column-{}", col.title().to_ascii_lowercase()),
        other => format!("grip-{other:?}"),
    };
    parts::divider(ui, axis, held, &handle.label()).key(key)
        .help("Drag to resize. Double-click for the default size")
        .on_drag(move |s: &mut WinState, d: &mut Drag, tx: &mut Tx| match d.phase {
            Phase::Down => s.grip_down(handle),
            Phase::Move => {
                // The pane follows the pointer, not a spring behind it.
                tx.instant();
                s.grip_move(handle, if axis == Axis::Columns { d.dx } else { d.dy });
            }
            Phase::Up => s.grip_up(d.cancelled()),
        })
        .on_double_press(move |s: &mut WinState| s.reset_split(handle))
}

/// [`grip`] over a boundary that stands `at` points from the left of what holds it.
pub fn grip_at_x(s: &WinState, ui: &Ui, handle: Handle, at: f32) -> El {
    grip(s, ui, handle).pin(Some(at - (GRIP - 1.0) / 2.0), Some(0.0), None, Some(0.0))
}

/// [`grip`] over a boundary that lies `at` points from the top of what holds it.
pub fn grip_at_y(s: &WinState, ui: &Ui, handle: Handle, at: f32) -> El {
    grip(s, ui, handle).pin(Some(0.0), Some(at - (GRIP - 1.0) / 2.0), Some(0.0), None)
}
