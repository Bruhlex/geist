//! The window's layout as plain numbers: what a drag, a reset, a resized window and a file
//! that is not what it should be make of them. Nothing here draws anything.

use crate::layout::*;

const B: Bounds = Bounds { default: Size::Points(600.0), min: 320.0, rest: 360.0 };

#[test]
fn a_split_nobody_touched_has_its_default_within_what_fits() {
    let split = Split::default();
    assert!(split.is_default());
    assert_eq!(split.resolve(1360.0, B), 600.0);
    // A window too narrow for the default: the other side keeps its minimum.
    assert_eq!(split.resolve(900.0, B), 540.0);
    // Too narrow for both minimums: this side keeps its own, and never more than there is.
    assert_eq!(split.resolve(500.0, B), 320.0);
    assert_eq!(split.resolve(200.0, B), 200.0);
    // Before anything was measured the default stands.
    assert_eq!(split.resolve(0.0, B), 600.0);
    // A default that is a share of what there is.
    let share = Bounds { default: Size::Share(0.4), min: 100.0, rest: 100.0 };
    assert_eq!(split.resolve(1000.0, share), 400.0);
    assert_eq!(split.resolve(0.0, share), 100.0);
}

#[test]
fn a_drag_is_clamped_to_both_minimums() {
    let mut split = Split::default();
    split.set(700.0, 1360.0, B);
    assert!(!split.is_default());
    assert_eq!(split.resolve(1360.0, B), 700.0);
    // To nothing, and off the window: neither side goes below its minimum.
    split.set(-50.0, 1360.0, B);
    assert_eq!(split.resolve(1360.0, B), 320.0);
    split.set(5000.0, 1360.0, B);
    assert_eq!(split.resolve(1360.0, B), 1000.0);
    split.set(f32::NAN, 1360.0, B);
    assert_eq!(split.resolve(1360.0, B), 600.0, "a number that is none is the default");
}

#[test]
fn a_resized_window_keeps_the_proportion_and_the_minimums() {
    let mut split = Split::default();
    split.set(500.0, 1000.0, B);
    assert_eq!(split.resolve(2000.0, B), 1000.0);
    assert_eq!(split.resolve(1500.0, B), 750.0);
    // Half of 700 is 350; the other side's minimum leaves 340.
    assert_eq!(split.resolve(700.0, B), 340.0);
    // Half of 600 is under this side's minimum.
    let mut small = Split::default();
    small.set(330.0, 1100.0, B);
    assert_eq!(small.resolve(900.0, B), 320.0);
    // And back: the proportion was not lost while the window was small.
    assert_eq!(split.resolve(1000.0, B), 500.0);
}

#[test]
fn a_double_click_resets_to_the_default() {
    let mut split = Split::default();
    split.set(900.0, 1360.0, B);
    split.reset();
    assert!(split.is_default());
    assert_eq!(split.resolve(1360.0, B), 600.0);
}

#[test]
fn the_three_columns_of_compose_leave_the_editor_its_minimum() {
    let (side, answer) = (Split::default(), Split::default());
    let (s, a) = compose_widths(1360.0, side, answer);
    assert_eq!(s, COMPOSE_SIDE.resolve_default(1360.0));
    assert!(1360.0 - s - a >= EDITOR_MIN, "{s} + {a}");
    // Both dragged as far as they go: the editor still has its minimum.
    let (mut side, mut answer) = (Split::default(), Split::default());
    side.set(5000.0, 1360.0, COMPOSE_SIDE);
    answer.set(5000.0, 1360.0, COMPOSE_ANSWER);
    let (s, a) = compose_widths(1360.0, side, answer);
    assert!(1360.0 - s - a >= EDITOR_MIN - 0.5, "{s} + {a}");
    assert!(s >= COMPOSE_SIDE.min && a >= COMPOSE_ANSWER.min);
    // The smallest window there is.
    let (s, a) = compose_widths(1100.0, side, answer);
    assert!(1100.0 - s - a >= EDITOR_MIN - 0.5, "{s} + {a}");
    assert!(s >= COMPOSE_SIDE.min && a >= COMPOSE_ANSWER.min);
}

#[test]
fn the_detail_pane_is_on_the_right_or_at_the_bottom() {
    let mut layout = Layout::default();
    assert_eq!(layout.detail, Placement::Right);
    layout.toggle_detail();
    assert_eq!(layout.detail, Placement::Bottom);
    layout.toggle_detail();
    assert_eq!(layout.detail, Placement::Right);
}

#[test]
fn columns_are_chosen_and_sized() {
    let mut columns = Columns::default();
    let on: Vec<Col> = columns.visible();
    assert_eq!(on, [Col::Method, Col::Path, Col::Status, Col::Time, Col::Size, Col::Via]);
    // An optional column comes at its place, not at the end.
    columns.toggle(Col::Host);
    columns.toggle(Col::Start);
    assert_eq!(columns.visible(), [Col::Start, Col::Method, Col::Host, Col::Path, Col::Status, Col::Time, Col::Size, Col::Via]);
    columns.toggle(Col::Via);
    assert!(!columns.is_on(Col::Via));
    // The path is the list: it cannot be switched off.
    columns.toggle(Col::Path);
    assert!(columns.is_on(Col::Path));

    assert_eq!(columns.width(Col::Time), Col::Time.default_width());
    columns.set_width(Col::Time, 120.0);
    assert_eq!(columns.width(Col::Time), 120.0);
    columns.set_width(Col::Time, 1.0);
    assert_eq!(columns.width(Col::Time), Col::Time.min_width());
    columns.set_width(Col::Time, 9000.0);
    assert_eq!(columns.width(Col::Time), COL_MAX);
    columns.set_width(Col::Time, f32::INFINITY);
    assert_eq!(columns.width(Col::Time), Col::Time.default_width());
    columns.set_width(Col::Time, 99.0);
    columns.reset_width(Col::Time);
    assert_eq!(columns.width(Col::Time), Col::Time.default_width());

    columns.reset();
    assert_eq!(columns, Columns::default());
}

#[test]
fn the_path_takes_what_is_left_and_columns_that_do_not_fit_are_left_out() {
    let mut columns = Columns::default();
    let fixed: f32 = [Col::Method, Col::Status, Col::Time, Col::Size, Col::Via].iter().map(|c| columns.width(*c) + COL_GAP).sum();
    let fitted = columns.fitted(600.0);
    assert_eq!(fitted.iter().map(|(col, _)| *col).collect::<Vec<_>>(), columns.visible());
    let path = fitted.iter().find(|(col, _)| *col == Col::Path).unwrap().1;
    assert_eq!(path, 600.0 - fixed);
    // Everything on, in a narrow list: the path keeps its minimum, and what is left out
    // is left out from the least needed on.
    for col in Col::ALL {
        if !columns.is_on(col) {
            columns.toggle(col);
        }
    }
    let narrow = columns.fitted(330.0);
    let path = narrow.iter().find(|(col, _)| *col == Col::Path).unwrap().1;
    assert!(path >= PATH_MIN, "{path}");
    let used: f32 = narrow.iter().map(|(col, w)| if *col == Col::Path { *w } else { *w + COL_GAP }).sum();
    assert!(used <= 330.0 + 0.5, "{used}");
    assert!(narrow.iter().any(|(col, _)| *col == Col::Status), "the code is the last to go: {narrow:?}");
    assert!(!narrow.iter().any(|(col, _)| *col == Col::Identity), "{narrow:?}");
    // Wide enough, they are all there.
    assert_eq!(columns.fitted(2000.0).len(), Col::ALL.len());
    // Nothing measured yet: nothing is left out.
    assert_eq!(columns.fitted(0.0).len(), Col::ALL.len());
}

#[test]
fn the_body_of_a_held_exchange_has_a_height_within_reason() {
    assert_eq!(held_body(220.0), 220.0);
    assert_eq!(held_body(3.0), HELD_BODY_MIN);
    assert_eq!(held_body(1e9), HELD_BODY_MAX);
    assert_eq!(held_body(f32::NAN), HELD_BODY_DEFAULT);
}

#[test]
fn the_layout_is_remembered_in_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("config");
    // Nothing there: the defaults, and nothing is written for having looked.
    assert_eq!(Layout::load(&dir), Layout::default());
    assert!(!dir.exists());

    let mut layout = Layout::default();
    layout.toggle_detail();
    layout.list_w.set(444.0, 1360.0, LIST_W);
    layout.list_h.set(300.0, 700.0, LIST_H);
    layout.find_h.set(180.0, 700.0, FIND_H);
    layout.compose_side.set(300.0, 1360.0, COMPOSE_SIDE);
    layout.compose_answer.set(500.0, 1360.0, COMPOSE_ANSWER);
    layout.held_body = 333.0;
    layout.columns.toggle(Col::Host);
    layout.columns.toggle(Col::Via);
    layout.columns.set_width(Col::Size, 80.0);
    layout.save(&dir).unwrap();
    assert_eq!(Layout::load(&dir), layout);
    // Written beside and moved into place: nothing else is left in the directory.
    let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names, [FILE]);
    // Written again over what is there.
    layout.toggle_detail();
    layout.save(&dir).unwrap();
    assert_eq!(Layout::load(&dir), layout);
}

#[test]
fn a_file_that_is_not_a_layout_is_ignored_and_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for corrupt in ["", "{", "[1,2,3]", "{\"detail\":\"sideways\"}", "{\"columns\":{\"shown\":[\"no_such_column\"]}}", "\u{0}\u{1}"] {
        std::fs::write(dir.join(FILE), corrupt).unwrap();
        assert_eq!(Layout::load(dir), Layout::default(), "{corrupt:?}");
        // What is there now is a layout again.
        let written = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert_eq!(serde_json::from_str::<Layout>(&written).unwrap(), Layout::default(), "{corrupt:?}");
    }
    // Numbers that are none, or far from anything a window has, are not kept.
    std::fs::write(dir.join(FILE), r#"{"detail":"bottom","list_w":{"size":-40,"of":1e30},"held_body":1e12,"columns":{"widths":{"time":0.001,"size":1e9}}}"#).unwrap();
    let layout = Layout::load(dir);
    assert_eq!(layout.detail, Placement::Bottom);
    assert!(layout.list_w.is_default());
    assert_eq!(layout.held_body, HELD_BODY_MAX);
    assert_eq!(layout.columns.width(Col::Time), Col::Time.min_width());
    assert_eq!(layout.columns.width(Col::Size), COL_MAX);
    // A file from a version that knew less: what it does not say is the default.
    std::fs::write(dir.join(FILE), r#"{"detail":"bottom"}"#).unwrap();
    assert_eq!(Layout::load(dir), Layout { detail: Placement::Bottom, ..Layout::default() });
}

// ── In the window ───────────────────────────────────────────────────────────────────────────

use crate::layout_ui::Handle;
use crate::parts::GRIP;
use crate::theme::{CELL_CLEAR, CELL_INSET};
use crate::window::WinState;

/// A window of the usual size, which remembers its layout in `dir`.
fn window(dir: &std::path::Path) -> WinState {
    let mut s = WinState::default();
    s.layout_dir = Some(dir.to_path_buf());
    s.sizes.panes = [1360.0, 700.0];
    s.sizes.left = [600.0, 700.0];
    s
}

#[test]
fn a_divider_follows_the_pointer_and_is_remembered_when_it_is_let_go() {
    let tmp = tempfile::tempdir().unwrap();
    let mut s = window(tmp.path());
    assert_eq!(s.split_size(Handle::ListW), 600.0);
    s.grip_down(Handle::ListW);
    s.grip_move(Handle::ListW, 40.0);
    s.grip_move(Handle::ListW, 100.0);
    assert_eq!(s.split_size(Handle::ListW), 700.0, "the travel counts from where it was taken, not from the move before");
    assert!(s.grip.is_some());
    assert!(!tmp.path().join(FILE).exists(), "nothing is written while it is dragged");
    // Far off the window: the detail pane keeps its minimum.
    s.grip_move(Handle::ListW, 5000.0);
    assert_eq!(s.split_size(Handle::ListW), 1360.0 - LIST_W.rest);
    s.grip_up(false);
    assert!(s.grip.is_none());
    assert_eq!(Layout::load(tmp.path()), s.layout);

    // A drag that is given up puts it back, and writes nothing.
    let before = std::fs::read(tmp.path().join(FILE)).unwrap();
    s.grip_down(Handle::ListW);
    s.grip_move(Handle::ListW, -400.0);
    assert_eq!(s.split_size(Handle::ListW), 600.0);
    s.grip_up(true);
    assert_eq!(s.split_size(Handle::ListW), 1000.0);
    assert_eq!(std::fs::read(tmp.path().join(FILE)).unwrap(), before);

    // The window is made smaller: the proportion holds, within the minimums.
    s.sizes.panes = [1100.0, 700.0];
    assert_eq!(s.split_size(Handle::ListW), 1100.0 - LIST_W.rest);
    s.sizes.panes = [2720.0, 700.0];
    assert_eq!(s.split_size(Handle::ListW), 2000.0);

    // A double click: the default again, and that is remembered too.
    s.reset_split(Handle::ListW);
    assert_eq!(s.split_size(Handle::ListW), 600.0);
    assert_eq!(Layout::load(tmp.path()), Layout::default());
}

#[test]
fn every_divider_moves_the_way_the_pointer_goes() {
    let tmp = tempfile::tempdir().unwrap();
    let mut s = window(tmp.path());
    let drag = |s: &mut WinState, handle: Handle, travel: f32| {
        let before = s.split_size(handle);
        s.grip_down(handle);
        s.grip_move(handle, travel);
        s.grip_up(false);
        s.split_size(handle) - before
    };
    // Down makes the list over the detail pane higher, and the body of a held exchange.
    assert_eq!(drag(&mut s, Handle::ListH, 50.0), 50.0);
    assert_eq!(drag(&mut s, Handle::HeldBody, 60.0), 60.0);
    // Find's panel is under its divider: up makes it higher.
    assert_eq!(drag(&mut s, Handle::FindH, -70.0), 70.0);
    // The saved requests are left of theirs, the answer right of its own.
    assert_eq!(drag(&mut s, Handle::ComposeSide, 30.0), 30.0);
    // (Its default is a share of the window: no whole number of points.)
    assert!((drag(&mut s, Handle::ComposeAnswer, -80.0) - 80.0).abs() < 0.01);
    // A column left of the path grows to the right, one right of it to the left.
    assert_eq!(drag(&mut s, Handle::Column(Col::Method), 20.0), 20.0);
    assert_eq!(drag(&mut s, Handle::Column(Col::Time), -20.0), 20.0);
    assert_eq!(Layout::load(tmp.path()), s.layout);

    // Compose's two together never take the editor's minimum.
    drag(&mut s, Handle::ComposeSide, 5000.0);
    drag(&mut s, Handle::ComposeAnswer, -5000.0);
    let (side, answer) = (s.split_size(Handle::ComposeSide), s.split_size(Handle::ComposeAnswer));
    assert!(1360.0 - side - answer >= EDITOR_MIN - 0.5, "{side} + {answer}");
    assert!(side >= COMPOSE_SIDE.min && answer >= COMPOSE_ANSWER.min);
}

#[test]
fn a_window_made_smaller_is_divided_anew_in_the_frame_it_lands_in() {
    let tmp = tempfile::tempdir().unwrap();
    let mut s = window(tmp.path());
    // The list dragged wide in a window of 1360, the most the detail pane leaves it.
    s.grip_down(Handle::ListW);
    s.grip_move(Handle::ListW, 5000.0);
    s.grip_up(false);
    assert_eq!(s.split_size(Handle::ListW), 1000.0);
    // The window is 1100 wide in this frame; what was measured is still the frame before.
    let now = s.sizes_now(Some([1100.0, 700.0]));
    assert_eq!(now.panes, [1100.0, 700.0]);
    assert_eq!(now.left, [1100.0 - LIST_W.rest, 700.0], "the list as the view gives it its width");
    assert_eq!(s.split_size_in(Handle::ListW, &now), 1100.0 - LIST_W.rest);
    assert_eq!(s.split_size(Handle::ListW), 1000.0, "the drags still work from what was measured");
    // Narrower than both minimums: the list keeps its own and never more than there is.
    assert_eq!(s.sizes_now(Some([500.0, 300.0])).left[0], LIST_W.min);
    assert!(s.sizes_now(Some([200.0, 300.0])).left[0] <= 200.0);
    // Compose's three columns, in the window of this frame.
    let (side, answer) = (s.split_size_in(Handle::ComposeSide, &now), s.split_size_in(Handle::ComposeAnswer, &now));
    assert!(1100.0 - side - answer >= EDITOR_MIN - 0.5, "{side} + {answer}");
    // Under the list, the detail pane leaves the list its height; Find's panel is divided
    // within that.
    s.toggle_detail_placement();
    let below = s.sizes_now(Some([1100.0, 700.0]));
    assert_eq!(below.left, [1100.0, s.split_size_in(Handle::ListH, &below)]);
    assert!(below.left[1] <= 700.0 - LIST_H.rest + 0.01);
    // Nothing laid out yet, or nothing that is a size: what was last measured.
    assert_eq!(s.sizes_now(None), s.sizes);
    assert_eq!(s.sizes_now(Some([0.0, 700.0])), s.sizes);
    assert_eq!(s.sizes_now(Some([f32::NAN, 700.0])), s.sizes);
}

/// Where the hairline of a column's grip stands in the header, as the header pins it: left
/// of the path at the right of the cell's box, right of it at its left. `(start, end)`.
fn hairline(col: Col, left: f32, right: f32) -> (f32, f32) {
    let grip = if col.before_path() { right - GRIP } else { left };
    (grip + (GRIP - 1.0) / 2.0, grip + (GRIP + 1.0) / 2.0)
}

#[test]
fn a_cell_stands_its_inset_from_the_edges_of_its_column_in_the_header_and_every_line() {
    let mut all = Columns::default();
    for col in Col::ALL {
        if !all.is_on(col) {
            all.toggle(col);
        }
    }
    let lists = [all.fitted(2000.0), Columns::default().fitted(500.0), vec![(Col::Path, 300.0), (Col::Status, 40.0)], vec![(Col::Seq, 40.0), (Col::Path, 300.0)]];
    for shown in lists {
        // The boxes side by side after the gutter, as the header and every line lay them out.
        let mut x = 0.0;
        let boxes: Vec<(Col, f32, f32)> = shown.iter().map(|&(col, width)| {
            let w = if col == Col::Path { width } else { width + COL_GAP };
            x += w;
            (col, x - w, x)
        }).collect();
        let last = boxes.len() - 1;
        for (i, &(col, left, right)) in boxes.iter().enumerate() {
            let (pl, pr) = crate::list::insets(col);
            assert!(pl >= 0.0 && pr >= 0.0, "{col:?}: {pl} {pr}");
            let (from, to) = (left + pl, right - pr);
            // The edges of the column: the inner side of a hairline; the gutter before the
            // first column and the end of the line after the last stand where one would.
            let edge_left = match i {
                _ if !col.before_path() && col != Col::Path => hairline(col, left, right).1,
                0 => left - (GRIP - 1.0) / 2.0,
                _ => hairline(boxes[i - 1].0, boxes[i - 1].1, boxes[i - 1].2).1,
            };
            let edge_right = match i {
                _ if col.before_path() => hairline(col, left, right).0,
                _ if i == last => right + (GRIP - 1.0) / 2.0,
                _ => hairline(boxes[i + 1].0, boxes[i + 1].1, boxes[i + 1].2).0,
            };
            let (before, after) = (from - edge_left, edge_right - to);
            match col.align() {
                CellAlign::Start => assert!(before == CELL_INSET && after >= CELL_CLEAR, "{col:?}: {before} | {after}"),
                CellAlign::End => assert!(after == CELL_INSET && before >= CELL_CLEAR, "{col:?}: {before} | {after}"),
                CellAlign::Middle => assert!(before == after && before >= CELL_CLEAR, "{col:?}: {before} | {after}"),
            }
            // And the content keeps about the width the column was given (the path's box has
            // no gap added: its width is all of it).
            let width = if col == Col::Path { shown[i].1 - COL_GAP } else { shown[i].1 };
            assert!(to - from >= width - (GRIP - 1.0) / 2.0, "{col:?}: {} of {width}", to - from);
        }
    }
    // Words at the start, numbers and times at the end, the code and the protocol between.
    assert_eq!([Col::Method, Col::Host, Col::Path, Col::Type, Col::Client, Col::Identity].map(Col::align), [CellAlign::Start; 6]);
    assert_eq!([Col::Seq, Col::Start, Col::Time, Col::Size, Col::Sent].map(Col::align), [CellAlign::End; 5]);
    assert_eq!([Col::Status, Col::Via].map(Col::align), [CellAlign::Middle; 2]);
}

#[test]
fn what_the_menus_change_of_the_layout_is_remembered() {
    let tmp = tempfile::tempdir().unwrap();
    let mut s = window(tmp.path());
    s.toggle_detail_placement();
    assert!(s.detail_below());
    s.toggle_column(Col::Host);
    s.toggle_column(Col::Type);
    assert_eq!(Layout::load(tmp.path()), s.layout);
    assert!(Layout::load(tmp.path()).columns.is_on(Col::Host));
    s.reset_columns();
    assert_eq!(Layout::load(tmp.path()).columns, Columns::default());
    assert!(s.detail_below(), "the columns were reset, not the rest");
    s.reset_layout();
    assert_eq!(Layout::load(tmp.path()), Layout::default());
}

/// The body of `a_window_with_no_directory_for_it_writes_its_layout_nowhere`, in a process
/// of its own whose home (and so whose configuration directory) is a temporary directory.
/// Alone it does nothing.
#[test]
fn layout_nowhere_child() {
    let Some(home) = std::env::var_os("GEIST_TEST_LAYOUT_HOME") else { return };
    // Never the person's own directory: the home is the parent's temporary one.
    assert!(geist_core::ca::default_config_dir().starts_with(&home), "{}", geist_core::ca::default_config_dir().display());
    // As a scene and every test that names none: the layout changes, and no file is made.
    let mut s = WinState::default();
    assert!(s.layout_dir.is_none());
    s.sizes.panes = [1360.0, 700.0];
    s.grip_down(Handle::ListW);
    s.grip_move(Handle::ListW, 100.0);
    s.grip_up(false);
    s.toggle_detail_placement();
    s.toggle_column(Col::Host);
    assert_eq!(s.split_size(Handle::ListW), 700.0);
    s.reset_columns();
    s.reset_layout();
    assert!(s.status.error.is_empty(), "{}", s.status.error);
}

/// Every file named `layout.json` under `dir`.
fn layout_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(layout_files(&path));
        } else if path.file_name().is_some_and(|name| name == "layout.json") {
            found.push(path);
        }
    }
    found
}

#[test]
fn a_window_with_no_directory_for_it_writes_its_layout_nowhere() {
    let home = tempfile::tempdir().unwrap();
    // The real one is only looked at, never written: it is as it was afterwards.
    let real = geist_core::ca::default_config_dir().join("layout.json");
    let stamp = |path: &std::path::Path| std::fs::metadata(path).ok().and_then(|meta| meta.modified().ok());
    let before = stamp(&real);
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "layout_tests::layout_nowhere_child", "--nocapture", "--test-threads=1"])
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("GEIST_TEST_LAYOUT_HOME", home.path())
        .output()
        .unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && said.contains("1 passed"), "{said}");
    assert_eq!(layout_files(home.path()), Vec::<std::path::PathBuf>::new(), "a layout was written into the configuration directory");
    assert_eq!(stamp(&real), before, "the real configuration directory's layout changed");
}
