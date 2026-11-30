//! The Devices panel over the dimmed window: whether WireGuard is on and where devices
//! reach it, the devices, and a page each for adding one, its code, removing one and the
//! warning before WireGuard is switched on. One page at a time, in the shared sheet; a page
//! takes the place of the one before in the same frame.

use std::rc::Rc;

use rune::shape::Shape;
use rune::{Cursor, El, FileDialogOptions, FileDialogResult, TextEdit, Tx, canvas, col, el, icon, row, text, text_input};

use crate::devices_ui::{self, Device, HOST_KEY, NAME_KEY, Page, Profile, WgState};
use crate::parts;
use crate::theme::{self, CONTROL_H, R_L, R_M, SetIn, Ui, tool_button};
use crate::window::{WinState, size_label};

/// How wide the QR code may be drawn, quiet zone included: a module is a whole number of
/// points that keeps it within this.
const QR_SPAN: f32 = 264.0;

/// How many points a module of a code `side` modules wide is drawn: whole points, so that
/// every edge falls on a pixel of the screen and a camera finds crisp modules.
pub fn module_size(side: usize) -> f32 {
    (QR_SPAN / side.max(1) as f32).floor().clamp(2.0, 6.0)
}

/// The dark modules of a code as rectangles, `[x, y, width, height]` in points: one for
/// each run of dark modules in a row. What the panel draws, and what the tests read back.
pub fn qr_rects(side: usize, dark: &[bool], module: f32) -> Vec<[f32; 4]> {
    let mut rects = Vec::new();
    for y in 0..side {
        let mut x = 0;
        while x < side {
            if !dark[y * side + x] {
                x += 1;
                continue;
            }
            let start = x;
            while x < side && dark[y * side + x] {
                x += 1;
            }
            rects.push([start as f32 * module, y as f32 * module, (x - start) as f32 * module, module]);
        }
    }
    rects
}

/// The code, black on white, the quiet zone included, in a white card that stands out on
/// the dark window: what a phone's camera expects to find.
fn qr_card(ui: &Ui, profile: &Profile) -> El {
    let (side, dark) = profile.modules();
    let module = module_size(side);
    let span = side as f32 * module;
    let shape = qr_rects(side, dark, module).into_iter().fold(Shape::new(), |shape, [x, y, w, h]| shape.fill(vec![[x, y], [x + w, y], [x + w, y + h], [x, y + h]], ui.qr_dark));
    el().key("device-qr").size(span, span).radius(R_L).fill(ui.qr_light).role("image").label("The device's QR code")
        .child(canvas(shape).size(span, span))
}

/// The panel, on the page that is open.
pub fn panel(s: &WinState, ui: &Rc<Ui>, page: &Page) -> El {
    let (key, sheet) = match page {
        Page::List => ("devices-list", list(s, ui)),
        Page::Add { name, error, busy } => ("devices-add", add(ui, name, error, *busy)),
        Page::Code { name, profile, error } => ("devices-code", code(ui, name, profile.as_ref(), error)),
        Page::Remove { name, error, busy } => ("devices-remove", remove(ui, name, error, *busy)),
        Page::Warn { text } => ("devices-warn", warn(s, ui, text)),
    };
    parts::backdrop(ui, "devices-backdrop", theme::swapped(key, sheet))
}

fn small(ui: &Ui, t: impl Into<String>) -> El {
    text(t.into()).set_in(theme::small()).color(ui.text_muted).wrap()
}

fn heading(ui: &Ui, t: impl Into<String>) -> El {
    text(t.into()).set_in(theme::heading()).color(ui.text_primary)
}

/// A value to read and copy, in a box.
fn boxed(ui: &Ui, value: String) -> El {
    row().grow(1.0).min_w(0.0).min_h(30.0).px(10.0).py(6.0).center_y().radius(R_M).fill(ui.bg_primary).border(1.0, ui.border)
        .child(text(value).set_in(theme::data()).color(theme::ink()).wrap_anywhere().selectable(true).grow(1.0).min_w(0.0))
}

/// What went wrong, in red.
fn error_banner(ui: &Ui, said: &str) -> El {
    parts::banner(ui.accent_red).key("devices-error").child(text(said.to_string()).set_in(theme::label()).color(ui.accent_red).wrap().grow(1.0).min_w(0.0).selectable(true))
}

/// A button of a sheet's foot.
fn foot_button(ui: &Ui, label: &str, key: &str) -> El {
    tool_button(ui, label, false).key(key.to_string()).h(30.0).px(14.0)
}

/// One device: its name and tunnel address, when it last shook hands, what it carried, and
/// what can be done with it.
fn device_row(s: &WinState, ui: &Ui, device: &Device) -> El {
    let seen = devices_ui::ago(device.last_handshake.as_deref(), s.devices.now_ms());
    let mut facts = col().grow(1.0).min_w(0.0).gap(2.0)
        .child(row().gap(8.0).center_y()
            .child(text(device.name.clone()).set_in(theme::body_strong()).color(ui.text_primary).truncate())
            .child(text(device.address.clone()).set_in(theme::data_small()).color(ui.text_muted)))
        .child(text(format!("last handshake {seen} · {} up · {} down", size_label(device.rx), size_label(device.tx))).set_in(theme::small()).color(ui.text_secondary).truncate());
    // What it sent past the proxy, unread: UDP other than DNS, as this session's index says.
    if let Some(udp) = s.model.udp(&device.name) {
        facts = facts.child(text(format!("other UDP, not read: {} packets · {}", udp.packets_out + udp.packets_in, size_label(udp.bytes_out + udp.bytes_in))).set_in(theme::small()).color(ui.text_muted).truncate());
    }
    let (show, gone) = (device.name.clone(), device.name.clone());
    row().key(format!("device-{}", device.name)).w_full().px(12.0).py(theme::S2).gap(theme::S3).center_y().radius(R_M).fill(ui.bg_primary).border(1.0, ui.border)
        .child(el().size(32.0, 32.0).center().radius(R_M).fill(theme::ink().alpha(0.05)).child(icon(&parts::DEVICE, 16.0).color(ui.text_secondary)))
        .child(facts)
        .child(tool_button(ui, "Show code", false).key(format!("device-show-{}", device.name)).help("The code this device joins with: its key. Shown only when asked for")
            .on_press(move |s: &mut WinState| s.show_device_code(&show)))
        .child(parts::danger(ui, "Remove").key(format!("device-remove-{}", device.name)).h(CONTROL_H).px(10.0)
            .on_press(move |s: &mut WinState| s.ask_remove_device(&gone)))
}

/// The list: how WireGuard stands, where devices reach it, the devices.
fn list(s: &WinState, ui: &Rc<Ui>) -> El {
    let own = s.can_switch_wireguard();
    let live = s.proxy().is_some();
    let (light, stands) = match (&s.devices.state, live) {
        (WgState::On(devices), _) => (ui.accent_green, format!("On: devices join on {} (UDP).", devices.addr)),
        (WgState::Off, _) => (ui.text_faint, "Off: no device can join.".to_string()),
        (WgState::Unknown, true) => (ui.text_faint, "Asking the proxy…".to_string()),
        (WgState::Unknown, false) => (ui.text_faint, "No proxy is running here. Menu, Start proxy starts one.".to_string()),
    };
    let mut switch = row();
    if own {
        let on = matches!(s.devices.state, WgState::On(_));
        switch = match (s.devices.switching, on) {
            (true, _) => switch.child(tool_button(ui, "Switching…", false).key("devices-switch").h(30.0).disabled(true).opacity(0.6)),
            (false, true) => switch.child(tool_button(ui, "Switch off", false).key("devices-switch").h(30.0).help("Resets every device's connections and closes the port. The devices stay for the next time")
                .on_press(|s: &mut WinState| s.switch_wireguard_off())),
            (false, false) if s.devices.state == WgState::Off => switch.child(parts::primary(ui, "Switch on", "").key("devices-switch").on_press(|s: &mut WinState| s.switch_wireguard_on())),
            (false, false) => switch,
        };
    }
    let mut state = col().w_full().gap(6.0)
        .child(heading(ui, "WireGuard"))
        .child(row().w_full().gap(10.0).center_y()
            .child(row().grow(1.0).min_w(0.0).gap(7.0).center_y()
                .child(el().size(7.0, 7.0).radius(3.5).fill(light))
                .child(text(stands).set_in(theme::label()).color(ui.text_primary).wrap().grow(1.0).min_w(0.0)))
            .child(switch));
    // Where devices reach the proxy: what every profile names.
    match &s.devices.state {
        WgState::On(devices) => {
            let reached = devices.endpoint.clone().unwrap_or_else(|| "no address: this Mac has none on a network with a default route".to_string());
            let how = devices.endpoint_chosen.clone().map(|how| format!("Chosen: {how}. ")).unwrap_or_default();
            state = state.child(row().w_full().gap(8.0).center_y().child(text("Devices reach it at").set_in(theme::label()).color(ui.text_secondary)).child(boxed(ui, reached)))
                .child(small(ui, format!("{how}Every profile names it: a device must be on a network from which it is reached. To change it, switch WireGuard off and on again.")));
        }
        WgState::Off if own => {
            let field = text_input(&s.devices.host, theme::data()).single_line().key(HOST_KEY)
                .cursor(Cursor::Text).color(theme::ink()).label("The host devices reach this Mac at").grow(1.0).min_w(0.0).h(18.0)
                .placeholder("chosen by the proxy", ui.text_faint)
                .on_edit(|s: &mut WinState| &mut s.devices.host)
                .on_submit(|s: &mut WinState, _: &mut Tx| s.switch_wireguard_on());
            state = state.child(row().w_full().gap(8.0).center_y()
                    .child(text("Devices reach this Mac at").set_in(theme::label()).color(ui.text_secondary))
                    .child(parts::field_box(ui, field).grow(1.0).min_w(0.0).h(30.0)))
                .child(small(ui, format!("This Mac's address on the network it reaches the internet through, as found now; a name or another address can stand here. Every profile names it, with port {} (UDP, on every interface of this Mac).", s.devices.listen.port())));
        }
        WgState::Off if live => {
            state = state.child(small(ui, "This window follows a proxy it did not start: WireGuard is switched on where that proxy is started, with `geist run --wireguard`."));
        }
        _ => {}
    }
    let mut body = col().w_full().gap(18.0).child(state);
    if let WgState::On(devices) = &s.devices.state {
        let mut part = col().w_full().gap(6.0).child(heading(ui, format!("Devices ({})", devices.list.len())));
        if devices.list.is_empty() {
            part = part.child(small(ui, "None yet. Add one: the WireGuard app on the device scans its code, and from then on everything the device sends goes through the proxy."));
        } else {
            let mut rows = col().w_full().gap(6.0);
            for device in &devices.list {
                rows = rows.child(device_row(s, ui, device));
            }
            part = part.child(theme::scroll(ui, rows).w_full().max_h(300.0));
        }
        body = body.child(part);
    }
    if !s.devices.error.is_empty() {
        body = body.child(error_banner(ui, &s.devices.error));
    }
    let mut foot = parts::sheet_foot();
    if matches!(s.devices.state, WgState::On(_)) {
        foot = foot.child(parts::icon_text_button(ui, &parts::PLUS, "Add device").key("devices-add").h(30.0).on_press(|s: &mut WinState| s.ask_add_device()));
    }
    body = body.child(foot.child(foot_button(ui, "Done", "devices-done").on_press(|s: &mut WinState| s.close_devices())));
    parts::sheet(ui, "devices-list", 640.0, "Devices", "A phone or another device joins the proxy as a WireGuard peer: everything it sends goes through the proxy and is recorded, with no proxy setting of its own.")
        .modal(true, |s: &mut WinState| s.close_devices())
        .child(body)
}

/// "Add device": the name.
fn add(ui: &Rc<Ui>, name: &TextEdit, error: &str, busy: bool) -> El {
    let field = text_input(name, theme::body()).single_line().key(NAME_KEY).autofocus()
        .cursor(Cursor::Text).color(theme::ink()).label("The device's name").grow(1.0).min_w(0.0).h(18.0)
        .placeholder("iPhone", ui.text_faint)
        .on_edit(|s: &mut WinState| s.devices.name_edit())
        .on_submit(|s: &mut WinState, _: &mut Tx| s.confirm_add_device());
    let mut body = col().w_full().gap(12.0).child(parts::field_box(ui, field).w_full().h(30.0));
    if !error.is_empty() {
        body = body.child(error_banner(ui, error));
    }
    let add = if busy { parts::primary(ui, "Adding…", "").opacity(0.6).disabled(true) } else { parts::primary(ui, "Add", "↵").on_press(|s: &mut WinState| s.confirm_add_device()) };
    body = body.child(parts::sheet_foot()
        .child(foot_button(ui, "Cancel", "device-add-cancel").on_press(|s: &mut WinState| s.devices_back()))
        .child(add.key("device-add-confirm")));
    parts::sheet(ui, "devices-add", 460.0, "Add a device", "Its name in the list, in the structure view and for the filter (peer:NAME): letters, digits, spaces and . _ - , at most 32, and no other device's.")
        .modal(true, |s: &mut WinState| s.devices_back())
        .child(body)
}

/// One device's code: the QR code, what to do with it, and what it is.
fn code(ui: &Rc<Ui>, name: &str, profile: Option<&Profile>, error: &str) -> El {
    let card = match profile {
        Some(profile) => qr_card(ui, profile),
        None => {
            let span = QR_SPAN;
            let says = if error.is_empty() { "Asking the proxy for the code…" } else { "No code." };
            el().key("device-qr").size(span, span).center().radius(R_L).fill(theme::ink().alpha(0.04)).border(1.0, ui.border_subtle)
                .child(text(says).set_in(theme::small()).color(ui.text_muted))
        }
    };
    let step = |n: &str, says: String| {
        row().w_full().gap(10.0).items_start()
            .child(el().size(22.0, 22.0).center().radius(11.0).fill(ui.accent_deep.alpha(0.16)).child(text(n.to_string()).set_in(theme::small_strong()).color(ui.accent_light)))
            .child(text(says).set_in(theme::body()).color(ui.text_primary).wrap().grow(1.0).min_w(0.0).pt(2.0))
    };
    let reached = profile.and_then(Profile::endpoint).map(str::to_string);
    let mut steps = col().grow(1.0).min_w(0.0).gap(12.0)
        .child(step("1", "Install the WireGuard app on the device (App Store, Google Play).".to_string()))
        .child(step("2", "In the app, add a tunnel from a QR code and scan this one. Allow the VPN, and switch the tunnel on.".to_string()))
        .child(step("3", format!("On the device, open http://{}/ and install and trust the certificate it offers: then the proxy can read its HTTPS.", geist_core::caserve::MAGIC_HOST)));
    if let Some(reached) = reached {
        steps = steps.child(small(ui, format!("The device reaches this Mac at {reached}: it must be on a network from which that address is reached.")));
    }
    let mut body = col().w_full().gap(16.0)
        .child(row().w_full().gap(20.0).items_start().child(card).child(steps))
        .child(parts::banner(ui.accent_amber).key("device-key-warning")
            .child(icon(&parts::WARN, 14.0).color(ui.accent_amber))
            .child(text(format!("This code is {name}'s private key. Whoever photographs it or has its profile can join the proxy as {name}: show it to that device only, and remove the device if anyone else saw it.")).set_in(theme::label()).color(ui.text_primary).wrap().grow(1.0).min_w(0.0)));
    if !error.is_empty() {
        body = body.child(error_banner(ui, error));
    }
    let ready = profile.is_some();
    let file_name = WinState::device_code_file_name(name);
    let title = format!("Save {name}'s code");
    let mut copy = tool_button(ui, "Copy profile", false).key("device-copy").h(30.0).help("The profile as text, for the clipboard: it holds the device's key");
    let mut save = tool_button(ui, "Save as PNG…", false).key("device-save").h(30.0).help("The code as a picture only you can read: it is the device's key");
    if ready {
        copy = copy.on_press_tx(|s: &mut WinState, tx: &mut Tx| {
            if let Some((name, profile)) = s.device_profile_text() {
                tx.copy(profile);
                s.status.error.clear();
                s.status.notice = format!("Copied {name}'s profile. It is the device's key: paste it into the WireGuard app on that device, nowhere else.");
            }
        });
        save = save.on_press_tx(move |_: &mut WinState, tx: &mut Tx| {
            let options = FileDialogOptions { title: title.clone(), directory: WinState::device_code_folder(), file_name: Some(file_name.clone()), filters: Vec::new() }.filter("PNG image", &["png"]);
            tx.save_file(options, |s: &mut WinState, picked: FileDialogResult, _: &mut Tx| match picked {
                Ok(Some(path)) => s.save_device_code(&path),
                Ok(None) => {}
                Err(e) => s.status.error = format!("the save dialog could not be shown: {e}"),
            });
        });
    } else {
        (copy, save) = (copy.disabled(true).opacity(0.5), save.disabled(true).opacity(0.5));
    }
    body = body.child(row().w_full().gap(8.0).center_y().pt(4.0)
        .child(copy)
        .child(save)
        .child(el().grow(1.0))
        .child(foot_button(ui, "Done", "device-code-done").on_press(|s: &mut WinState| s.devices_back())));
    parts::sheet(ui, "devices-code", 680.0, name, "Scan this code with the WireGuard app on the device. It is asked of the proxy now, and forgotten when this page closes.")
        .modal(true, |s: &mut WinState| s.devices_back())
        .child(body)
}

/// "Remove iPhone?": asked before anything is done.
fn remove(ui: &Rc<Ui>, name: &str, error: &str, busy: bool) -> El {
    let mut body = col().w_full().gap(12.0);
    if !error.is_empty() {
        body = body.child(error_banner(ui, error));
    }
    let gone = if busy { parts::danger(ui, "Removing…").opacity(0.6).disabled(true) } else { parts::danger(ui, "Remove").on_press(|s: &mut WinState| s.confirm_remove_device()) };
    body = body.child(parts::sheet_foot()
        .child(foot_button(ui, "Cancel", "device-remove-cancel").on_press(|s: &mut WinState| s.devices_back()))
        .child(gone.key("device-remove-confirm")));
    parts::sheet(ui, "devices-remove", 460.0, &devices_ui::remove_question(name), "Its connections are reset and its key is answered no more: its code stops working. To join again it needs a new code.")
        .modal(true, |s: &mut WinState| s.devices_back())
        .child(body)
}

/// What switching WireGuard on opens to the network, before it is switched on.
fn warn(s: &WinState, ui: &Rc<Ui>, said: &str) -> El {
    let host = s.devices.host.text.trim().to_string();
    let reached = if host.is_empty() { format!("the address the proxy chooses, port {}", s.devices.listen.port()) } else { geist_core::wg::endpoint_text(&host, s.devices.listen.port()) };
    let body = col().w_full().gap(12.0)
        .child(parts::banner(ui.accent_amber).key("devices-network-warning").items_start()
            .child(icon(&parts::WARN, 14.0).color(ui.accent_amber).mt(2.0))
            .child(text(said.to_string()).set_in(theme::body()).color(ui.text_primary).wrap().grow(1.0).min_w(0.0).selectable(true)))
        .child(small(ui, format!("Devices will be told to reach this Mac at {reached}. You are asked once while this window runs.")))
        .child(parts::sheet_foot()
            .child(foot_button(ui, "Cancel", "devices-warn-cancel").on_press(|s: &mut WinState| s.devices_back()))
            .child(parts::primary(ui, "Switch on", "").key("devices-warn-confirm").on_press(|s: &mut WinState| s.confirm_wireguard_on())));
    parts::sheet(ui, "devices-warn", 520.0, "Switch WireGuard on?", "This opens a port of this Mac to the network.")
        .modal(true, |s: &mut WinState| s.devices_back())
        .child(body)
}
