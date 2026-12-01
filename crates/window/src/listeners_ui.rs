//! Menu, "Listeners…": every port the proxy listens on — the proxy ports, the reverse
//! proxies and port forwards, HTTP/3, WireGuard, the Data API, the bridge — with its
//! address, what it is for, and whether it is open to the network.

use std::net::SocketAddr;
use std::rc::Rc;

use rune::{Cursor, El, Tx, col, el, row, text};

use crate::parts;
use crate::theme::{self, R_M, SetIn, Ui, tool_button};
use crate::window::{Status, WinState};

/// One listener as the panel shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    /// What it is: `HTTP proxy`, `Reverse proxy`, …
    pub kind: &'static str,
    /// Where it listens.
    pub addr: String,
    /// Where it sends, or how: `→ https://api.shop.example`, `UDP`. Empty when there is
    /// nothing to say.
    pub what: String,
    /// Others can reach it: it is not on loopback.
    pub network: bool,
}

impl Listener {
    fn of(kind: &'static str, addr: &str, what: impl Into<String>) -> Listener {
        // An address that is not one (it was not said) is not called open.
        let network = addr.parse::<SocketAddr>().is_ok_and(|addr| !addr.ip().is_loopback());
        Listener { kind, addr: addr.to_string(), what: what.into(), network }
    }
}

/// Every listener the proxy that is shown has, as its `status` said them: the proxy ports
/// first, then what sends elsewhere, then the rest.
pub fn listeners_of(status: &Status) -> Vec<Listener> {
    if status.address.is_empty() {
        return Vec::new();
    }
    let mut all = vec![Listener::of("HTTP proxy", &status.address, "")];
    all.extend(status.socks.iter().map(|socks| Listener::of("SOCKS5", socks, "")));
    for (listen, target, keep_host) in &status.reverse {
        let host = if *keep_host { ", with the client's Host" } else { "" };
        all.push(Listener::of("Reverse proxy", listen, format!("→ {target}{host}")));
    }
    all.extend(status.forward.iter().map(|(listen, target)| Listener::of("Port forward", listen, format!("→ {target}"))));
    all.extend(status.h3.iter().map(|h3| Listener::of("HTTP/3", h3, "UDP")));
    all.extend(status.wireguard.iter().map(|wireguard| {
        Listener::of("WireGuard", &wireguard.addr, format!("UDP · {} device{}", wireguard.devices, if wireguard.devices == 1 { "" } else { "s" }))
    }));
    all.extend(status.api.iter().map(|api| Listener::of("Data API", api.trim_start_matches("http://"), "")));
    all.extend(status.bridge.iter().map(|bridge| Listener::of("Chrome extension bridge", &bridge.addr, "")));
    all
}

impl WinState {
    /// Menu, Listeners…: the panel, with how the proxy stands asked afresh (on a worker: it
    /// opens whether or not the proxy answers).
    pub fn open_listeners(&mut self) {
        self.menu = false;
        self.refresh_status_soon();
        self.listeners = true;
    }

    pub fn close_listeners(&mut self) {
        self.listeners = false;
    }
}

/// The panel, over the dimmed window: a line a listener, its address to copy.
pub fn panel(s: &WinState, ui: &Rc<Ui>) -> El {
    let all = listeners_of(&s.status);
    let mut list = col().w_full().gap(0.0).radius(R_M).border(1.0, ui.border);
    for (n, listener) in all.iter().enumerate() {
        let addr = listener.addr.clone();
        let mut line = row().key(format!("listener-{n}")).w_full().min_h(40.0).px(12.0).py(6.0).gap(12.0).center_y()
            .fill(if n % 2 == 0 { ui.bg_primary } else { ui.bg_secondary })
            .child(text(listener.kind).set_in(theme::label()).color(ui.text_primary).w(170.0).shrink())
            // In a column of its own, so that what each is for lines up after it.
            .child(row().w(140.0).shrink().child(el().key(format!("listener-{n}-addr")).h(26.0).px(6.0).center_y().radius(R_M).hover(theme::ink().alpha(0.06))
                .cursor(Cursor::Pointer).role("button").label("Copy the address").help("Copy the address")
                .on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
                    tx.copy(addr.clone());
                    s.status.notice = "Copied.".into();
                })
                .child(text(listener.addr.clone()).set_in(theme::data()).color(theme::ink()))))
            .child(text(listener.what.clone()).set_in(theme::small()).color(ui.text_muted).wrap().max_lines(2).grow(1.0).min_w(0.0));
        if listener.network {
            line = line.child(parts::status_chip(ui, Some(ui.accent_amber), "network").help("Others can reach this address: it is not on this machine's loopback"));
        }
        list = list.child(line);
    }
    let body = if all.is_empty() {
        col().w_full().child(text("No proxy is running here, so nothing listens.").set_in(theme::body()).color(ui.text_muted))
    } else {
        col().w_full().gap(10.0).child(list)
            .child(text("Started with `geist run --reverse LISTEN=TARGET` and `--forward LISTEN=HOST:PORT`, beside the proxy ports.").set_in(theme::small()).color(ui.text_muted).wrap())
    };
    let sheet = parts::sheet(ui, "listeners-dialog", 720.0, "Listeners", "Every port this proxy listens on, and what each is for. Press an address to copy it.")
        .modal(true, |s: &mut WinState| s.close_listeners())
        .child(body)
        .child(parts::sheet_foot().child(tool_button(ui, "Done", false).key("listeners-done").h(30.0).px(14.0).on_press(|s: &mut WinState| s.close_listeners())));
    parts::backdrop(ui, "listeners-backdrop", sheet)
}
