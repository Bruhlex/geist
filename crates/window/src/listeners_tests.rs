//! Menu, "Listeners…": every port the proxy listens on, with its address and what it is for,
//! as the proxy's `status` says them.

use serde_json::json;

use crate::listeners_ui::{Listener, listeners_of};
use crate::window::{Status, WinState};

fn listener(kind: &'static str, addr: &str, what: &str, network: bool) -> Listener {
    Listener { kind, addr: addr.to_string(), what: what.to_string(), network }
}

#[test]
fn the_listeners_panel_lists_every_listener_with_its_address() {
    let mut s = WinState::default();
    // The window knows where the proxy it shows listens for HTTP; the rest it is told.
    s.status.address = "127.0.0.1:9999".into();
    s.apply_status(Some(&json!({
        "ok": true,
        "http": "127.0.0.1:9999",
        "socks": "127.0.0.1:8889",
        "api": "http://127.0.0.1:7777",
        "bridge": {"addr": "127.0.0.1:7778", "connected": false, "browser": null},
        "wireguard": {"addr": "0.0.0.0:51820", "peers": [{"name": "iPhone", "address": "10.77.0.2", "last_handshake": null, "rx": 0, "tx": 0}]},
        "quic": {"h3": "127.0.0.1:9999", "connections": 0, "handshaking": 0},
        "reverse": [{"listen": "127.0.0.1:8443", "target": "https://api.shop.example", "keep_host": false, "name": "api.shop.example"}, {"listen": "127.0.0.1:8080", "target": "http://localhost:3000", "keep_host": true, "name": "localhost"}],
        "forward": [{"listen": "0.0.0.0:5433", "target": "db.internal:5432"}],
    })));
    assert_eq!(listeners_of(&s.status), [
        listener("HTTP proxy", "127.0.0.1:9999", "", false),
        listener("SOCKS5", "127.0.0.1:8889", "", false),
        listener("Reverse proxy", "127.0.0.1:8443", "→ https://api.shop.example", false),
        listener("Reverse proxy", "127.0.0.1:8080", "→ http://localhost:3000, with the client's Host", false),
        listener("Port forward", "0.0.0.0:5433", "→ db.internal:5432", true),
        listener("HTTP/3", "127.0.0.1:9999", "UDP", false),
        listener("WireGuard", "0.0.0.0:51820", "UDP · 1 device", true),
        listener("Data API", "127.0.0.1:7777", "", false),
        listener("Chrome extension bridge", "127.0.0.1:7778", "", false),
    ]);
    // Without them, only what there is.
    s.apply_status(Some(&json!({"ok": true, "socks": null, "api": null, "bridge": null, "wireguard": null, "quic": null, "reverse": [], "forward": []})));
    assert_eq!(listeners_of(&s.status), [listener("HTTP proxy", "127.0.0.1:9999", "", false)]);
    // Without a proxy, nothing.
    assert!(listeners_of(&Status::default()).is_empty());
    // The panel opens from the menu, which closes, and is asked afresh what there is.
    s.menu = true;
    s.open_listeners();
    assert!(s.listeners && !s.menu);
    s.close_listeners();
    assert!(!s.listeners);
}
