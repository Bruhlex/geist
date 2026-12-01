//! The throttle as the window shows and sets it: the item of the rules bar, its menu of
//! Chrome DevTools' presets, and the sheet for numbers of one's own. Against a proxy
//! started here, through the tap that keeps what the window sends.

use serde_json::json;
use geist_core::rules::ThrottlePreset;

use crate::compose::live_tests::pump_until;
use crate::rules_tests::{bench_with, known};
use crate::rules_ui::{Slot, ThrottleChoice};
use crate::window::WinState;

fn settled(s: &mut WinState) {
    pump_until(s, "the proxy's answer to the change", |s| !s.rules.busy);
}

#[test]
fn a_throttle_preset_is_one_rules_set_and_the_bar_says_it() {
    let mut b = bench_with(json!({"version": 1, "block": [{"match": {"host": "*.ads.example"}}], "no_caching": {"on": true}}), None);
    let before = known(&mut b.s);
    assert_eq!(b.s.rules.throttle_label(), "Throttle off");
    assert_eq!(before["throttle"], json!({"on": false, "preset": null, "down_kbps": 0, "up_kbps": 0, "latency_ms": 0, "match": [], "per_host": false}));

    // The bar's item opens the menu; a preset is one `rules set` with that change alone.
    b.s.open_throttle_menu();
    assert!(b.s.rules.throttle_menu);
    b.s.choose_throttle(ThrottleChoice::Preset(ThrottlePreset::Slow4g));
    assert!(!b.s.rules.throttle_menu, "a choice closes the menu");
    settled(&mut b.s);
    let sets = b.tap.sent("rules", "set");
    assert_eq!(sets.len(), 1, "{sets:#?}");
    let mut expected = before.clone();
    expected["throttle"]["on"] = json!(true);
    expected["throttle"]["preset"] = json!("slow-4g");
    assert_eq!(sets[0]["rules"], expected);
    let line = &b.tap.lines("rules", "set")[0];
    for untouched in [&before["block"], &before["no_caching"]] {
        assert!(line.contains(&untouched.to_string()), "{untouched} is not in {line}");
    }
    assert_eq!((b.s.rules.known.as_ref(), b.in_force()), (Some(&expected), expected.clone()));
    assert_eq!(b.s.rules.throttle_label(), "Throttle: Slow 4G");
    // The menu says what each preset is, and which is on.
    let items = b.s.rules.throttle_items();
    assert_eq!(items.iter().map(|item| item.0.as_str()).collect::<Vec<_>>(), ["Off", "Fast 4G", "Slow 4G", "3G", "Custom…"]);
    assert_eq!(items.iter().map(|item| item.2).collect::<Vec<_>>(), [false, false, true, false, false]);
    assert_eq!(items[2].1, "1440↓ 675↑ kbit/s · 562.5 ms");

    // Off: switched off, the preset kept for the next time.
    b.s.choose_throttle(ThrottleChoice::Off);
    settled(&mut b.s);
    expected["throttle"]["on"] = json!(false);
    assert_eq!(b.tap.sent("rules", "set")[1]["rules"], expected);
    assert_eq!(b.s.rules.throttle_label(), "Throttle off");

    // Changed from somewhere else meanwhile: nothing is set over it, and the window says so.
    let mut theirs = expected.clone();
    theirs["throttle"] = json!({"on": true, "preset": "3g", "down_kbps": 0, "up_kbps": 0, "latency_ms": 0, "match": [], "per_host": false});
    assert_eq!(b.elsewhere(json!({"cmd": "rules", "op": "set", "rules": theirs}))["ok"], true);
    b.s.choose_throttle(ThrottleChoice::Preset(ThrottlePreset::Fast4g));
    settled(&mut b.s);
    assert_eq!(b.tap.sent("rules", "set").len(), 2, "nothing was set");
    assert!(b.s.status.error.contains("changed from somewhere else"), "{}", b.s.status.error);
    assert_eq!((b.s.rules.throttle_label(), b.in_force()["throttle"]["preset"].clone()), ("Throttle: 3G".to_string(), json!("3g")));
    b.stop();
}

#[test]
fn a_custom_throttle_is_typed_checked_and_set() {
    let mut b = bench_with(json!({"version": 1, "throttle": {"on": false, "preset": "3g", "down_kbps": 800}}), None);
    known(&mut b.s);
    b.s.open_throttle_menu();
    b.s.edit_throttle();
    assert!(!b.s.rules.throttle_menu);
    let form = b.s.rules.throttle_form.as_ref().expect("the sheet is open");
    // It opens on what a preset sets, when one is chosen: what the numbers would be.
    assert_eq!((form.down.text.as_str(), form.up.text.as_str(), form.latency.text.as_str()), ("400", "400", "2000"));

    // What is not a number is said here, and nothing is asked of the proxy.
    b.s.rules.edit(Slot::ThrottleDown).replace_text("fast");
    b.s.save_throttle();
    let error = b.s.rules.throttle_form.as_ref().unwrap().error.clone();
    assert!(error.contains("Down") && error.contains("fast"), "{error}");
    assert!(b.tap.sent("rules", "set").is_empty());
    // A bad pattern likewise, in the core's words.
    b.s.rules.edit(Slot::ThrottleDown).replace_text("1600");
    b.s.rules.edit(Slot::ThrottleOnly).replace_text("ftp://x.example");
    b.s.save_throttle();
    assert!(b.s.rules.throttle_form.as_ref().unwrap().error.contains("ftp"), "{}", b.s.rules.throttle_form.as_ref().unwrap().error);
    assert!(b.tap.sent("rules", "set").is_empty());

    b.s.rules.edit(Slot::ThrottleUp).replace_text("750");
    b.s.rules.edit(Slot::ThrottleLatency).replace_text("150");
    b.s.rules.edit(Slot::ThrottleOnly).replace_text("*.shop.example  api.example.org:8443");
    b.s.rules.throttle_form.as_mut().unwrap().per_host = true;
    b.s.save_throttle();
    settled(&mut b.s);
    assert!(b.s.rules.throttle_form.is_none(), "the sheet closes once the proxy has it: {:?}", b.s.rules.throttle_form.as_ref().map(|f| f.error.clone()));
    let throttle = b.in_force()["throttle"].clone();
    assert_eq!(
        throttle,
        json!({"on": true, "preset": null, "down_kbps": 1600, "up_kbps": 750, "latency_ms": 150, "per_host": true,
            "match": [{"scheme": null, "host": "*.shop.example", "port": null, "path": null, "query": null, "method": null},
                      {"scheme": null, "host": "api.example.org", "port": 8443, "path": null, "query": null, "method": null}]})
    );
    assert_eq!(b.tap.sent("rules", "set").len(), 1);
    assert_eq!(b.s.rules.throttle_label(), "Throttle: 1600↓ 750↑ kbit/s");
    // What the proxy refuses is said in its words, and the sheet stays.
    b.s.edit_throttle();
    assert_eq!(b.s.rules.throttle_form.as_ref().unwrap().only.text, "*.shop.example api.example.org:8443");
    b.s.rules.edit(Slot::ThrottleDown).replace_text("20000000");
    b.s.save_throttle();
    settled(&mut b.s);
    let form = b.s.rules.throttle_form.as_ref().expect("the sheet stays open");
    assert!(form.error.contains("throttle: down_kbps"), "{}", form.error);
    assert_eq!(b.in_force()["throttle"], throttle);
    b.s.cancel_throttle();
    assert!(b.s.rules.throttle_form.is_none());
    b.stop();
}
