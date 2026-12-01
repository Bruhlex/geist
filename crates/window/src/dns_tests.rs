//! The DNS rules as the window shows and changes them: Menu, "DNS…" opens their panel, which
//! works as the panels of the other lists do — one `rules set` per change, with that change
//! alone, and nothing set over a rule somebody else has changed meanwhile.

use serde_json::json;

use crate::compose::live_tests::pump_until;
use crate::rules_tests::{bench_with, known};
use crate::rules_ui::{Kind, Slot, describe};
use crate::window::WinState;

fn settled(s: &mut WinState) {
    pump_until(s, "the proxy's answer to the change", |s| !s.rules.busy);
}

#[test]
fn dns_rules_are_kept_in_their_panel_one_rules_set_each() {
    let mut b = bench_with(json!({"version": 1, "block": [{"match": {"host": "*.ads.example"}}], "dns": [{"host": "*.shop.example", "to": "127.0.0.1"}]}), None);
    let before = known(&mut b.s);
    assert_eq!(b.s.rules.label(Kind::Dns), "DNS (1)");
    assert_eq!(describe(Kind::Dns, &before["dns"][0]), "*.shop.example → 127.0.0.1");
    assert_eq!(b.s.rules.describe_id("dns#0").as_deref(), Some("*.shop.example → 127.0.0.1"));
    // Not a list of the bar: it is a Menu's.
    assert!(!Kind::ALL.contains(&Kind::Dns));

    // Menu, "DNS…".
    b.s.menu = true;
    b.s.open_dns();
    assert!(!b.s.menu);
    assert_eq!(b.s.rules.panel.as_ref().map(|panel| panel.kind), Some(Kind::Dns));

    // A new rule: what it spoofs and where to.
    b.s.add_rule();
    b.s.rules.edit(Slot::DnsHost).replace_text("api.example");
    b.s.rules.edit(Slot::To).replace_text("10.0.0.5");
    b.s.save_rule();
    settled(&mut b.s);
    let sets = b.tap.sent("rules", "set");
    assert_eq!(sets.len(), 1, "{sets:#?}");
    let mut expected = before.clone();
    expected["dns"].as_array_mut().unwrap().push(json!({"on": true, "host": "api.example", "to": "10.0.0.5"}));
    assert_eq!(sets[0]["rules"], expected);
    assert!(b.tap.lines("rules", "set")[0].contains(&before["block"].to_string()), "the other rules went back as they came");
    assert_eq!(b.in_force(), expected);
    assert!(b.s.rules.form().is_none(), "the editor closes once the proxy has the rule");

    // Switched off, and edited: one set each, of that rule alone.
    b.s.toggle_rule(Kind::Dns, 0);
    settled(&mut b.s);
    expected["dns"][0]["on"] = json!(false);
    assert_eq!(b.tap.sent("rules", "set")[1]["rules"], expected);
    b.s.edit_rule(1);
    let form = b.s.rules.form().expect("the editor of dns#1");
    assert_eq!((form.name.text.as_str(), form.to.text.as_str()), ("api.example", "10.0.0.5"));
    b.s.rules.edit(Slot::To).replace_text("other.host.example");
    b.s.save_rule();
    settled(&mut b.s);
    expected["dns"][1]["to"] = json!("other.host.example");
    assert_eq!(b.tap.sent("rules", "set")[2]["rules"], expected);

    // What the proxy refuses is said in its words, in the editor, and nothing changes.
    b.s.add_rule();
    b.s.rules.edit(Slot::DnsHost).replace_text("10.1.2.3");
    b.s.rules.edit(Slot::To).replace_text("127.0.0.1");
    b.s.save_rule();
    settled(&mut b.s);
    let error = b.s.rules.form().map(|form| form.error.clone()).unwrap_or_default();
    assert!(error.contains("dns#2") && error.contains("address"), "{error}");
    assert_eq!(b.in_force(), expected);
    b.s.cancel_rule();

    // Changed from somewhere else meanwhile: nothing is set over it.
    let mut theirs = expected.clone();
    theirs["dns"].as_array_mut().unwrap().remove(0);
    assert_eq!(b.elsewhere(json!({"cmd": "rules", "op": "set", "rules": theirs}))["ok"], true);
    let sets = b.tap.sent("rules", "set").len();
    b.s.remove_rule(Kind::Dns, 0);
    settled(&mut b.s);
    assert_eq!(b.tap.sent("rules", "set").len(), sets, "nothing was set");
    assert!(b.s.rules.error.contains("changed from somewhere else"), "{}", b.s.rules.error);
    assert_eq!(b.s.rules.label(Kind::Dns), "DNS (1)");
    b.stop();
}
