//! How the rules are drawn: the bar under the Traffic screen, the panel of one list, and
//! the editor of one rule. Nothing here decides anything: every handler calls what
//! `rules_ui` offers, and the view is drawn again from what the proxy then answers.

use std::rc::Rc;

use rune::{Color, Cursor, El, FileDialogOptions, FileDialogResult, Icon, TextEdit, Tx, col, el, icon, row, text, text_input};
use serde_json::Value;
use geist_core::rules::rewrite::Takes;

use crate::compose::view::{chip, mini, primary, small, title};
use crate::rules_ui::{Kind, NO_PROXY, Panel, RuleForm, Slot, StepForm, Switch, WHERES, describe, word};
use crate::theme::{self, Ui, font, mono, scroll, tool_button};
use crate::window::WinState;

static TICK: Icon = Icon {
    name: "geist-rule-tick",
    view: 12.0,
    body: r#"<path d="M2.6 6.3l2.3 2.3 4.5-5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// The mark of an exchange that is held: two upright bars.
pub fn pause_mark(ui: &Ui) -> El {
    let bar = || el().w(2.5).h(9.0).radius(1.0).fill(ui.accent_amber);
    row().gap(2.0).center_y().child(bar()).child(bar())
}

/// The mark of an exchange a rule touched: a small lozenge in the rules' colour.
pub fn rule_mark(ui: &Ui) -> El {
    el().size(6.0, 6.0).radius(1.5).fill(ui.accent_purple)
}

/// A box that is ticked or not, with what it switches said to whoever asks.
fn tick(ui: &Ui, on: bool, label: &str) -> El {
    let mut b = el().size(16.0, 16.0).center().radius(4.0)
        .fill(if on { ui.accent_blue } else { Color::TRANSPARENT })
        .border(1.5, if on { ui.accent_blue } else { ui.border_subtle })
        .cursor(Cursor::Pointer).role("checkbox").checked(on).label(label).help(label);
    if on {
        b = b.child(icon(&TICK, 12.0).color(Color::WHITE));
    }
    b
}

/// A tick with its words beside it; a press on either switches it.
fn ticked(ui: &Ui, on: bool, words: &str) -> El {
    row().gap(8.0).center_y().cursor(Cursor::Pointer)
        .child(tick(ui, on, words))
        .child(text(words).font(font(400.0, 12.5, 18.0)).color(ui.text_primary))
}

/// One list of the bar: its name and how many of its rules are switched on.
fn bar_list(s: &WinState, ui: &Ui, kind: Kind) -> El {
    let open = s.rules.panel.as_ref().is_some_and(|panel| panel.kind == kind);
    let on = s.rules.count(kind).is_some_and(|(on, _)| on > 0);
    el().key(format!("rules-bar-{}", kind.list())).h(22.0).px(8.0).center().radius(4.0)
        .fill(if open { ui.accent_blue.alpha(0.22) } else { Color::TRANSPARENT })
        .hover(theme::ink().alpha(0.06)).cursor(Cursor::Pointer).role("button").label(kind.title()).help(kind.says())
        .on_press(move |s: &mut WinState| s.open_rules(kind))
        .child(text(s.rules.label(kind)).font(font(if on { 500.0 } else { 400.0 }, 11.5, 14.0)).color(if on { theme::ink() } else { ui.text_muted }))
}

/// One of the bar's two switches: its name and a light that is on or off.
fn bar_switch(s: &WinState, ui: &Ui, switch: Switch) -> El {
    let on = s.rules.switched(switch);
    let live = on.is_some() && !s.rules.busy;
    let light = el().size(9.0, 9.0).radius(4.5)
        .fill(if on == Some(true) { ui.accent_green } else { Color::TRANSPARENT })
        .border(1.5, if on == Some(true) { ui.accent_green } else { ui.text_muted });
    let mut item = row().key(format!("rules-bar-{}", switch.name())).h(22.0).px(8.0).gap(6.0).center_y().radius(4.0)
        .role("switch").checked(on == Some(true)).label(switch.title())
        .help(format!("{}. {}", switch.says(), if on == Some(true) { "On: press to switch it off" } else { "Off: press to switch it on" }))
        .child(text(switch.title()).font(font(if on == Some(true) { 500.0 } else { 400.0 }, 11.5, 14.0)).color(if on == Some(true) { theme::ink() } else { ui.text_muted }))
        .child(light);
    if live {
        item = item.hover(theme::ink().alpha(0.06)).cursor(Cursor::Pointer).on_press(move |s: &mut WinState| s.switch_rules(switch));
    } else {
        item = item.opacity(0.6).disabled(true);
    }
    item
}

/// The bar under the Traffic screen: the lists of rules with how many are switched on, the
/// two switches, and what is held.
pub fn bar(s: &WinState, ui: &Rc<Ui>) -> El {
    let mut bar = row().key("rules-bar").w_full().h(30.0).px(12.0).gap(2.0).center_y()
        .fill(ui.bg_secondary).border_sides([1.0, 0.0, 0.0, 0.0], ui.border)
        .transition(rune::Transition::none())
        .child(text("Rules").font(font(500.0, 11.5, 14.0)).color(ui.text_muted).mr(6.0));
    for kind in Kind::ALL {
        bar = bar.child(bar_list(s, ui, kind));
    }
    bar = bar.child(el().w(1.0).h(14.0).mx(8.0).fill(ui.border_subtle));
    for switch in Switch::ALL {
        bar = bar.child(bar_switch(s, ui, switch));
    }
    bar = bar.child(el().grow(1.0));
    let held = s.held_count();
    if held > 0 {
        bar = bar.child(row().key("rules-bar-held").h(22.0).px(9.0).gap(7.0).center_y().radius(4.0)
            .fill(ui.accent_amber.alpha(0.14)).border(1.0, ui.accent_amber.alpha(0.6))
            .hover(theme::ink().alpha(0.06)).cursor(Cursor::Pointer).role("button").label("Show what is held")
            .help("Exchanges a breakpoint holds. Press to go to the next one")
            .on_press(|s: &mut WinState| s.show_next_held())
            .child(pause_mark(ui))
            .child(text(format!("{held} held")).font(font(500.0, 11.5, 14.0)).color(theme::ink())));
    } else if s.proxy().is_none() {
        bar = bar.child(text("no proxy is running: the rules are not known").font(font(400.0, 11.5, 14.0)).color(ui.text_muted));
    } else if !s.held.error.is_empty() {
        // A hold that could not be let go and has no pane to say it in.
        bar = bar.child(text(s.held.error.clone()).key("rules-bar-said").font(font(400.0, 11.5, 14.0)).color(ui.accent_red).truncate().shrink().min_w(0.0).help(s.held.error.clone()));
    }
    bar
}

// ── The panel ───────────────────────────────────────────────────────────────────────────────

/// A text field of the rule that is open.
fn field(ui: &Ui, edit: &TextEdit, slot: Slot, hint: &str) -> El {
    text_input(edit, mono(12.0)).single_line().key(format!("rule-{slot:?}"))
        .cursor(Cursor::Text).color(theme::ink())
        .placeholder(hint, ui.text_muted.alpha(0.55)).label(hint)
        .grow(1.0).min_w(0.0).h(18.0)
        .on_edit(move |s: &mut WinState| s.rules.edit(slot))
        .on_input_change(move |s: &mut WinState, _: &mut Tx| {
            if let Some(form) = s.rules.form_mut() {
                form.typed(slot);
            }
        })
        .on_submit(|s: &mut WinState, _: &mut Tx| s.save_rule())
}

/// The box a field stands in, under its name.
fn named(ui: &Ui, name: &str, inner: El) -> El {
    col().gap(4.0).min_w(0.0)
        .child(title(ui, name))
        .child(row().w_full().h(28.0).px(9.0).center_y().radius(5.0).fill(ui.bg_primary).border(1.0, ui.border_subtle).hover_border(ui.accent_blue).child(inner))
}

/// One line of a list of rules: on or off, what it is, and what can be done with it.
fn rule_line(ui: &Ui, kind: Kind, at: usize, rule: &Value, count: usize, busy: bool) -> El {
    let on = rule["on"].as_bool().unwrap_or(true);
    let said = describe(kind, rule);
    let quiet = |b: El| if busy { b.opacity(0.4).disabled(true) } else { b };
    row().key(format!("rule-{}-{at}", kind.list())).w_full().h(34.0).pl(6.0).pr(4.0).gap(10.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .child(quiet(tick(ui, on, if on { "Switched on. Press to switch it off" } else { "Switched off. Press to switch it on" }).on_press(move |s: &mut WinState| s.toggle_rule(kind, at))))
        .child(text(format!("{at}")).font(mono(11.0)).color(ui.text_muted))
        .child(text(said.clone()).font(mono(12.0)).color(if on { ui.text_primary } else { ui.text_muted }).truncate().grow(1.0).min_w(0.0).help(said))
        .child(row().gap(2.0).center_y()
            .child(quiet(mini(ui, "↑", "Move up: it is asked earlier").opacity(if at == 0 { 0.3 } else { 1.0 }).on_press(move |s: &mut WinState| s.move_rule(kind, at, -1))))
            .child(quiet(mini(ui, "↓", "Move down: it is asked later").opacity(if at + 1 == count { 0.3 } else { 1.0 }).on_press(move |s: &mut WinState| s.move_rule(kind, at, 1))))
            .child(quiet(tool_button(ui, "Edit", false).h(22.0).on_press(move |s: &mut WinState| s.edit_rule(at))))
            .child(quiet(tool_button(ui, "Duplicate", false).h(22.0).on_press(move |s: &mut WinState| s.duplicate_rule(kind, at))))
            .child(quiet(mini(ui, "×", "Remove this rule").on_press(move |s: &mut WinState| s.remove_rule(kind, at)))))
}

/// The rules of one list, as the proxy reports them.
fn list(s: &WinState, ui: &Rc<Ui>, kind: Kind) -> El {
    let rules = s.rules.list(kind);
    let mut all = col().w_full().gap(12.0);
    let body = if s.rules.known.is_none() {
        el().w_full().h(80.0).center().child(small(ui, "Asking the proxy for its rules…"))
    } else if rules.is_empty() {
        el().w_full().h(80.0).center().child(small(ui, format!("No {} rule yet.", kind.title())))
    } else {
        let mut lines = col().key(format!("rules-list-{}", kind.list())).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0));
        for (at, rule) in rules.iter().enumerate() {
            lines = lines.child(rule_line(ui, kind, at, rule, rules.len(), s.rules.busy));
        }
        el().w_full().h((rules.len() as f32 * 34.0).min(340.0)).border_sides([1.0, 0.0, 0.0, 0.0], ui.border).child(scroll(ui, lines))
    };
    all = all.child(body);
    if !s.rules.error.is_empty() {
        all = all.child(text(s.rules.error.clone()).key("rules-error").font(font(500.0, 12.0, 17.0)).color(ui.accent_red).wrap().selectable(true));
    }
    let mut add = tool_button(ui, "Add rule", false).key("rules-add").h(30.0);
    add = if s.rules.known.is_some() { add.on_press(|s: &mut WinState| s.add_rule()) } else { add.opacity(0.4).disabled(true) };
    all.child(row().w_full().gap(8.0).center_y().pt(2.0)
        .child(add)
        .child(small(ui, if s.rules.busy { "Setting…" } else { "As the proxy has them. Every change is set there at once." }).grow(1.0).min_w(0.0))
        .child(tool_button(ui, "Done", false).key("rules-done").h(30.0).on_press(|s: &mut WinState| s.close_rules())))
}

/// The pattern of the rule that is open: one line, and under it the same as fields.
fn pattern(ui: &Ui, form: &RuleForm) -> El {
    let m = &form.m;
    let scheme = |label: &str, scheme: Option<&'static str>| {
        chip(ui, label, m.scheme == scheme).h(28.0).on_press(move |s: &mut WinState| {
            if let Some(form) = s.rules.form_mut() {
                form.m.set_scheme(scheme);
                form.error.clear();
            }
        })
    };
    let mut all = col().w_full().gap(8.0)
        .child(named(ui, "Pattern", field(ui, &m.pattern, Slot::Pattern, "*.example.com/api/*   (empty: every request)").autofocus()).w_full());
    if !m.error.is_empty() {
        all = all.child(text(m.error.clone()).font(font(400.0, 11.5, 16.0)).color(ui.accent_red).wrap());
    }
    all.child(row().w_full().gap(8.0).items_end()
            .child(col().gap(4.0).child(title(ui, "Scheme")).child(row().gap(4.0).child(scheme("any", None)).child(scheme("http", Some("http"))).child(scheme("https", Some("https")))))
            .child(named(ui, "Host", field(ui, &m.host, Slot::Host, "any")).grow(1.0))
            .child(named(ui, "Port", field(ui, &m.port, Slot::Port, "any")).w(84.0)))
        .child(row().w_full().gap(8.0).items_end()
            .child(named(ui, "Path", field(ui, &m.path, Slot::Path, "any")).grow(1.0))
            .child(named(ui, "Query", field(ui, &m.query, Slot::Query, "any")).w(190.0))
            .child(named(ui, "Method", field(ui, &m.method, Slot::Method, "any")).w(110.0)))
        .child(small(ui, "* stands for any run of characters, ? for exactly one. The line and the fields say the same: type into either.").wrap())
}

/// One step of a rewrite rule: three choices, and the texts a step of that kind has.
fn step(ui: &Ui, at: usize, step: &StepForm, count: usize) -> El {
    let with = |change: fn(&mut StepForm, usize)| {
        move |s: &mut WinState, choice: usize| {
            if let Some(form) = s.rules.form_mut() {
                if let Some(step) = form.steps.get_mut(at) {
                    change(step, choice);
                }
                form.error.clear();
            }
        }
    };
    let mut choices = row().gap(4.0).center_y().flex_wrap().grow(1.0).min_w(0.0);
    for (n, where_) in WHERES.into_iter().enumerate() {
        let set = with(|step, n| step.set_where(WHERES[n]));
        choices = choices.child(chip(ui, &word(where_), step.where_ == where_).on_press(move |s: &mut WinState| set(s, n)));
    }
    choices = choices.child(el().w(1.0).h(14.0).mx(4.0).fill(ui.border_subtle));
    // Only what a step can be: what the core would refuse is not offered.
    for what in StepForm::whats(step.where_) {
        let n = crate::rules_ui::WHATS.iter().position(|have| *have == what).unwrap_or(0);
        let set = with(|step, n| step.set_what(crate::rules_ui::WHATS[n]));
        choices = choices.child(chip(ui, &word(what), step.what == what).on_press(move |s: &mut WinState| set(s, n)));
    }
    choices = choices.child(el().w(1.0).h(14.0).mx(4.0).fill(ui.border_subtle));
    for op in StepForm::ops(step.where_, step.what) {
        let n = crate::rules_ui::OPS.iter().position(|have| *have == op).unwrap_or(0);
        let set = with(|step, n| step.set_op(crate::rules_ui::OPS[n]));
        choices = choices.child(chip(ui, &word(op), step.op == op).on_press(move |s: &mut WinState| set(s, n)));
    }
    let head = row().w_full().gap(8.0).center_y()
        .child(text(format!("{}.", at + 1)).font(mono(11.5)).color(ui.text_muted).w(18.0))
        .child(choices)
        .child(row().gap(2.0)
            .child(mini(ui, "↑", "Move up: it runs earlier").opacity(if at == 0 { 0.3 } else { 1.0 }).on_press(move |s: &mut WinState| {
                if let Some(form) = s.rules.form_mut() {
                    form.move_step(at, -1);
                }
            }))
            .child(mini(ui, "↓", "Move down: it runs later").opacity(if at + 1 == count { 0.3 } else { 1.0 }).on_press(move |s: &mut WinState| {
                if let Some(form) = s.rules.form_mut() {
                    form.move_step(at, 1);
                }
            }))
            .child(mini(ui, "×", "Remove this step").on_press(move |s: &mut WinState| {
                if let Some(form) = s.rules.form_mut() {
                    form.remove_step(at);
                }
            })));
    let shape = step.shape();
    let label = |name: &str, takes: Takes| if takes == Takes::May { format!("{name} (optional)") } else { name.to_string() };
    let mut texts = row().w_full().gap(8.0).items_end().pl(26.0);
    if shape.name != Takes::No {
        texts = texts.child(named(ui, &label("Name", shape.name), field(ui, &step.name, Slot::StepName(at), if shape.name == Takes::May { "every one" } else { "X-Name" })).w(170.0));
    }
    if shape.find != Takes::No {
        let regex = step.regex;
        texts = texts.child(named(ui, &label("Find", shape.find), field(ui, &step.find, Slot::StepFind(at), if regex { "a regular expression" } else { "text" })).grow(1.0))
            .child(chip(ui, ".*", regex).h(28.0).help("Find is a regular expression, and Value may name its groups ($1)").on_press(move |s: &mut WinState| {
                if let Some(step) = s.rules.form_mut().and_then(|form| form.steps.get_mut(at)) {
                    step.regex = !step.regex;
                }
            }));
    }
    if shape.value != Takes::No {
        texts = texts.child(named(ui, &label("Value", shape.value), field(ui, &step.value, Slot::StepValue(at), "")).grow(1.0));
    }
    let mut card = col().key(format!("rule-step-{at}")).w_full().px(10.0).py(9.0).gap(8.0).radius(6.0).fill(ui.bg_tertiary.alpha(0.5)).border(1.0, ui.border).child(head);
    if shape.name != Takes::No || shape.find != Takes::No || shape.value != Takes::No {
        card = card.child(texts);
    }
    card
}

/// What a rule of the open kind does with what it matches.
fn action(ui: &Rc<Ui>, form: &RuleForm) -> El {
    let change = |change: fn(&mut RuleForm)| {
        move |s: &mut WinState| {
            if let Some(form) = s.rules.form_mut() {
                change(form);
                form.error.clear();
            }
        }
    };
    match form.kind {
        Kind::Block => col().w_full().gap(6.0)
            .child(title(ui, "A request that matches"))
            .child(row().gap(4.0)
                .child(chip(ui, "is answered 403", !form.drop).h(28.0).on_press(change(|form| form.drop = false)))
                .child(chip(ui, "has its connection closed", form.drop).h(28.0).on_press(change(|form| form.drop = true)))),
        Kind::MapLocal => {
            let picked = |s: &mut WinState, picked: FileDialogResult, _: &mut Tx| match (picked, s.rules.form_mut()) {
                (Ok(Some(path)), Some(form)) => {
                    form.path.replace_text(path.to_string_lossy().into_owned());
                    form.error.clear();
                }
                (Err(e), Some(form)) => form.error = format!("the dialog could not be shown: {e}"),
                _ => {}
            };
            col().w_full().gap(8.0)
                .child(row().w_full().gap(8.0).items_end()
                    .child(named(ui, "File or folder", field(ui, &form.path, Slot::LocalPath, "/absolute/path/to/a/file-or-folder")).grow(1.0))
                    .child(tool_button(ui, "File…", false).key("rule-pick-file").h(28.0).on_press_tx(move |_: &mut WinState, tx: &mut Tx| {
                        tx.open_file(FileDialogOptions { title: "The file to answer with".into(), ..FileDialogOptions::default() }, picked);
                    }))
                    .child(tool_button(ui, "Folder…", false).key("rule-pick-folder").h(28.0).on_press_tx(move |_: &mut WinState, tx: &mut Tx| {
                        tx.open_folder(FileDialogOptions { title: "The folder to answer from".into(), ..FileDialogOptions::default() }, picked);
                    })))
                .child(row().w_full().gap(8.0).items_end()
                    .child(named(ui, "Status", field(ui, &form.status, Slot::Status, "200")).w(84.0))
                    .child(named(ui, "Content type", field(ui, &form.content_type, Slot::ContentType, "by the file's extension")).grow(1.0)))
                .child(small(ui, "A file answers every request the rule matches. Under a folder, the rest of the request's path after the pattern's fixed beginning is looked up; what would leave the folder is refused.").wrap())
        }
        Kind::MapRemote => col().w_full().gap(8.0)
            .child(named(ui, "Goes to", field(ui, &form.to, Slot::To, "https://host[:port][/prefix]")).w_full())
            .child(ticked(ui, form.keep_host, "Keep the Host header as the client sent it").key("rule-keep-host").on_press(change(|form| form.keep_host = !form.keep_host))),
        Kind::Rewrite => {
            // The steps scroll in a box of their own: a rule with many of them still has
            // its pattern above and its buttons below in sight.
            let mut steps = col().key("rule-steps").pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).gap(8.0).pr(8.0);
            for (at, one) in form.steps.iter().enumerate() {
                steps = steps.child(step(ui, at, one, form.steps.len()));
            }
            let count = form.steps.len() as f32;
            col().w_full().gap(8.0)
                .child(title(ui, "Steps, in the order they run"))
                .child(el().w_full().h((count * 104.0 + (count - 1.0).max(0.0) * 8.0).clamp(0.0, 328.0)).child(scroll(ui, steps)))
                .child(row().child(tool_button(ui, "Add step", false).key("rule-add-step").on_press(change(RuleForm::add_step))))
        }
        Kind::Breakpoints => col().w_full().gap(8.0)
            .child(title(ui, "An exchange that matches is held"))
            .child(ticked(ui, form.request, "at the request: before it leaves for the site").key("rule-at-request").on_press(change(|form| form.request = !form.request)))
            .child(ticked(ui, form.response, "at the response: before it is delivered to the client").key("rule-at-response").on_press(change(|form| form.response = !form.response))),
    }
}

/// The rule that is open: its pattern, what it does, and whether it is switched on.
fn editor(ui: &Rc<Ui>, form: &RuleForm) -> El {
    let heading = match &form.editing {
        Some((at, _)) => format!("{}#{at}", form.kind.list()),
        None => "A new rule".to_string(),
    };
    let mut all = col().w_full().gap(14.0)
        .child(text(heading).font(mono(12.0)).color(ui.text_muted))
        .child(pattern(ui, form))
        .child(el().w_full().h(1.0).fill(ui.border))
        .child(action(ui, form))
        .child(ticked(ui, form.on, "Switched on").key("rule-on").on_press(|s: &mut WinState| {
            if let Some(form) = s.rules.form_mut() {
                form.on = !form.on;
            }
        }));
    if !form.error.is_empty() {
        all = all.child(text(form.error.clone()).key("rule-error").font(font(500.0, 12.0, 17.0)).color(ui.accent_red).wrap().selectable(true));
    }
    let save = primary(ui, if form.saving { "Saving…" } else { "Save" }, "⌘↵").key("rule-save").opacity(if form.saving { 0.6 } else { 1.0 })
        .help("Set the rule in the proxy").on_press(|s: &mut WinState| s.save_rule());
    all.child(row().w_full().gap(8.0).center_y().pt(2.0)
        .child(small(ui, "Nothing is set until you save. The proxy checks the rule and says what is wrong with it.").wrap().grow(1.0).min_w(0.0))
        .child(tool_button(ui, "Cancel", false).key("rule-cancel").h(30.0).on_press(|s: &mut WinState| s.cancel_rule()))
        .child(save))
}

/// The panel of one list of rules, over the dimmed window.
pub fn panel(s: &WinState, ui: &Rc<Ui>, panel: &Panel) -> El {
    let kind = panel.kind;
    let mut body = col().w_full().gap(14.0)
        .child(col().w_full().gap(6.0)
            .child(text(kind.title()).font(font(600.0, 15.0, 22.0)).color(theme::ink()))
            .child(text(kind.says()).font(font(400.0, 12.5, 19.0)).color(ui.text_muted).wrap()));
    body = if s.proxy().is_none() {
        // A session that is only read: nothing to show of rules, and nothing to set.
        body.child(el().w_full().py(18.0).center().child(text(NO_PROXY).key("rules-no-proxy").font(font(400.0, 13.0, 19.0)).color(ui.text_primary).wrap().align(rune::Align::Center)))
            .child(row().w_full().justify_end().child(tool_button(ui, "Done", false).key("rules-done").h(30.0).on_press(|s: &mut WinState| s.close_rules())))
    } else {
        match &panel.form {
            // Keyed by what is open: a rule and the list are two pages.
            Some(form) => body.child(theme::swapped(format!("rules-editor-{}", kind.list()), editor(ui, form))),
            None => body.child(theme::swapped(format!("rules-list-page-{}", kind.list()), list(s, ui, kind))),
        }
    };
    let sheet = col().key("rules-dialog").w(820.0).padding(22.0).radius(8.0)
        .fill(ui.bg_secondary).border(1.0, ui.border_subtle).hit()
        .shadow(12.0, 40.0, Color::BLACK.alpha(0.5))
        .role("dialog").label(kind.title())
        .modal(true, |s: &mut WinState| s.close_rules())
        .child(body);
    el().key("rules-backdrop").pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).center()
        .fill(Color::BLACK.alpha(0.55)).no_window_drag()
        .child(sheet)
}
