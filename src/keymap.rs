//! NIRUSEC's keys: one table for what a key does and for the help overlay
//! (`?`, `F1`), so the two cannot drift apart. The suite's standard keys
//! come first; the keys NIRUSEC had before keep working (`Ctrl+W` still
//! quits, as in every single-window app, and `Ctrl+Shift+R` still
//! refreshes, hidden from the help).
//!
//! The widget keys (`Tab`, `Enter`, the arrows, `Ctrl+V` in a text field)
//! are handled by the widget layer; they are listed here for the help.
use nirukit::keys::{Keymap, Standard};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum K {
    Help,
    /// `Esc`: close a pop-up list, then the confirmation, then leave a text
    /// field. NIRUSEC is a normal window, so `Esc` never quits it.
    Close,
    Quit,
    Refresh,
    /// `Ctrl+1` … `Ctrl+7`: the view with this index (0 based).
    View(u8),
    // The widget layer's keys (shown in the help, handled there).
    Focus,
    Press,
    Scroll,
    Page,
    Paste,
}

/// The view keys and the line of help for each, in the order of `VIEWS`.
const VIEW_KEYS: [(&str, &str); 7] = [
    ("Ctrl+1, ~Ctrl+Alt+1", "Overview"),
    ("Ctrl+2, ~Ctrl+Alt+2", "Firewall"),
    ("Ctrl+3, ~Ctrl+Alt+3", "Ports"),
    ("Ctrl+4, ~Ctrl+Alt+4", "Logs"),
    ("Ctrl+5, ~Ctrl+Alt+5", "Updates"),
    ("Ctrl+6, ~Ctrl+Alt+6", "Firmware"),
    ("Ctrl+7, ~Ctrl+Alt+7", "Docker"),
];

pub fn table() -> Keymap<K> {
    let mut map = Keymap::new()
        .standard(Standard {
            help: K::Help,
            close: K::Close,
            quit: Some(K::Quit),
            close_window: None,
            find: None,
        })
        // The old checks ignored Alt (and Shift for Esc, F5 and Ctrl+R):
        // those variants stay, hidden.
        .bind("~Ctrl+Alt+Q, ~Ctrl+Alt+W", K::Quit, "")
        .bind("~Shift+Esc", K::Close, "")
        .bind(
            "F5, Ctrl+R, ~Shift+F5, ~Ctrl+Shift+R, ~Ctrl+Alt+R, ~Ctrl+Alt+Shift+R",
            K::Refresh,
            "Refresh",
        )
        .section("Views");
    for (i, (keys, help)) in VIEW_KEYS.into_iter().enumerate() {
        map = map.bind(keys, K::View(i as u8), help);
    }
    map.section("Moving around")
        .bind(
            "Tab, Shift+Tab",
            K::Focus,
            "Move between buttons, fields and lists",
        )
        .bind(
            "Enter, Space",
            K::Press,
            "Press the focused button, open the focused list",
        )
        .bind(
            "Up, Down",
            K::Scroll,
            "Change the focused list; otherwise scroll",
        )
        .bind("PgUp, PgDn, Home, End", K::Page, "Scroll the view")
        .bind("Ctrl+V", K::Paste, "Paste into a text field")
}

#[cfg(test)]
mod tests {
    use super::*;
    use nirukit::keys::sym;
    use nirukit::shell::KeyEv;

    fn ev(sym: u32, ch: Option<char>, ctrl: bool, shift: bool) -> KeyEv {
        KeyEv {
            sym,
            ctrl,
            shift,
            alt: false,
            logo: false,
            base: ch.map(|c| c.to_ascii_lowercase() as u32).unwrap_or(sym),
            ch,
        }
    }

    #[test]
    fn the_table_has_no_problems() {
        assert!(table().problems().is_empty(), "{:?}", table().problems());
    }

    #[test]
    fn the_keys_nirusec_had_still_work() {
        let m = table();
        let ch = |c: char, ctrl, shift| ev(c as u32, Some(c), ctrl, shift);
        assert_eq!(m.lookup(&ch('q', true, false)), Some(K::Quit));
        assert_eq!(m.lookup(&ch('w', true, false)), Some(K::Quit));
        assert_eq!(
            m.lookup(&ev(sym::f(5), None, false, false)),
            Some(K::Refresh)
        );
        assert_eq!(m.lookup(&ch('r', true, false)), Some(K::Refresh));
        assert_eq!(
            m.lookup(&ev('R' as u32, Some('R'), true, true)),
            Some(K::Refresh)
        );
        assert_eq!(
            m.lookup(&ev(sym::ESCAPE, None, false, false)),
            Some(K::Close)
        );
        assert_eq!(
            m.lookup(&ev(sym::ESCAPE, None, false, true)),
            Some(K::Close)
        );
        assert_eq!(
            m.lookup(&ev(sym::f(5), None, false, true)),
            Some(K::Refresh)
        );
        for (i, d) in ('1'..='7').enumerate() {
            assert_eq!(m.lookup(&ch(d, true, false)), Some(K::View(i as u8)));
        }
        assert_eq!(m.lookup(&ch('8', true, false)), None);
    }

    #[test]
    fn the_old_modifier_variants_still_work() {
        let m = table();
        let alt = |c: char, shift: bool| KeyEv {
            sym: c as u32,
            ctrl: true,
            shift,
            alt: true,
            logo: false,
            base: c.to_ascii_lowercase() as u32,
            ch: Some(c),
        };
        assert_eq!(m.lookup(&alt('q', false)), Some(K::Quit));
        assert_eq!(m.lookup(&alt('w', false)), Some(K::Quit));
        assert_eq!(m.lookup(&alt('r', false)), Some(K::Refresh));
        assert_eq!(m.lookup(&alt('R', true)), Some(K::Refresh));
        for (i, d) in ('1'..='7').enumerate() {
            assert_eq!(m.lookup(&alt(d, false)), Some(K::View(i as u8)));
        }
        // A layout that types the digit with Shift (AZERTY): Ctrl+Shift+1.
        assert_eq!(
            m.lookup(&ev('1' as u32, Some('1'), true, true)),
            Some(K::View(0))
        );
        // The aliases stay out of the help.
        let help = table().help();
        assert!(help
            .iter()
            .all(|s| s.rows.iter().all(|r| !r.0.contains("Alt"))));
    }

    #[test]
    fn help_is_on_question_mark_and_f1_and_nothing_finds() {
        let m = table();
        assert_eq!(
            m.lookup(&ev('?' as u32, Some('?'), false, true)),
            Some(K::Help)
        );
        assert_eq!(m.lookup(&ev(sym::F1, None, false, false)), Some(K::Help));
        // No search in NIRUSEC: '/' and Ctrl+F are not taken.
        assert_eq!(m.lookup(&ev('/' as u32, Some('/'), false, false)), None);
        assert_eq!(m.lookup(&ev('f' as u32, Some('f'), true, false)), None);
    }

    #[test]
    fn the_help_lists_every_view() {
        let help = table().help();
        let views = help.iter().find(|s| s.name == "Views").unwrap();
        assert_eq!(views.rows.len(), 7);
        assert_eq!(views.rows[0], ("Ctrl+1".to_string(), "Overview"));
        let general = &help[0];
        assert_eq!(general.rows[0].0, "?, F1");
        // The hidden alias is not shown.
        assert!(general.rows.iter().any(|r| r.0 == "F5, Ctrl+R"));
    }
}
