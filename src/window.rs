//! The window: the widget app with the suite's help overlay over it. The
//! key table (`keymap.rs`) says what a key means; the app gets that
//! meaning with the key, and the overlay is drawn from the same table.
use crate::app::NirusecApp;
use crate::gui::canvas::Rect;
use crate::gui::shell::{App, Frame, KeyEv, Mouse, Redraw};
use crate::gui::theme::Theme;
use crate::gui::ui::Widgets;
use crate::keymap::{self, K};
use nirukit::keys::{sym, Help, Keymap};
use nirukit::text::Text;
use nirukit::x::Pointer;

pub struct Window {
    pub inner: Widgets<NirusecApp>,
    keymap: Keymap<K>,
    help: Help,
    size: (i32, i32),
    /// NIRU_UI_TRACE: the end-to-end test reads when the help opens.
    trace: bool,
}

impl Window {
    pub fn new(app: NirusecApp) -> Self {
        Window {
            inner: Widgets::new(app, "NIRUSEC"),
            keymap: keymap::table(),
            help: Help::default(),
            size: (0, 0),
            trace: std::env::var_os("NIRU_UI_TRACE").is_some(),
        }
    }

    fn help_changed(&self, was: bool) {
        if self.trace && was != self.help.open {
            eprintln!("help|{}", if self.help.open { "open" } else { "closed" });
        }
    }
}

impl App for Window {
    fn prepare(&mut self, text: &mut Text, theme: &Theme) {
        self.inner.prepare(text, theme);
    }

    fn paint(&mut self, f: &mut Frame) {
        self.inner.paint(f);
        // Last, over everything (it paints nothing while closed).
        let area = Rect::new(0, 0, self.size.0, self.size.1);
        self.help.paint(f, area, "NIRUSEC keys", &self.keymap);
    }

    fn dirty(&mut self, out: &mut Vec<Rect>) {
        self.inner.dirty(out);
    }

    fn resize(&mut self, w: i32, h: i32) {
        self.size = (w, h);
        self.inner.resize(w, h);
    }

    fn key(&mut self, k: &KeyEv) -> Redraw {
        // The overlay holds every key while it is open.
        let was = self.help.open;
        if self.help.key(k) {
            self.help_changed(was);
            return Redraw::Full;
        }
        let mut act = self.keymap.lookup(k);
        if act == Some(K::Help) {
            // In a text field '?' types; F1 always shows the keys.
            if k.sym == sym::F1 || !self.inner.st.typing() {
                self.help.show();
                self.help_changed(was);
                return Redraw::Full;
            }
            act = None;
        }
        self.inner.app.act = act;
        let r = self.inner.key(k);
        self.inner.app.act = None;
        r
    }

    fn mouse(&mut self, m: Mouse) -> Redraw {
        let was = self.help.open;
        if self.help.mouse(m) {
            self.help_changed(was);
            return match m {
                Mouse::Press { .. } => Redraw::Full,
                _ => Redraw::None,
            };
        }
        self.inner.mouse(m)
    }

    fn pointer(&self) -> Pointer {
        if self.help.open {
            Pointer::Arrow
        } else {
            self.inner.pointer()
        }
    }

    fn poll(&mut self) -> Redraw {
        self.inner.poll()
    }

    fn next_tick(&self) -> Option<std::time::Instant> {
        self.inner.next_tick()
    }

    fn tick(&mut self) -> Redraw {
        self.inner.tick()
    }

    fn visible(&mut self, v: bool) {
        self.inner.visible(v);
    }

    fn title(&self) -> &str {
        self.inner.title()
    }

    fn wants_quit(&self) -> bool {
        self.inner.wants_quit()
    }

    fn quit(&mut self) {
        self.inner.quit();
    }

    fn take_copy(&mut self) -> Option<String> {
        self.inner.take_copy()
    }

    fn take_paste(&mut self) -> bool {
        self.inner.take_paste()
    }

    fn pasted(&mut self, text: &str) -> Redraw {
        self.inner.pasted(text)
    }
}
