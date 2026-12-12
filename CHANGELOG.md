# Changelog

## 0.5.0 (2026-12-12)

Nirufont via NIRUKIT 0.11.0; old fonts remain the fallback. The text is
drawn in Nirufont Mono (NIRUKIT's font pattern: Nirufont Mono,
JetBrainsMono Nerd Font, JetBrains Mono, DejaVu Sans Mono) when Nirufont
is installed; without it the app looks as before. A `font_path` the user
set still wins.

- Icons: the dismiss button, the allowed and blocked marks of the headline
  and the warning mark of a confirmation are Nirufont icons (close, check,
  cross, Solid status-warning), else the old marks.

## 0.4.0 (2026-12-07)

Needs NIRUKIT 0.6.0.

- **The suite's key standard.** `?` or `F1` shows every key of the window
  in a help overlay drawn from NIRUSEC's own key table (`src/keymap.rs`),
  so the help and the keys cannot drift apart. `Esc`, `F1`, `?`, `q` or a
  click outside closes it; it scrolls in a short window. In a text field
  `?` still types (`F1` always shows the help).
- Every key NIRUSEC had keeps working: `Ctrl+Q` and `Ctrl+W` quit (one
  window), `F5` and `Ctrl+R` refresh, `Ctrl+1` to `Ctrl+7` switch views,
  `Esc` closes a pop-up list, then a confirmation, then leaves a text
  field. `Esc` never quits NIRUSEC (it is a normal window, not a pop-up).
  NIRUSEC has no search, so `/` and `Ctrl+F` stay free.
- The modifier variants the old key checks happened to accept keep
  working as hidden aliases: `Ctrl+Alt+Q`, `Ctrl+Alt+W`, `Ctrl+Alt+R`,
  `Ctrl+Alt+1` to `Ctrl+Alt+7`, `Shift+Esc`, `Shift+F5`, `Ctrl+Shift+R`
  and `Ctrl+Alt+Shift+R`. `Ctrl+Q` and `Ctrl+R` now also work with Caps
  Lock on. Only Super combinations (`Ctrl+Super+Q` and the like) no longer
  reach NIRUSEC: Super is never an in-app key in the suite, since the
  window manager owns it. This loss is intended.
- Errors when a background job cannot start read the suite's way: "Could
  not start the status check: ...".
- HiDPI: the widget layer of NIRUKIT 0.6.0 does not scale its fonts and
  controls yet, so NIRUSEC keeps its sizes (scaling only the app's own
  margins would look broken). It follows when the widget layer scales.
- Tests: the Xvfb end-to-end test checks that `?` types in a text field,
  that `?` and `F1` open the help and `Esc` and `F1` close it; the
  screenshot script takes the help overlay at two widths (`SHOOT_KEY`).

## 0.3.4 (2026-12-07)

- Ports: an address bound to an interface is read correctly. An IPv6
  address with an interface (`[fd7a:...]%tailscale0`) no longer shows a
  stray `]`, and an address bound to `tailscale0` (such as
  `100.67.212.107%tailscale0`) is shown as Tailscale instead of LAN.
  Addresses in 100.64.0.0/10 and fd7a:115c:a1e0::/48 count as Tailscale
  even when Tailscale is down, and sockets bound to `lo` as localhost.
- SSH sessions from a Tailscale IPv6 peer with an interface are counted as
  Tailscale instead of internet.

## 0.3.3 (2026-12-06)

- The window toolkit and its widgets come from NIRUKIT 0.3.0, the crate
  shared by the NIRUX GUI apps, instead of a copy of their own. The window
  looks the same (golden images of every view in three themes); copy and
  paste work as before.
- The frame is painted tile by tile into shared memory instead of through
  a framebuffer of the whole window.

## 0.3.2 (2026-11-22)

- The installer puts the privileged helper in place first and stops before
  changing anything when root is not available, so the window and the
  helper are never on different versions. A current helper needs no sudo.

## 0.3.1 (2026-11-22)

- The installer no longer asks for sudo when UFW and pkexec are already
  installed, so the nightly NIRUX update can update NIRUSEC.

## 0.3.0 (2026-11-22)

- The window is drawn with x11rb and a small software canvas (the NIRUFM
  toolkit) instead of egui and OpenGL: first frame in about 15 ms instead of
  about 100 ms, 8 MB of memory instead of about 115 MB, no CPU while idle.
- The release binary is static (musl); no OpenGL, xkbcommon or other GUI
  libraries are needed. The installer only provisions UFW and PolicyKit.
- Every view, confirmation, PolicyKit flow and narrow layout is kept. New
  keys: Tab/Shift+Tab focus, Enter/Space press, Ctrl+1 to Ctrl+7 views,
  F5 or Ctrl+R refresh, Page Up/Down and Home/End scroll, Ctrl+V paste,
  Ctrl+Q close. The command output of a privileged action has a Copy button.
- The theme follows `_NIRUWM_THEME` on the root window and reloads through
  inotify instead of polling the configuration every 2 seconds.
- `tests/xvfb.sh`: end-to-end test (first frame, memory, idle CPU, profile
  change with Keep, rule editor, confirmation dialog) with the fixture helper.
