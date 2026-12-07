# Changelog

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
