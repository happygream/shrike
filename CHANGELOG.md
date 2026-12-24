# Changelog

## 1.5.1 - 2026-12-24

- Lock now locks the desktop session as well as hiding the window. The idle
  lock still hides the window only.

## 1.5.0 - 2026-12-24

- Sidebar shows where each listening port is reachable from: `local`, `all`,
  or the interface it is bound to. Local-only ports are dimmed.
- Lock: Ctrl+Shift+L hides the window until you return. It asks for the
  workspace passphrase on an encrypted workspace, or for a separate lock
  passphrase if one is set. Optional lock after a period with no input.
- Credentials are masked in session logs and in the command journal before
  they are written. An extra filter command can be set for session logs.
- The settings file is now readable only by its owner.
- Application icon.

## 1.4.1 - 2026-12-24

- Long values in the sidebar (kernel version, host name, process names) are
  cut with an ellipsis instead of running into their label.

## 1.4.0 - 2026-12-23

- Scope check: asks before running a command that names an address or host
  outside the workspace's scope list.
- Encrypted workspaces.
- Command journal lines are hash-chained and record local addresses.
  `shrike --verify-journal` checks the chain.
- Warning when a VPN interface that was up goes away.

## 1.3.0 - 2026-12-23

- Workspaces, each with its own notes, session logs and command journal.
- Command journal with start time, folder, exit code and duration.
- Time shown in the prompt.

## 1.2.1 - 2026-12-23

- Only web and mail links are opened, and a link whose text hides its
  destination asks first.
- Paste protection for multi-line text and hidden characters.

## 1.2.0 - 2026-12-23

- Split panes, scrollback search, clickable links, close warning, session
  logs, notes panel, preferences window, zsh support, Debian package.

## 1.1 - 2026-12-23

- Default-terminal switch, right-click menu, settings file, `-e` support.

## 1.0 - 2026-12-23

- First version: tabs and a system sidebar.
