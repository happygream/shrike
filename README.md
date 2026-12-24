![shrike](docs/header.svg)

A terminal emulator for Linux desktops with a live system sidebar, built for
people who spend the day in a shell on a pentest or admin box. Developed on
Parrot OS; it should run on any Debian-based desktop.

![The shrike window with a sidebar, two panes and the notes panel](docs/preview.svg)

## What it does

- Tabs and split panes
- Sidebar with CPU, memory, network rate, interface addresses and listening
  ports with the process that owns each one. Click an address to copy it.
  VPN interfaces (tun, tap, wg, tailscale) are highlighted, and so is a port
  for 30 seconds after it starts listening. Each port shows where it can be
  reached from: `local`, `all`, or the interface it is bound to.
- Lock: Ctrl+Shift+L hides the window, with an optional passphrase and an
  optional lock when idle
- Credentials are masked in logs and in the journal before they are written
- Search in scrollback
- Ctrl+click to open links. Only web and mail links are opened, and a link
  whose text hides its real destination asks first and shows the host.
- Paste protection: asks before pasting text with line breaks, and strips
  hidden control and direction-override characters
- Workspaces: one per engagement, each with its own notes, session logs,
  command journal, scope and starting folder, optionally encrypted
- Scope check: asks before running a command that names an address or host
  outside the engagement's scope
- VPN alert: warns when a VPN interface that was up goes away
- Session logs: each pane you type in is saved as plain text
- Command journal: every command with the time it started, the folder it ran
  in, your local addresses, its exit code and how long it took. Lines are
  hash-chained so later edits show up.
- Notes panel, saved with the workspace
- Asks before closing a pane that still has a program running
- Works as the desktop's default terminal

## Install

Download the `.deb` from the Releases page, then:

    sudo apt install ./shrike_1.5.1_all.deb

`apt` pulls in what it needs (Python 3, GTK 3 and VTE bindings, and
`python3-cryptography` for encrypted workspaces). Start it from
the applications menu or by running `shrike`. Remove it with
`sudo apt remove shrike`.

## Default terminal

Right-click in the terminal and choose "Use as default terminal", or run:

    shrike --set-default
    shrike --unset-default

That changes the preferred terminal for MATE, GNOME and Cinnamon. Programs
that call `x-terminal-emulator` directly follow the system alternative:

    sudo update-alternatives --set x-terminal-emulator /usr/bin/shrike

## Workspaces

The button at the right of the title bar shows the current workspace. Click it
to switch, or to create one with a name and a starting folder. You can also
start in one from the command line:

    shrike --workspace acme-2026

Each workspace keeps its files together, readable only by you:

    ~/.local/share/shrike/workspaces/acme-2026/
        notes.txt
        scope.txt
        commands.log
        logs/2026-12-23/214635-pane1.log

The `default` workspace uses `~/.local/share/shrike/` itself. Shells started
by shrike get `SHRIKE_WORKSPACE` and `SHRIKE_PANE` in their environment.

`commands.log` is tab-separated, one line when a command starts and one when
it ends. The last field of every line is the SHA-256 of the line before it:

    2026-12-23T21:58:00+0000  pane 1  run   /home/mike/acme  eth0=192.168.1.23,tun0=10.10.14.7  nmap -sV 10.10.11.42  9c39...
    2026-12-23T21:58:42+0000  pane 1  exit  0  42s  d052...

The addresses are the machine's own interface addresses at that moment, not
its public address.

The prompt also shows the time it was drawn, so the session logs carry
timestamps as well. In bash, a command that the shell keeps out of history
(for example one typed with a leading space when `HISTCONTROL=ignorespace` is
set) cannot be read back, and is marked as such in the journal.

### Checking the journal

"Verify journal" in the workspace menu, or:

    shrike --verify-journal ~/.local/share/shrike/workspaces/acme-2026/commands.log

It reports the first line where the chain breaks, and prints the head hash.
The chain shows when a line in the middle was edited, inserted or removed. It
cannot show that lines were cut off the end, or that someone rewrote the whole
file and recomputed every hash. To cover that, copy the head hash somewhere
outside the machine (an email to yourself, the report draft) at the end of
each day: a journal that still verifies and still contains that hash has not
been rewritten before that point.

## Scope check

"Edit scope" in the workspace menu opens the scope list for the workspace:

    10.10.11.0/24           # in scope: address, CIDR, 10.0.0.5-20, host or *.domain
    *.acme.example
    !10.10.11.1             # excluded: never test, even inside an in-scope range
    +8.8.8.8                # not a target: never warn (resolvers, your own servers)

When you press Enter on a command that names something outside the list,
shrike says which target and asks before running it. Answering yes runs it and
records a `scope-override` line in the journal. The sidebar shows how many
entries are set.

What it does not do:

- It checks the command line you type. It cannot see targets inside a file
  (`nmap -iL targets.txt`), in a variable, or chosen by a tool on its own.
- Host names are compared by name and never resolved, so a name that points at
  an out-of-scope address is not caught, and no DNS query is sent to find out.
- A bare word such as `evil.sh` is only treated as a host when its ending
  looks like a top-level domain and not a file extension. Anything written as
  a URL is always checked.
- IPv6 addresses are not checked.
- It works in bash and zsh sessions started by shrike, not inside other
  programs such as an SSH session or `msfconsole`.

Treat it as a seat belt, not as proof that you stayed in scope.

## VPN alert

Once a VPN interface (tun, tap, wg, tailscale, ppp) has had an address in a
session, shrike shows a red bar across the window if that address goes away,
and marks the interface as down in the sidebar until it returns. It is a
warning only: it does not stop traffic.

## Encrypted workspaces

Tick "Encrypt" when creating a workspace and choose a passphrase. Notes,
session logs, the journal and the scope list are then stored only as
AES-256-GCM files, under a key derived from the passphrase with scrypt. Each
file is bound to its own name, so a damaged or swapped file is rejected.

While the workspace is open, the plain files live in a RAM-backed directory
(`$XDG_RUNTIME_DIR/shrike`, or `/dev/shm`), are re-encrypted to disk every few
seconds as they change, and are removed when the window closes.

Know the limits:

- There is no recovery. A forgotten passphrase means the data is gone.
- While a workspace is unlocked, anything running as your user can read the
  plain files and the key is in shrike's memory. Encryption protects a
  powered-off or locked-out machine, not a compromised live session.
- RAM-backed files can be written to swap. Use encrypted swap or none.
- If the machine loses power, changes from the last few seconds are lost.
- The workspace name, its starting folder and the file names and sizes are not
  hidden.
- Encryption is chosen when a workspace is created. The `default` workspace
  and existing workspaces cannot be converted.

## Keys

| Keys | Action |
| --- | --- |
| Ctrl+Shift+T | New tab |
| Ctrl+Shift+D / Ctrl+Shift+E | Split right / split down |
| Alt+Arrow | Move between panes |
| Ctrl+Shift+W | Close pane |
| Ctrl+PgUp / Ctrl+PgDn | Previous / next tab |
| Ctrl+Shift+F | Find |
| Ctrl+Shift+C / Ctrl+Shift+V | Copy / paste |
| Ctrl+Shift+B | Sidebar |
| Ctrl+Shift+N | Notes |
| Ctrl+Shift+L | Lock |
| Ctrl+, | Preferences |
| Ctrl++ / Ctrl+- / Ctrl+0 | Zoom |
| F11 | Full screen |

Middle-click a tab to close it.

## Settings

Preferences are in the right-click menu and are stored in
`~/.config/shrike/config.ini`:

    [shrike]
    font = JetBrains Mono
    font_size = 11
    background = #07080a
    foreground = #d7dde5
    accent = #d0f23a
    sidebar = yes
    notes = no
    scrollback = 20000
    logging = yes
    paste_warning = yes
    workspace = default
    mask_secrets = yes
    log_filter =
    idle_lock = 0
    lock_desktop = yes

The prompt comes from `/usr/share/shrike/bashrc` (bash) or
`/usr/share/shrike/zsh/.zshrc` (zsh). Both load your own rc file first. To
change the bash prompt, copy the file to `~/.config/shrike/bashrc` and edit it.

## Lock

Ctrl+Shift+L, or "Lock" in the right-click menu, does two things:

1. It locks the desktop session, using the desktop's own screen locker, so
   the machine asks for your login password.
2. It hides shrike's tabs, terminal and notes behind a blank page, so they are
   still covered after the desktop is unlocked.

Programs in the panes keep running.

To bring the window back:

- On an encrypted workspace, enter the workspace passphrase.
- If a lock passphrase is set in Preferences, enter that. It works on any
  workspace.
- With neither, press Enter.

"Lock when idle" in Preferences hides the window after that many minutes with
no key press or click in it. That only hides shrike: it does not lock the
desktop, because being idle in one window does not mean you have left.

The desktop is locked through whichever of these is installed:
`mate-screensaver-command`, `cinnamon-screensaver-command`,
`xfce4-screensaver-command`, `gnome-screensaver-command`,
`light-locker-command`, `xdg-screensaver`, then `loginctl lock-session`. If
none of them works, the lock page says so and only the window is hidden. Turn
"Lock also locks the desktop" off in Preferences to hide the window only.

## Masking credentials

With "Mask secrets in logs" on (the default), shrike replaces things that look
like credentials with `[masked]` before they reach a session log or the
command journal:

    nxc smb 10.10.11.0/24 -u admin -p [masked]
    psexec.py corp/admin:[masked]@10.10.11.5
    curl -H 'Authorization: Bearer [masked]' https://acme.example

It recognises `user:password@host`, options such as `--password` and `--token`,
`NAME=value` where the name says it is a secret, `-p` for common tools
(sshpass, hydra, nxc, evil-winrm and others), HTTP auth headers and cookies,
LM:NT hash pairs, private key blocks and the usual AWS, GitHub, Slack and JWT
token shapes.

It only knows those shapes. A password in a format it has not seen is written
as it is, so this lowers what a log holds and does not promise a clean one.
The screen is not changed, only what is saved. If you need the full output on
disk, for example hashes from a dump, turn masking off and use an encrypted
workspace.

"Extra log filter" in Preferences takes a command that reads a session log on
standard input and writes the result to standard output. It runs after the
built-in masking each time a log is saved, so a redaction tool of your own can
be put in the chain. If the command fails, the log is saved without it and
says so in its header.

## Session logs

Logs hold everything shown in the pane, and the journal holds every command
line, including anything sensitive typed or printed there. Files are created
readable only by you. Turning logging off in Preferences stops both. Full-screen programs such as editors are
not captured, and a log holds at most the scrollback length.

## Running from source

    sudo apt install python3-gi python3-gi-cairo gir1.2-gtk-3.0 gir1.2-vte-2.91
    chmod +x shrike share/scope-check packaging/build-deb.sh
    ./shrike

Build the package with `packaging/build-deb.sh`.

## Security

See [SECURITY.md](SECURITY.md) for how to report a problem. shrike makes no
network connections and sends no telemetry.

## Licence

MIT. See [LICENSE](LICENSE).
