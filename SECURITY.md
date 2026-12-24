# Security

shrike is a terminal emulator used on security engagements, so problems in it
matter. Reports are welcome.

## Reporting a vulnerability

Use "Report a vulnerability" under the Security tab of this repository. That
opens a private report that only the maintainer can read. Please do not open a
public issue for something that could put users at risk.

Include the shrike version (`shrike --version`), the distribution and desktop,
and the steps to reproduce it.

## What counts

- Text from a program or a remote host that makes shrike run something, open
  something or write somewhere it should not
- A way round the link, paste or scope checks that the README says are caught
- Plain data from an encrypted workspace reaching the disk
- A session log, journal or notes file created readable by other users
- Anything in the package scripts that could be used to gain privileges

## What does not

- The documented limits of the scope check, the journal chain and workspace
  encryption. They are listed in the README under each feature.
- Attacks that need the attacker to already be running code as the same user.
- Escape-sequence handling inside the terminal widget itself. That is VTE;
  report it to the GNOME VTE project.

## What shrike does on the network

Nothing. It makes no connections, has no update check and sends no telemetry.
Host names in the scope list are never resolved.

## Supported versions

Fixes go into the latest release only.
