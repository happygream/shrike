#!/usr/bin/env bash
# Builds shrike_<version>_all.deb in the repository root.
set -euo pipefail
cd "$(dirname "$0")/.."

version=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' shrike)
root=$(mktemp -d)
chmod 755 "$root"
trap 'rm -rf "$root"' EXIT

install -D -m 755 shrike "$root/usr/bin/shrike"
install -D -m 644 share/bashrc "$root/usr/share/shrike/bashrc"
install -D -m 644 share/journal.sh "$root/usr/share/shrike/journal.sh"
install -D -m 755 share/scope-check "$root/usr/share/shrike/scope-check"
install -D -m 755 share/mask-secrets "$root/usr/share/shrike/mask-secrets"
install -D -m 644 packaging/shrike.svg "$root/usr/share/icons/hicolor/scalable/apps/shrike.svg"
install -D -m 644 CHANGELOG.md "$root/usr/share/doc/shrike/CHANGELOG.md"
install -D -m 644 LICENSE "$root/usr/share/doc/shrike/copyright"
install -D -m 644 share/zsh/.zshrc "$root/usr/share/shrike/zsh/.zshrc"
install -D -m 644 share/zsh/.zshenv "$root/usr/share/shrike/zsh/.zshenv"
install -D -m 644 packaging/shrike.desktop "$root/usr/share/applications/shrike.desktop"
install -D -m 644 README.md "$root/usr/share/doc/shrike/README.md"
install -D -m 755 packaging/postinst "$root/DEBIAN/postinst"
install -D -m 755 packaging/prerm "$root/DEBIAN/prerm"
sed "s/@VERSION@/$version/" packaging/control > "$root/DEBIAN/control"

dpkg-deb --build --root-owner-group "$root" "shrike_${version}_all.deb"
