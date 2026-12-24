# Shared by the bash and zsh setup files: the command journal and the scope check.
# Sourced, not run.

__sk_stamp() { date +%Y-%m-%dT%H:%M:%S%z; }

# Local IPv4 addresses right now, as eth0=192.168.1.23,tun0=10.10.14.7
__sk_addrs() {
  local out='' name addr _
  while read -r _ name _ addr _; do
    [ "$name" = lo ] || out="${out:+$out,}$name=${addr%%/*}"
  done < <(ip -o -4 addr show 2>/dev/null)
  printf '%s' "${out:--}"
}

# Masks credentials in a command line before it is written. Only lines that
# could hold one are sent through the filter.
__sk_mask() {
  if [ -n "$SHRIKE_MASK" ] && [ -x "$SHRIKE_MASK" ]; then
    case $1 in
      *:*|*=*|*%*|*" -p"*|*" -w "*|*[Pp]ass*|*[Tt]oken*|*[Ss]ecret*|*[Kk]ey*|*AKIA*|*ASIA*|*gh?_*|*xox?-*|*eyJ*)
        printf '%s' "$1" | "$SHRIKE_MASK" && return ;;
    esac
  fi
  printf '%s' "$1"
}

# Appends one tab-separated line. The last field is the SHA-256 of the line
# before it, so a line that is changed or removed later breaks the chain.
__sk_write() {
  [ -n "$SHRIKE_JOURNAL" ] || return 0
  local line='' field prev tab=$'\t' nl=$'\n'
  for field in "$@"; do
    field=${field//$tab/ }
    field=${field//$nl/\\n}
    line="${line:+$line$tab}$field"
  done
  (
    flock 9 || exit 0
    prev=$(tail -n 1 "$SHRIKE_JOURNAL" | sha256sum)
    printf '%s\t%s\n' "$line" "${prev%% *}" >&9
  ) 9>>"$SHRIKE_JOURNAL"
}

# Prints what the scope check found for a command line.
# Returns 0 to run it, 1 if the user must be asked.
__sk_scope_flags() {
  local line=$1 found rc verdict target
  [ -n "$line" ] && [ -s "$SHRIKE_SCOPE" ] && [ -x "$SHRIKE_SCOPE_CHECK" ] || return 0
  case $line in
    *[0-9].[0-9]*|*[A-Za-z0-9].[A-Za-z][A-Za-z]*) ;;
    *) return 0 ;;
  esac
  found=$("$SHRIKE_SCOPE_CHECK" "$SHRIKE_SCOPE" "$line")
  rc=$?
  [ $rc -eq 0 ] && return 0
  if [ $rc -ne 3 ]; then
    ${__sk_before_warning:-:}
    printf '\n\033[38;2;255;59;79mshrike: the scope check could not run, so this command was not checked\033[0m\n'
    return 0
  fi
  __sk_flagged=''
  ${__sk_before_warning:-:}
  printf '\n'
  while IFS=$'\t' read -r verdict target; do
    [ -n "$target" ] || continue
    __sk_flagged="${__sk_flagged:+$__sk_flagged }$target"
    if [ "$verdict" = excluded ]; then
      printf '\033[38;2;255;59;79mshrike: %s is excluded from scope for %s\033[0m\n' "$target" "$SHRIKE_WORKSPACE"
    else
      printf '\033[38;2;255;59;79mshrike: %s is not in scope for %s\033[0m\n' "$target" "$SHRIKE_WORKSPACE"
    fi
  done <<EOT
$found
EOT
  return 1
}
