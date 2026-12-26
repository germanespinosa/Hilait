#!/bin/sh
# Installs Hilait on Linux and macOS:
#   curl -fsSL https://raw.githubusercontent.com/hilait-dev/hilait/main/install.sh | sh
# It finds (or offers to install) Python 3.11 or newer, then runs deploy/install.py,
# which asks the questions. Add options with `| sh -s -- --help`.
set -eu

BASE=${HILAIT_BASE:-https://raw.githubusercontent.com/hilait-dev/hilait/main}

main() {
  if (: </dev/tty) 2>/dev/null; then TTY=/dev/tty; else TTY=/dev/null; fi
  for option in "$@"; do [ "$option" = --yes ] && ASSUME_YES=1; done

  printf '\nHilait installer\n\n'
  find_python || offer_python
  printf 'Python: %s (%s)\n' "$("$PYTHON" -c 'import platform; print(platform.python_version())')" "$PYTHON"

  here=$(dirname "$0" 2>/dev/null || echo .)
  if [ -f "$0" ] && [ -f "$here/deploy/install.py" ]; then  # started from a copy of the repository
    "$PYTHON" "$here/deploy/install.py" "$@" <"$TTY"
    return
  fi
  folder=$(mktemp -d)
  trap 'rm -rf "$folder"' EXIT
  trap 'exit 130' INT TERM
  download "$BASE/deploy/install.py" "$folder/install.py"
  HILAIT_BASE="$BASE" "$PYTHON" "$folder/install.py" "$@" <"$TTY"
}

fail() { printf '\n%s\n' "$1" >&2; exit 1; }

download() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 4 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
  else fail "Install curl first."; fi
}

# Usable means 3.11 or newer, and able to create virtual environments (Debian splits that off).
find_python() {
  PYTHON='' OLD='' BARE=''
  for name in ${HILAIT_PYTHON:-python3.14 python3.13 python3.12 python3.11 python3 python}; do
    path=$(command -v "$name" 2>/dev/null) || continue
    # Apple's own python3 is 3.9, and only opens a developer tools dialog when those are missing.
    [ "$(uname -s)" = Darwin ] && [ "$path" = /usr/bin/python3 ] && continue
    version=$("$path" -c 'import sys; print("%d.%d" % sys.version_info[:2]); sys.exit(sys.version_info < (3, 11))' 2>/dev/null) || { OLD=${OLD:-$version}; continue; }
    if "$path" -c 'import venv, ensurepip' 2>/dev/null; then PYTHON=$path; return 0; fi
    BARE=${BARE:-$version}
  done
  return 1
}

confirm() {
  [ -n "${ASSUME_YES:-}" ] && return 0
  [ "$TTY" = /dev/tty ] || return 1
  printf '%s [Y/n] ' "$1"
  read -r answer <"$TTY" || return 1
  case $answer in ''|[Yy]*) return 0 ;; *) return 1 ;; esac
}

as_root() {
  if [ "$(id -u)" -eq 0 ]; then "$@"
  elif command -v sudo >/dev/null 2>&1; then sudo "$@"
  else fail "This needs an administrator. Run the installer again as root."; fi
}

offer_python() {
  if [ -n "$BARE" ]; then echo "Python $BARE is here, but its package for virtual environments is missing."
  elif [ -n "$OLD" ]; then echo "Hilait needs Python 3.11 or newer. This computer has $OLD."
  else echo "Hilait needs Python 3.11 or newer, and it is not on this computer."; fi

  if command -v brew >/dev/null 2>&1; then
    confirm "Install Python with Homebrew?" && brew install python@3.13 && PATH="$(brew --prefix python@3.13)/bin:$PATH"
  elif [ "$(uname -s)" = Darwin ]; then
    fail "Install Python from https://www.python.org/downloads/ and run this again."
  elif command -v apt-get >/dev/null 2>&1; then
    confirm "Install Python with apt?" && as_root apt-get update -qq && {
      if [ -n "$BARE" ]; then as_root apt-get install -y -qq "python$BARE-venv" >/dev/null || true
      else
        as_root apt-get install -y -qq python3 python3-venv >/dev/null || true
        # Older releases: python3 stays old, but a newer version may be available next to it.
        for version in 3.13 3.12 3.11; do
          find_python && break
          as_root apt-get install -y -qq "python$version" "python$version-venv" >/dev/null 2>&1 || true
        done
      fi
    }
  elif command -v dnf >/dev/null 2>&1; then
    confirm "Install Python with dnf?" && { as_root dnf install -y python3.13 || as_root dnf install -y python3.12 || as_root dnf install -y python3; }
  elif command -v pacman >/dev/null 2>&1; then
    confirm "Install Python with pacman?" && as_root pacman -S --needed --noconfirm python
  elif command -v zypper >/dev/null 2>&1; then
    confirm "Install Python with zypper?" && { as_root zypper -n install python313 || as_root zypper -n install python312 || as_root zypper -n install python311; }
  fi || true
  find_python || fail "Install Python 3.11 or newer, with support for virtual environments, and run this again."
}

main "$@"  # last line: a download that was cut off runs nothing
