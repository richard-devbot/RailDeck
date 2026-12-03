#!/bin/sh
{
# Truncation guard: wrapping the whole installer in `{ ... }` ensures `curl | sh`
# fails parsing at EOF on any truncated download before executing a single line.
set -eu

PACKAGE="raildeck"
VERSION="${RDK_VERSION:-}"
DRY_RUN=0
INSTALLER=""
PIPX_PYTHON=""

fail() {
  printf 'Raildeck installation failed: %s\n' "$1" >&2
  exit 1
}

warn() {
  printf 'Warning: %s\n' "$1" >&2
}

check_sh_shadow() {
  SH_PATH="$(command -v sh 2>/dev/null || true)"
  case "$SH_PATH" in
    ""|/bin/sh|/usr/bin/sh)
      return 0
      ;;
    *)
      warn "'sh' on PATH resolves to ${SH_PATH} (outside /bin/sh and /usr/bin/sh). Run scripts with /bin/sh to avoid shell shadowing."
      ;;
  esac
}

find_python312() {
  for cand in python3.14 python3.13 python3.12 python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1; then
        PIPX_PYTHON="$(command -v "$cand")"
        return 0
      fi
    fi
  done
  return 1
}

usage() {
  cat <<'EOF'
Usage: install.sh [--version VERSION] [--installer uv|pipx] [--dry-run] [--help]

Installs Raildeck (`rdk` and `rdk-hook`) via `uv tool install` or `pipx install`
and prints the read-only next step `rdk setup --all-detected --dry-run`.
EOF
}

validate_version() {
  case "$1" in
    ""|*[!0-9A-Za-z.+-]*)
      fail "version must contain only semver/PEP440 characters (got: $1)."
      ;;
    [0-9]*.[0-9]*.[0-9]*)
      return 0
      ;;
    *)
      fail "version must look like MAJOR.MINOR.PATCH (got: $1)."
      ;;
  esac
}

detect_installer() {
  if [ -n "$INSTALLER" ]; then
    case "$INSTALLER" in
      uv|pipx) return 0 ;;
      *) fail "unsupported --installer '$INSTALLER' (expected uv or pipx)." ;;
    esac
  fi
  if command -v uv >/dev/null 2>&1; then
    INSTALLER="uv"
  elif command -v pipx >/dev/null 2>&1; then
    INSTALLER="pipx"
  elif [ "$DRY_RUN" -eq 1 ]; then
    INSTALLER="uv"
  else
    fail "neither 'uv' nor 'pipx' was found on PATH. Install uv (https://docs.astral.sh/uv/) or pipx, then retry."
  fi
}

main() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --version)
        [ "$#" -ge 2 ] || fail "--version requires a value."
        VERSION="$2"
        shift 2
        ;;
      --installer)
        [ "$#" -ge 2 ] || fail "--installer requires a value (uv or pipx)."
        INSTALLER="$2"
        shift 2
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        fail "unknown option: $1"
        ;;
    esac
  done

  check_sh_shadow

  if [ -n "$VERSION" ]; then
    validate_version "$VERSION"
    SPEC="${PACKAGE}==${VERSION}"
  else
    SPEC="${PACKAGE}"
  fi

  detect_installer

  if [ "$INSTALLER" = "uv" ]; then
    CMD_DESC="uv tool install --upgrade --python >=3.12 ${SPEC}"
  else
    if find_python312; then
      CMD_DESC="pipx install --force --python ${PIPX_PYTHON} ${SPEC}"
    elif [ "$DRY_RUN" -eq 1 ]; then
      warn "no Python >=3.12 interpreter detected on PATH; pipx install requires Python >=3.12."
      CMD_DESC="pipx install --force --python python3.12 ${SPEC}"
    else
      fail "pipx install requires Python >=3.12 on PATH (none found). Install Python 3.12+ or use --installer uv."
    fi
  fi

  printf 'Raildeck install plan\n'
  printf '  Package:   %s\n' "$SPEC"
  printf '  Installer: %s\n' "$INSTALLER"
  printf '  Command:   %s\n' "$CMD_DESC"
  printf '  Next step: rdk setup --all-detected --dry-run\n'

  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'Dry run complete; no changes made.\n'
    exit 0
  fi

  command -v "$INSTALLER" >/dev/null 2>&1 || fail "'$INSTALLER' is not available on PATH."

  if [ "$INSTALLER" = "uv" ]; then
    uv tool install --upgrade --python ">=3.12" "$SPEC" || fail "uv tool install failed."
  else
    pipx install --force --python "$PIPX_PYTHON" "$SPEC" || fail "pipx install failed."
  fi

  if command -v rdk >/dev/null 2>&1; then
    printf 'Installed: %s\n' "$(rdk --version 2>/dev/null || printf 'rdk')"
  else
    warn "'rdk' was not found on PATH yet. Ensure ~/.local/bin is in your PATH."
  fi

  printf '\nNext steps:\n'
  printf '  1. Preview client wiring: rdk setup --all-detected --dry-run\n'
  printf '  2. Apply client wiring:   rdk setup --all-detected\n'
  printf '  3. Verify live broker:    rdk doctor --deep\n'
}

main "$@"
exit $?
}
