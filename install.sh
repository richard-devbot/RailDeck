#!/bin/sh
{
# Truncation guard: wrapping the whole installer in `{ ... }` ensures `curl | sh`
# fails parsing at EOF on any truncated download before executing a single line.
set -eu

PACKAGE="raildeck"
VERSION="${RDK_VERSION:-}"
DRY_RUN=0
INSTALLER=""

fail() {
  printf 'Raildeck installation failed: %s\n' "$1" >&2
  exit 1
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
    CMD_DESC="pipx install --force ${SPEC}"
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
    pipx install --force "$SPEC" || fail "pipx install failed."
  fi

  if command -v rdk >/dev/null 2>&1; then
    printf 'Installed: %s\n' "$(rdk --version 2>/dev/null || printf 'rdk')"
  fi

  printf '\nNext steps:\n'
  printf '  1. Preview client wiring: rdk setup --all-detected --dry-run\n'
  printf '  2. Apply client wiring:   rdk setup --all-detected\n'
  printf '  3. Verify live broker:    rdk doctor --deep\n'
}

main "$@"
exit $?
}
