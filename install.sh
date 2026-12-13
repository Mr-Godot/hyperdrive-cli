#!/bin/sh
# Installs the Hyperdrive command line tools (hyp, hd, hgrep, hfind, hyperdrive-helper,
# hyperdrive-mcp) on macOS and Linux, puts the install dir on PATH and registers Hyperdrive with
# AI coding agents via `hyp --setup --agents`.
set -eu

BINS="hyp hd hyperdrive-helper hyperdrive-mcp"
PATH_MARK_BEGIN="# >>> hyperdrive PATH >>>"
PATH_MARK_END="# <<< hyperdrive PATH <<<"

usage() {
    cat <<'EOF'
Usage: install.sh [--from DIR] [--prefix DIR] [--no-setup] [--dry-run]

Installs hyp, hd, hgrep, hfind, hyperdrive-helper and hyperdrive-mcp, adds the
install dir to PATH (via your shell rc file) and runs `hyp --setup --agents`.

Options:
  --from DIR     directory holding the built binaries
                 (default: $HYPERDRIVE_BIN_DIR, else this script's directory,
                 else target/release in the repository)
  --prefix DIR   install directory (default: $HYPERDRIVE_PREFIX or ~/.local/bin)
  --no-setup     do not run `hyp --setup --agents`
  --dry-run      print what would happen; nothing is copied or written
  -h, --help     show this help
EOF
}

say() {
    printf '%s\n' "$*"
}

die() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

# Runs a command, or only prints it in dry-run mode.
run() {
    if [ "$dry_run" -eq 1 ]; then
        say "[dry-run] $*"
    else
        "$@"
    fi
}

from=${HYPERDRIVE_BIN_DIR:-}
prefix=${HYPERDRIVE_PREFIX:-}
run_setup=1
dry_run=0

while [ $# -gt 0 ]; do
    case $1 in
        --from)
            [ $# -ge 2 ] || die "--from needs a DIR"
            from=$2
            shift 2
            ;;
        --from=*)
            from=${1#--from=}
            shift
            ;;
        --prefix)
            [ $# -ge 2 ] || die "--prefix needs a DIR"
            prefix=$2
            shift 2
            ;;
        --prefix=*)
            prefix=${1#--prefix=}
            shift
            ;;
        --no-setup)
            run_setup=0
            shift
            ;;
        --dry-run)
            dry_run=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (see --help)"
            ;;
    esac
done

[ -n "${HOME:-}" ] || die "HOME is not set"
[ -n "$prefix" ] || prefix=$HOME/.local/bin
case $prefix in
    /*) ;;
    *) prefix=$(pwd)/$prefix ;;
esac

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

has_cli() {
    [ -f "$1/hyp" ] || [ -f "$1/hd" ]
}

# Resolve the source directory of the binaries.
if [ -n "$from" ]; then
    [ -d "$from" ] || die "--from: '$from' is not a directory"
    has_cli "$from" || die "neither hyp nor hd found in '$from'"
    src=$(CDPATH='' cd -- "$from" && pwd)
elif has_cli "$script_dir"; then
    src=$script_dir
elif has_cli "$script_dir/../../target/release"; then
    src=$(CDPATH='' cd -- "$script_dir/../../target/release" && pwd)
else
    die "no hyp or hd binary found next to this script or in target/release (build with 'cargo build --release -p hd -p hyperdrive-helper -p hyperdrive-mcp' or pass --from DIR)"
fi

say "Installing Hyperdrive from $src to $prefix"
run mkdir -p "$prefix"

same_dir=0
if [ -d "$prefix" ] && [ "$(cd -- "$src" && pwd -P)" = "$(cd -- "$prefix" && pwd -P)" ]; then
    same_dir=1
    say "  source and prefix are the same directory; nothing to copy"
fi

# Copies via a temporary file and rename, so a running helper keeps its old inode and
# macOS code signature caches are not confused by in-place overwrites.
install_bin() {
    name=$1
    dst=$prefix/$name
    tmp=$prefix/.$name.install.$$
    if [ "$dry_run" -eq 1 ]; then
        say "[dry-run] install -m 755 $src/$name $dst"
        return 0
    fi
    cp "$src/$name" "$tmp"
    chmod 755 "$tmp"
    mv -f "$tmp" "$dst"
    if [ "$(uname -s)" = Darwin ]; then
        xattr -d com.apple.quarantine "$dst" 2>/dev/null || true
    fi
    say "  installed $dst"
}

missing=""
if [ "$same_dir" -eq 0 ]; then
    for name in $BINS; do
        if [ -f "$src/$name" ]; then
            install_bin "$name"
        else
            case $name in
                hyp | hd) ;;
                *) missing="$missing $name" ;;
            esac
        fi
    done
fi

# hd and hyp are the same program: if only one was built, link the other to it.
if [ -f "$src/hyp" ] && [ ! -f "$src/hd" ]; then
    run ln -sf hyp "$prefix/hd"
    [ "$dry_run" -eq 1 ] || say "  linked $prefix/hd -> hyp"
elif [ -f "$src/hd" ] && [ ! -f "$src/hyp" ]; then
    run ln -sf hd "$prefix/hyp"
    [ "$dry_run" -eq 1 ] || say "  linked $prefix/hyp -> hd"
fi

# Drop-in grep/find symlinks (never clobber an existing non-symlink file).
link_target="hyp"
if [ ! -f "$src/hyp" ] && [ -f "$src/hd" ]; then
    link_target="hd"
fi
for alias_name in hgrep hfind; do
    if [ ! -e "$prefix/$alias_name" ] && [ ! -L "$prefix/$alias_name" ]; then
        run ln -s "$link_target" "$prefix/$alias_name"
        [ "$dry_run" -eq 1 ] || say "  linked $prefix/$alias_name -> $link_target"
    fi
done

if [ -n "$missing" ]; then
    say "  warning: not found in $src:$missing (build them or pass --from DIR)" >&2
fi

# Make sure the prefix is on PATH for future shells.
case ":${PATH:-}:" in
    *":$prefix:"*)
        say "  $prefix is already on PATH"
        ;;
    *)
        shell_name=$(basename -- "${SHELL:-sh}")
        if [ "$shell_name" = zsh ]; then
            rc=$HOME/.zshrc
        elif [ "$shell_name" = bash ]; then
            rc=$HOME/.bashrc
        elif [ "$(uname -s)" = Darwin ]; then
            rc=$HOME/.zshrc
        else
            rc=$HOME/.profile
        fi
        if [ -f "$rc" ] && grep -qF "$PATH_MARK_BEGIN" "$rc"; then
            say "  PATH block already present in $rc (open a new shell to pick it up)"
        elif [ "$dry_run" -eq 1 ]; then
            say "[dry-run] append PATH block for $prefix to $rc"
        else
            quoted=$(printf '%s' "$prefix" | sed "s/'/'\\\\''/g")
            # shellcheck disable=SC2016 # $PATH must stay literal in the rc file
            {
                printf '\n%s\n' "$PATH_MARK_BEGIN"
                printf 'case ":$PATH:" in *:'\''%s'\'':*) ;; *) PATH='\''%s'\'':$PATH; export PATH ;; esac\n' "$quoted" "$quoted"
                printf '%s\n' "$PATH_MARK_END"
            } >>"$rc"
            say "  added $prefix to PATH in $rc; open a new shell or run: export PATH=\"$prefix:\$PATH\""
        fi
        ;;
esac
PATH=$prefix:$PATH
export PATH

if [ "$run_setup" -eq 0 ]; then
    say "Skipping agent setup (--no-setup). Run 'hyp --setup --agents' later."
    exit 0
fi

# In dry-run mode nothing was copied, so run setup from the source directory.
setup_bin=""
for dir in "$prefix" "$src"; do
    for name in hyp hd; do
        if [ -z "$setup_bin" ] && [ -x "$dir/$name" ]; then
            if [ "$dry_run" -eq 0 ] || [ "$dir" = "$src" ] || [ "$same_dir" -eq 1 ]; then
                setup_bin=$dir/$name
            fi
        fi
    done
done
[ -n "$setup_bin" ] || die "cannot find an installed hyp to run setup"

say "Configuring AI coding agents: $setup_bin --setup --agents"
if [ "$dry_run" -eq 1 ]; then
    "$setup_bin" --setup --agents --dry-run
else
    "$setup_bin" --setup --agents
fi
