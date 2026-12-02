# hd: instant file search from the terminal

`hd` finds files by name in under a millisecond, and searches file contents with `hd grep`. It is a small client. The index lives in `hyperdrive-helper`, a per-user daemon that keeps your home folder indexed and up to date. `hd` sends one JSON line over a Unix socket and prints the reply.

`hd` has two dependencies (`serde_json`, `libc`) and works on Linux and macOS.

## Quickstart

1. Put `hd` and `hyperdrive-helper` on your `PATH` (for example in `~/.local/bin` or `/usr/local/bin`).
2. Run a search. The first run starts the helper for you if it is not running.

   ```sh
   hd invoice
   ```

3. Check the setup at any time:

   ```sh
   hd doctor
   ```

On Linux, prefer systemd socket activation (see [systemd setup](#systemd-setup-linux)). Then the helper starts on the first query and restarts if it fails.

## How a search works

- Every word must appear in the file name. Case does not matter. Order does not matter.
- A word with a `/` also matches parent folder names: `hd src/main` finds `.../src/.../main.rs`.
- A trailing argument that is an existing folder becomes the scope: `hd report ~/Documents`.
- Dotfiles and dot folders are hidden by default. Add `-H` to include them. A scope inside a dot folder (for example `-d ~/.config`) includes them automatically.
- Results are capped at 50 by default. Use `-l N` for more (max 2000) and `--offset N` to page.

## Commands

| # | Command | What it does |
|---|---------|--------------|
| 1 | `hd [FLAGS] <WORDS...> [DIR]` | Search file and folder names. |
| 2 | `hd grep [FLAGS] <PATTERN> [DIR]` | Search file contents. `hd g` is the same. See [content search](#content-search-hd-grep). |
| 3 | `hd recent [--since 5m] [DIR]` | Files changed or deleted recently (default: last 5 minutes). |
| 4 | `hd sizes [DIR...]` | Total size, file count and folder count of each folder (default: current folder). |
| 5 | `hd status` | Helper pid, root, coverage, entry count, memory. `hd info` is the same. |
| 6 | `hd doctor` | Checks the socket, the published endpoint, the helper binary and the live index. Never starts anything. Exits 1 when `hd` cannot work. |
| 7 | `hd root [list\|add DIR\|rm DIR]` | List, add or remove indexed roots. |

## Flags

### Filters

| # | Flag | Meaning |
|---|------|---------|
| 1 | `-e, --ext EXT` | Extension. Repeat for several: `-e rs -e toml`. A leading dot is fine. |
| 2 | `-t, --type f\|d\|l` | Files, folders, or symlinks only. |
| 3 | `-g, --glob GLOB` | File name glob, for example `'*.config.*'`. Repeatable. |
| 4 | `--not-glob GLOB` | Exclude a file name glob. |
| 5 | `--name-is NAME` | Exact file name, case-folded. |
| 6 | `-E, --exclude WORD` | Exclude results with WORD in any path component or the name. |
| 7 | `--not-word WORD` | Exclude results with WORD in the name only. |
| 8 | `-p, --words-in-path` | Let all words match parent folders too. |
| 9 | `--prefix TEXT`, `--suffix TEXT` | Name starts or ends with TEXT. |
| 10 | `--size-min SIZE`, `--size-max SIZE` | Size bounds: `512`, `10k`, `5m`, `1g` (binary units; `kb`, `mb`, `gb` are decimal). |
| 11 | `--since T` | Modified within T: `60s`, `10m`, `2h`, `7d`, `1w`. |
| 12 | `-H, --hidden` | Include dotfiles and dot folders. |

### Scope and paging

| # | Flag | Meaning |
|---|------|---------|
| 1 | `-c, --cwd` | Search only under the current folder. |
| 2 | `-d, --dir DIR` | Search only under DIR. |
| 3 | `-l, -n, --limit N` | Maximum results (default 50, max 2000). `-l20` works too. |
| 4 | `--offset N` | Skip N results. The JSON reply gives the next offset. |
| 5 | `--recent` | Same as `hd recent`. |

### Output

| # | Flag | Meaning |
|---|------|---------|
| 1 | (none) | One absolute path per line. |
| 2 | `-L, --long` | Kind (`f`, `d`, `l`), size, age, path. |
| 3 | `--dmenu` | Plain paths for pickers (Walker, Fuzzel, Rofi, fzf, Neovim). |
| 4 | `-0, --print0` | NUL-separated paths, for `xargs -0`. |
| 5 | `-j, --json` | Full JSON with size, age and mtime per hit. |
| 6 | `-a, --agent` | Compact JSON for LLM agents. See [agent mode](#agent-mode-for-llms). |
| 7 | `--include-artifacts` | In agent mode, keep `target`, `dist`, `.venv` and `__pycache__`. |
| 8 | `--no-wait` | Do not wait for the first index build after the helper starts. |

## Recipes

```sh
hd -e pdf tax 2024                      # PDFs with 'tax' and '2024' in the name
hd -c -e rs -e toml config              # .rs and .toml files under the current folder
hd -t d node_modules -l 200 -L          # node_modules folders, with size and age
hd --size-min 1g -t f -L                # files of 1 GiB or more
hd --since 1h -e md -d ~/notes          # Markdown edited in the last hour under ~/notes
hd -H -d ~/.config hypr                 # Hyprland config files
hd -g '*.service' -d ~/.config/systemd  # user unit files
hd recent --since 10m -c                # what changed here in the last 10 minutes
hd sizes ~/Downloads ~/Videos           # folder totals in milliseconds
hd -0 -e log --since 7d | xargs -0 ls -lh
```

## Content search (hd grep)

`hd grep` (or `hd g`) searches inside files. The index first picks the candidate files by name, extension, size, age and folder. Only those files are opened. Binary files, cloud-only placeholders (iCloud, OneDrive) and files over 4 MiB are skipped unless you ask for them.

- The search folder is the current folder. Give another one as a trailing `DIR` or with `-d DIR`.
- The pattern is literal text by default. `-E` makes it a regex. `-w` matches a whole word or identifier.
- Case is smart by default: a lowercase pattern ignores case, a pattern with an uppercase letter does not. `-i` and `-s` force it.
- Results are capped at 50 files and 10 matches per file. Use `-l` and `-m` to change the caps. A note on stderr tells you when results were cut.
- Dotfiles and build folders are skipped by default. Add `-H` and `--include-artifacts` to search them.

```sh
hd g TODO                               # literal text under the current folder
hd g -e rs 'fn main' ~/proj             # only .rs files under ~/proj
hd g -E 'todo|fixme' -i                 # regex, ignore case
hd g -w HelperClient                    # whole identifier, not a substring
hd g -P alpha -P beta                   # lines with alpha or beta (up to 16 -P)
hd g -C 2 -m 3 'panic!'                 # 2 lines of context, 3 matches per file
hd g --files -0 TODO | xargs -0 nvim    # open every file that matches
hd g --count -g '*.md' draft            # match count per file
hd g --since 1d -e py import            # only files changed in the last day
hd g -- -v                              # a pattern that starts with '-'
```

Default output groups matches by file:

```text
/home/me/proj/src/main.rs (2):
  12:5: fn main() {
  40:9: main_loop();
```

| # | Flag | Meaning |
|---|------|---------|
| 1 | `-F`, `-E`, `-w` (`--sym`) | Literal (default), regex, or whole word. |
| 2 | `-P, --pattern PAT` | Extra literal pattern; any may match. Repeatable. |
| 3 | `-S`, `-i`, `-s` | Smart case (default), ignore case, match case. |
| 4 | `-e`, `-g`, `--not-glob`, `--name-is`, `--exclude WORD` | Same file filters as a name search. |
| 5 | `--since T`, `--max-filesize SIZE` | Only files changed within T; skip files over SIZE (max 64m). |
| 6 | `-H`, `--include-artifacts`, `--binary` | Also search dotfiles, build folders, binary files. |
| 7 | `-l, -n, --limit N`, `-m, --max-count N`, `--offset N` | Max files (default 50), matches per file (default 10), paging. |
| 8 | `-C, --context N`, `--max-columns N` | Context lines (0 to 10); clip lines to N chars. |
| 9 | `--files`, `--count`, `-0` | Paths only, `path:count`, or NUL-separated paths. |
| 10 | `-j`, `-a`, `--token-budget N` | Full JSON; compact agent JSON; agent reply cap in tokens. |

If `hd grep` says the helper is too old, restart it so the updated binary runs (`pkill -x hyperdrive-helper`, or `systemctl --user restart hyperdrive-helper.service` on Linux).

## Agent mode for LLMs

`-a` (or `--agent`) prints one compact JSON object. It is built to spend as few tokens as possible without losing information.

- Paths are relative to `b`, the deepest folder that holds every result. The full path is `b + "/" + rel`.
- Each hit is one string: `rel<TAB>size<TAB>age`. A folder ends in `/` and has no size. A symlink ends in `@`.
- Sizes are short: `387`, `4K`, `1.4M`, `9.4G`. Ages are short: `30s`, `5m`, `2h`, `3d`, `1y`.
- Keys with default values are left out. `trunc` appears only when the cap cut results. `cov` appears only when coverage is not `complete`.
- When results are truncated, `hm` lists the folders with the most hits (`[rel, count]`), so the agent can narrow the scope in one more call.
- Build folders (`target`, `dist`, `.venv`, `__pycache__`) are skipped unless you add `--include-artifacts`.
- Control characters in file names are escaped as `\xNN`, so a hostile name cannot inject lines or terminal codes.

Example:

```sh
$ hd -a -c parser
{"b":"/home/me/proj/src","us":212,"h":["parser.rs\t18K\t2h","parser/\t\t2h","parser/tests.rs\t6.1K\t3d"]}
```

| # | Command | Keys |
|---|---------|------|
| 1 | `hd -a ...` | `b`, `h`, `trunc`, `cov`, `us` (helper time in microseconds), `hm`, `next` (offset for the next page) |
| 2 | `hd recent -a` | `b`, `m` (modified: `rel\tsize\tage`), `d` (deleted: `rel\tage`), `trunc`, `cov`, `us` |
| 3 | `hd sizes -a` | `f` (`[path, size, files, folders]` or `[path, "err", message]`), `b` when there are several folders, `cov`, `us` |
| 4 | `hd status -a` | `root`, `entries`, `cov`, `why`, `be` (backend) |
| 5 | `hd grep -a` | `b`, `m` (total matches), `us`, `f` (`[rel, count, ["line:text", "line-context"]]`; `--files`: `[rel]`; `--count`: `[rel, count]`), `hm` (`[dir, matches, files]`), `trunc`, `cov` |

`hd grep -a` defaults to 25 files, 3 matches per file, 160-char lines and a 1500-token reply. The helper escapes control and bidi characters in every line. It replaces matches in secret files (`.env`, `*.pem`, `id_rsa`, `.npmrc` and similar) with `<redacted-secret-file>`.

```sh
$ hd g -a -e rs unwrap
{"b":"/home/me/proj/src","m":3,"us":1840,"f":[["main.rs",2,["12:let cfg = load().unwrap();","40:x.unwrap()"]],["lib.rs",1,["7:v.unwrap()"]]]}
```

## Desktop and editor integration

### Walker, Fuzzel or Rofi (Hyprland)

`--dmenu` prints plain paths, one per line. Pipe them into any dmenu-style picker and open the choice.

```sh
#!/bin/sh
# ~/.local/bin/hd-open: pick a file and open it
q=$(printf '' | walker --dmenu -p 'hd') || exit 0
f=$(hd --dmenu -l 500 $q | walker --dmenu -p 'open') || exit 0
[ -n "$f" ] && xdg-open "$f"
```

Bind it in `~/.config/hypr/hyprland.conf`:

```ini
bind = SUPER SHIFT, F, exec, ~/.local/bin/hd-open
```

For Fuzzel use `fuzzel --dmenu`. For Rofi use `rofi -dmenu`.

### Neovim

This command puts results in the quickfix list:

```lua
vim.api.nvim_create_user_command("Hd", function(o)
  local files = vim.fn.systemlist(vim.list_extend({ "hd", "--dmenu", "-c", "-l", "200" }, o.fargs))
  vim.fn.setqflist({}, " ", { title = "hd " .. o.args, lines = files, efm = "%f" })
  vim.cmd.copen()
end, { nargs = "+" })
```

Use it as `:Hd -e lua config`. With fzf-lua: `require("fzf-lua").fzf_exec("hd --dmenu -c -l 2000 -e lua config")`.

### Shell

```sh
cdh() { cd "$(hd --dmenu -t d "$@" | fzf)"; }   # jump to a folder
vh()  { nvim "$(hd --dmenu "$@" | fzf)"; }      # edit a file
```

## systemd setup (Linux)

Socket activation starts the helper on the first query. Copy the two units that ship with `hyperdrive-helper` into `~/.config/systemd/user/`.

`hyperdrive-helper.socket`:

```ini
[Unit]
Description=Hyperdrive Instant File Search Helper Socket

[Socket]
ListenStream=%t/hyperdrive/hyperdrive.sock
DirectoryMode=0700
SocketMode=0600
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
```

`hyperdrive-helper.service`:

```ini
[Unit]
Description=Hyperdrive Instant File Search Helper
Requires=hyperdrive-helper.socket
After=hyperdrive-helper.socket

[Service]
Type=simple
ExecStart=/usr/bin/hyperdrive-helper serve --root %h --cache-dir %C/ca.talk2me.fastfinder/hyperdrive --systemd
Restart=on-failure
RestartSec=1
NoNewPrivileges=yes
PrivateTmp=yes
LimitNOFILE=65536

[Install]
WantedBy=default.target
```

Change `ExecStart` if the helper lives somewhere else. Then enable the socket:

```sh
systemctl --user daemon-reload
systemctl --user enable --now hyperdrive-helper.socket
hd doctor
```

## How hd finds the helper

`hd` tries these in order and uses the first that answers:

1. `$HYPERDRIVE_SOCK`, when set. `hd` does not fall back if it fails.
2. `$XDG_RUNTIME_DIR/hyperdrive/hyperdrive.sock` (or `/tmp/hyperdrive-$UID/hyperdrive.sock` without `XDG_RUNTIME_DIR`).
3. The endpoint published in `~/.cache/ca.talk2me.fastfinder/hyperdrive-endpoint.json` by a running helper (for example the FastFinder app on macOS).
4. Otherwise it starts `hyperdrive-helper` itself: `$HYPERDRIVE_HELPER`, then the folder of `hd`, then `PATH`, then `/usr/local/bin` and `/usr/bin`.

`hd` refuses a socket owned by another user.

## Troubleshooting

| # | Symptom | Fix |
|---|---------|-----|
| 1 | `hyperdrive-helper is not running and its binary was not found` | Install `hyperdrive-helper` on `PATH`, set `HYPERDRIVE_HELPER`, or enable the systemd socket. |
| 2 | `cannot connect to HYPERDRIVE_SOCK` | Unset `HYPERDRIVE_SOCK` or point it at a live socket. |
| 3 | `... did not answer within 3s` | Run `hd doctor`. Check `journalctl --user -u hyperdrive-helper`. |
| 4 | A dotfile is missing | Add `-H`, or scope into the dot folder with `-d`. |
| 5 | Results look incomplete right after start | The first index build is running. `hd status` shows coverage. `hd` waits up to 10s unless you pass `--no-wait`. |
| 6 | `invalid extension` | Pass the bare extension: `-e rs`, not `-e '*.rs'`. Use `-g '*.rs'` for globs. |
| 7 | `helper socket belongs to another user` | Another user's helper owns the path. Set `XDG_RUNTIME_DIR` correctly or use your own `HYPERDRIVE_SOCK`. |

## License

MIT.
