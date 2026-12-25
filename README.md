# zotp

Generate 2FA one-time codes from your terminal without leaking secrets into shell history, losing
[`otpauth://`](https://github.com/google/google-authenticator/wiki/Key-Uri-Format) metadata, or
pulling in third-party dependencies. Written in Zig `0.17.1` for
[RFC 6238 TOTP](https://datatracker.ietf.org/doc/html/rfc6238) accounts stored in JSON, licensed
under [MIT](LICENSE).

```console
$ zotp
                          prev      curr      next      ttl
Example:alice@google.com  683156    156733    125992    25s
Work GitHub               763709    464755    090885    25s
AWS:prod-admin            37636351  22724060  02828057  25s
Cloudflare                863255    150627    163856    25s

$ zotp code aws -c
22724060
```

## Why zotp

`zotp` started as a Zig rewrite of [`gauth`](https://github.com/pcarrier/gauth) to fix a few
recurring rough edges in terminal TOTP tools:

- **Zero dependencies, small static binary:** Uses only the Zig standard library (`std.crypto`,
  `std.json`, OS TTY syscalls) and builds to ~266 KB with `ReleaseSmall` on Linux.
- **Lossless JSON storage:** Paste `otpauth://` URIs directly into `accounts.json` — issuer names,
  custom parameters (like `image` or `color`), and structured entries are preserved verbatim across
  reads and writes, and issuers stay visible in output (`Example:alice@google.com`).
- **Secret hygiene by default:** `zotp add` rejects secrets passed in `argv` (prompting
  interactively or reading from stdin instead), password prompts write to `stderr` so
  `zotp code <query> | wl-copy` stays clean, sensitive buffers are wiped via
  `std.crypto.secureZero`, and config updates write atomically with `0600` permissions on POSIX.
- **Predictable CLI ergonomics:** Explicit subcommands (`code`, `list`, `add`, `remove`, `export`),
  per-row `ttl` countdowns in seconds, refusal on ambiguous queries instead of silently matching
  multiple accounts, and tab completion for Fish, Bash, Zsh, and PowerShell.

**What `zotp` does not do:** It is TOTP-only (SHA-1, SHA-256, SHA-512). If you need counter-based
HOTP, QR code scanning/generation, cloud sync, or a general password vault, use `oathtool`,
[`pass-otp`](https://github.com/tadfisher/pass-otp), or a dedicated authenticator instead.

## Install

Build from source with Zig `0.17.1` (if you use `anyzig`, it picks `0.17.1` automatically from
[build.zig.zon](build.zig.zon); no prebuilt release binaries yet).

From the cloned repository, build and install into `~/.local/bin` (ensure `~/.local/bin` is on your
`PATH`, or omit `--prefix` to build `./zig-out/bin/zotp`):

```sh
zig build -Doptimize=ReleaseSmall --prefix ~/.local
```

Verify the install and try it against the bundled sample file in
[testdata/accounts.json](testdata/accounts.json):

```sh
zotp --version
# zotp 0.3.0

ZOTP_ACCOUNTS=testdata/accounts.json zotp
```

Add your first real account interactively (creates `~/.config/zotp/accounts.json` with `0600`
permissions):

```sh
zotp add
zotp
```

Run tests or cross-compile for Linux, macOS, and Windows:

```sh
zig build test
zig build -Doptimize=ReleaseSmall -Dtarget=x86_64-linux-musl
zig build -Doptimize=ReleaseSmall -Dtarget=aarch64-linux-musl
zig build -Doptimize=ReleaseSmall -Dtarget=aarch64-macos
zig build -Doptimize=ReleaseSmall -Dtarget=x86_64-windows
```

## Usage

```text
Usage: zotp [command] [args]

Commands:
  (default)             Show TOTP table (prev, curr, next) with countdown
  code [-c] [-w[SECS]] <query>
                        Print bare current TOTP code
                        -c, --copy  Also copy it to the clipboard
                        -w[SECS], --wait[=SECS]
                                    If it expires in under SECS seconds (default 2),
                                    wait for the next code
  list [--names]        List configured accounts (without codes or secrets)
  add                   Add a new account (interactive prompt or stdin; never via argv)
  remove <query>        Remove a matching account (with confirmation)
  export [query]        Print otpauth:// URI(s) for all or matching accounts

Options:
  -h, --help            Show help message
  --version             Show version
```

`<query>` matches case-insensitively as a substring against display label, `alias`, `issuer`, and
`account` (an exact match breaks ties when multiple entries match).

Common invocations:

```sh
# Print all TOTP codes with per-row TTL countdown
zotp

# Print a bare code and copy it to the clipboard (wl-copy, xclip, xsel, pbcopy, clip.exe, or $ZOTP_CLIP_COPY)
zotp code -c github

# If the code has less than 2 seconds left, wait and print the next one instead
zotp code -w github

# Same, but with a custom threshold of 5 seconds (attach the value: -w5 or --wait=5)
zotp code -w5 github

# Or pipe the bare code yourself (no trailing newline; password prompts go to stderr)
zotp code github | wl-copy

# Add interactively (accepts otpauth:// URI, issuer:secret, or manual Issuer + Secret)
zotp add

# Pipe a copied otpauth:// URI or issuer:secret from clipboard/file without shell history
wl-paste | zotp add

# List configured account labels without showing codes or secrets
zotp list

# Export otpauth:// URIs (all or filtered)
zotp export
zotp export github

# Confirm and remove a single matching account
zotp remove github
```

## Configuration & Encryption

`accounts.json` path lookup order:

1. `$ZOTP_ACCOUNTS`
2. `$XDG_CONFIG_HOME/zotp/accounts.json`
3. `~/.config/zotp/accounts.json` (Windows: `%APPDATA%\zotp\accounts.json`, then
   `%USERPROFILE%\.config\zotp\accounts.json`)

The file is a top-level JSON array accepting raw `otpauth://` URI strings, `{ "uri", "alias" }`
objects, or structured entries requiring `"issuer"` and `"secret"` (see
[testdata/accounts.json](testdata/accounts.json)):

```json
[
  "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
  {
    "uri": "otpauth://totp/GitHub:crabvk?secret=ABCDEFGH&issuer=GitHub",
    "alias": "Work GitHub"
  },
  {
    "issuer": "AWS",
    "account": "prod-admin",
    "secret": "AAAQEAYEAUDAOCAJ",
    "algorithm": "SHA512",
    "digits": 8,
    "period": 30
  },
  {
    "issuer": "Cloudflare",
    "secret": "AEBAGBAFAYDQQCIK"
  }
]
```

### Whole-file encryption

`zotp` detects and decrypts OpenSSL-encrypted `accounts.json` files (`Salted__` AES-128-CBC with
SHA-256 key derivation):

```sh
openssl enc -aes-128-cbc -md sha256 -in accounts.json -out ~/.config/zotp/accounts.json
chmod 600 ~/.config/zotp/accounts.json
```

When encrypted, `zotp` prompts once on `stderr` with terminal echo disabled and re-encrypts with a
fresh random 8-byte salt on `add` and `remove`.

> [!NOTE] This encryption format matches `gauth` and `openssl enc -aes-128-cbc -md sha256`
> (`EVP_BytesToKey` single-pass SHA-256 without authentication). Use a strong passphrase and rely on
> full-disk encryption as your primary layer of protection.

## Shell Completions

Completion scripts live in `completions/` and complete subcommands, flags, and account labels via
`zotp list --names` (which silently returns nothing if `accounts.json` is encrypted so `<Tab>` never
blocks on a password prompt):

- **Fish:** `cp completions/zotp.fish ~/.config/fish/completions/zotp.fish`
- **Bash:** `source /path/to/zotp/completions/zotp.bash` (or copy to
  `~/.local/share/bash-completion/completions/zotp`)
- **Zsh:** `cp completions/_zotp ~/.zsh/completions/_zotp` (with `~/.zsh/completions` in `$fpath`
  before `compinit`)
- **PowerShell:** add `. /path/to/zotp/completions/zotp.ps1` to your `$PROFILE`

## Status & License

`zotp` is an early release (`v0.3.0`), actively maintained and used daily. The subcommand interface
and `accounts.json` schema are stable for TOTP use; future ideas include optional display
preferences and modern authenticated encryption.

Licensed under the [MIT License](LICENSE).
