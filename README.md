# pinentry-op

`pinentry-op` is a small [pinentry](https://www.gnupg.org/related_software/pinentry/index.html) implementation for `gpg-agent`. It receives the key-specific cache identifier that `gpg-agent` sends with `SETKEYINFO`, uses it as the title of an item in 1Password, and returns that item's `passphrase` field. It deliberately uses the installed [1Password CLI (`op`)](https://developer.1password.com/docs/cli/) rather than a 1Password SDK.

> **Security model.** The GPG passphrase is still released to `gpg-agent`, as it must be to unlock the secret key. `pinentry-op` does not log it, put it in command arguments, or persist it. `op` remains responsible for the user's 1Password authentication and any desktop-app integration. Review this model before enabling unattended or service-account use.

## Architecture

```
 gpg / git / mail client
          |
          | request secret-key operation
          v
      +-----------+   Assuan over stdin/stdout   +-------------+
      | gpg-agent | ---------------------------> | pinentry-op |
      +-----------+  SETKEYINFO, SETDESC, GETPIN +-------------+
           ^                                             |
           |        D <escaped passphrase>; OK           | op item get
           +---------------------------------------------+
                                                         v
                                              +---------------------+
                                              | 1Password CLI (op)  |
                                              +---------------------+
                                                         |
                                                         v
                                              +---------------------+
                                              | 1Password vault/item|
                                              +---------------------+
```

The wire protocol is [Assuan](https://www.gnupg.org/documentation/manuals/assuan.pdf), the line-oriented IPC protocol used by GnuPG components. Its [protocol description](https://www.gnupg.org/documentation/manuals/assuan/Description-of-the-Assuan-protocol.html) defines `OK`, `ERR`, and `D` status/data lines and percent escaping.

For this application, `gpg-agent` starts the program and the following exchange is relevant:

| Message | Direction | Meaning in `pinentry-op` |
| --- | --- | --- |
| `OK Pleased to meet you` | pinentry-op -> agent | Initial Assuan greeting. |
| `OPTION ...` | agent -> pinentry-op | Session/UI context such as `ttyname`; accepted for compatibility. |
| `SETKEYINFO <keygrip>` | agent -> pinentry-op | The opaque key-specific cache ID. It is used verbatim as the 1Password item title. |
| `SETTITLE`, `SETDESC`, `SETPROMPT`, `SETERROR` | agent -> pinentry-op | Human-facing context; accepted and retained, but never sent to 1Password. |
| `GETPIN` | agent -> pinentry-op | Triggers `op item get <keygrip> --vault <vault> --format json`. |
| `D <percent-escaped passphrase>` then `OK` | pinentry-op -> agent | Supplies the passphrase as Assuan data and completes the request. |
| `ERR ...` | pinentry-op -> agent | A lookup/authentication error; the agent treats the pinentry request as failed. |
| `BYE` | agent -> pinentry-op | Closes the session. |

`SETKEYINFO` is an opaque value supplied by GnuPG (normally the keygrip), not necessarily a user-visible OpenPGP fingerprint. Do not substitute a fingerprint unless the agent actually sends it. You can inspect the keygrip with `gpg --with-keygrip --list-secret-keys`.

## Install

### Prerequisites

- GnuPG with `gpg-agent`
- 1Password desktop/CLI installed and signed in; verify `op account list`
- A release binary for your OS and CPU from the repository's **Releases** page

The release workflow builds the desktop platforms supported by 1Password: macOS, Linux, and Windows, each for `amd64` and `arm64`. Linux and Windows builds are statically linked (`CGO_ENABLED=0`). macOS does not support fully static executables; its builds are CGO-free Go executables with no Go shared-library dependency.

Download the archive matching `uname -s` and `uname -m`, verify any published checksums/signatures, and place the executable somewhere stable. Do not put it in a temporary download directory: `gpg-agent` needs the path after reboot.

**macOS (Intel / Apple silicon)**

```sh
sudo install -m 0755 pinentry-op /usr/local/bin/pinentry-op
```

On Apple silicon, `/opt/homebrew/bin/pinentry-op` is also a conventional choice.

**Linux (amd64 / arm64)**

```sh
sudo install -m 0755 pinentry-op /usr/local/bin/pinentry-op
```

**Windows (amd64 / arm64)**

Extract `pinentry-op.exe` to a permanent directory such as `C:\\Program Files\\pinentry-op\\pinentry-op.exe`. Configure the absolute path in `gpg-agent.conf` (shown below, with Windows path syntax accepted by your GnuPG installation) and restart the agent. Make sure `op.exe` is available in the agent's `PATH`, or set `PINENTRY_OP_BINARY` to its absolute path before starting `gpg-agent`.

## Configure 1Password

Create a dedicated vault, for example `GPG`, and set the pinentry process environment to select it:

```sh
export PINENTRY_OP_VAULT=GPG
```

For each secret key:

1. Find the keygrip: `gpg --with-keygrip --list-secret-keys`.
2. Create a **Password** item in the selected vault.
3. Set its **title** to the keygrip exactly, without a `0x` prefix or whitespace.
4. Add a concealed custom field with the exact label **`passphrase`**, whose value is the GPG key passphrase.

Example:

```
Vault: GPG
Item category: Password
Title: 0123456789ABCDEF0123456789ABCDEF01234567
Custom field (concealed): passphrase = <the GPG key passphrase>
```

The title is the lookup key. It must be unique in the chosen vault. The program intentionally does not try fuzzy matching or fall back to another item.

`gpg-agent` inherits its environment from the process that starts it. On a desktop system, export `PINENTRY_OP_VAULT` and optional `PINENTRY_OP_BINARY` from the appropriate login/session environment, then restart the agent. If unset, the vault defaults to `Private` and the CLI command defaults to `op` on `PATH`.

## Configure gpg-agent

Edit `~/.gnupg/gpg-agent.conf` and point `pinentry-program` at the absolute installed path:

```conf
pinentry-program /usr/local/bin/pinentry-op
```

Restart the agent so it reads the new configuration:

```sh
gpgconf --kill gpg-agent
gpgconf --launch gpg-agent
```

Then decrypt or sign with a protected secret key. If `op` needs authentication, it will use its normal 1Password authentication path. For diagnosis, run `op item get '<keygrip>' --vault GPG --format json` manually; never paste its output into a ticket or terminal log because it can contain the passphrase.

## Development and releases

```sh
go test ./...
go vet ./...
```

Pushing a pull request runs tests and vet. Pushing a version tag such as `v0.1.0` produces six archives and attaches them to a GitHub Release. The workflow grants only `contents: write` for release attachment creation.

## License

MIT. See [LICENSE](LICENSE).
