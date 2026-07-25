# pinentry-op

`pinentry-op` is a small [pinentry](https://www.gnupg.org/related_software/pinentry/index.html) implementation for `gpg-agent`. It receives the key-specific cache identifier that `gpg-agent` sends with `SETKEYINFO`, finds the 1Password item whose custom **`Keygrip`** field matches it, and returns that item's **`Passphrase`** field. The item title is free text and is never used for lookup. It deliberately uses the installed [1Password CLI (`op`)](https://developer.1password.com/docs/cli/) rather than a 1Password SDK.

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
| `SETKEYINFO <keygrip>` | agent -> pinentry-op | The opaque key-specific cache ID. It is matched exactly against each item's custom `Keygrip` field in the selected vault. |
| `SETTITLE`, `SETDESC`, `SETPROMPT`, `SETERROR` | agent -> pinentry-op | Human-facing context; accepted and retained, but never sent to 1Password. |
| `GETPIN` | agent -> pinentry-op | Lists items in the selected vault, reads their fields, and selects the sole item whose `Keygrip` field equals `<keygrip>`. |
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

Optionally restrict the lookup to a dedicated vault, for example `GPG`, by setting the pinentry process environment:

```sh
export PINENTRY_OP_VAULT=GPG
```

If `PINENTRY_OP_VAULT` is unset, `pinentry-op` searches every vault accessible to `op`; the same Keygrip must then occur globally only once. For each secret key, create a **Password** item in the selected vault. Its title is a free human-facing label, for example `Alice Example – Signing key`; it is not part of the lookup. Add these six custom fields with labels and types exactly as shown:

1. Find the keygrip: `gpg --with-keygrip --list-secret-keys`.
2. Add **`Name`** (Text): the GPG key owner's name.
3. Add **`Description`** (Text): a human-facing description of the key's purpose.
4. Add **`User ID`** (Text): the GPG user ID, such as `Alice Example <alice@example.test>`.
5. Add **`Keygrip`** (Text): the keygrip exactly, without a `0x` prefix or whitespace. This is the required lookup field.
6. Add **`Passphrase`** (Password): the GPG key passphrase. This is the only field returned to `gpg-agent`.

Example:

```
Vault: GPG
Item category: Password
Title: Alice Example – signing key
Custom field (Text): Name = Alice Example
Custom field (Text): Description = OpenPGP signing key for developer work
Custom field (Text): User ID = Alice Example <alice@example.test>
Custom field (Text): Keygrip = 0123456789ABCDEF0123456789ABCDEF01234567
Custom field (Password): Passphrase = <the GPG key passphrase>
```

`Keygrip` is the lookup key and its label is case-sensitive. The program scans the configured vault—or, when no vault is configured, every vault accessible to `op`—for an exact field match. It refuses zero or multiple matches, and never uses the item title, `Name`, `Description`, or `User ID` to choose a key. Those fields are retained solely as useful GPG metadata.

`gpg-agent` inherits its environment from the process that starts it. On a desktop system, export optional `PINENTRY_OP_VAULT` and `PINENTRY_OP_BINARY` from the appropriate login/session environment, then restart the agent. If `PINENTRY_OP_VAULT` is unset, all accessible vaults are searched; the CLI command defaults to `op` on `PATH`.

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

Then decrypt or sign with a protected secret key. If `op` needs authentication, it will use its normal 1Password authentication path. For diagnosis, inspect an item by its title or ID with `op item get '<item>' --vault GPG --format json`; to verify which vaults will be searched, use `op vault list --format json`. Never paste item output into a ticket or terminal log because it can contain the passphrase.

## Development and releases

```sh
go test ./...
go vet ./...
```

Pushing a pull request runs tests and vet. Pushing a version tag such as `v0.1.0` produces six archives and attaches them to a GitHub Release. The workflow grants only `contents: write` for release attachment creation.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
