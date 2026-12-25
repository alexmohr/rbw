# rbw

This is an unofficial command line client for
[Bitwarden](https://bitwarden.com/). Although Bitwarden does come with its own
[command line client](https://help.bitwarden.com/article/cli/), it is
limited by being stateless - to use it, you're required to manually lock and
unlock the client, and pass the temporary keys around in environment variables,
which makes it very difficult to use. `rbw` avoids this problem by
maintaining a background process which is able to hold the keys in memory,
similar to the way that `ssh-agent` or `gpg-agent` work. This allows the client
to be used in a much simpler way, with the background agent taking care of
maintaining the necessary state.

## Maintenance

I consider `rbw` to be essentially feature-complete for me at this point. While
I still use it on a daily basis, and will continue to fix regressions as they
occur, I am unlikely to spend time implementing new features on my own. If you
would like to see new functionality in `rbw`, I am more than happy to review
and merge pull requests implementing those features.

## Installation

### Arch Linux

`rbw` is available in the [extra
repository](https://archlinux.org/packages/extra/x86_64/rbw/).
Alternatively, you can install
[`rbw-git`](https://aur.archlinux.org/packages/rbw-git/) from the AUR, which
will always build from the latest master commit.

### Debian/Ubuntu

`rbw` is officially packaged for Debian as
[`rust-rbw`](https://tracker.debian.org/pkg/rust-rbw) and is available in
testing (forky). You can install it using `sudo apt install rbw`.

Alternatively, you can download a Debian package from
[https://git.tozt.net/rbw/releases/deb/
](https://git.tozt.net/rbw/releases/deb/). The packages are signed by
[`minisign`](https://github.com/jedisct1/minisign), and can be verified using
the public key `RWTM0AZ5RpROOfAIWx1HvYQ6pw1+FKwN6526UFTKNImP/Hz3ynCFst3r`.

### Fedora/EPEL

`rbw` is available in [Fedora and EPEL 9](https://bodhi.fedoraproject.org/updates/?packages=rust-rbw)
(for RHEL and compatible distributions).

You can install it using `sudo dnf install rbw`.

### Homebrew

`rbw` is available in the [Homebrew repository](https://formulae.brew.sh/formula/rbw). You can install it via `brew install rbw`.

### Nix

`rbw` is available in the
[NixOS repository](https://search.nixos.org/packages?show=rbw). You can try
it out via `nix-shell -p rbw`.

### Alpine

`rbw` is available in the [community repository](https://pkgs.alpinelinux.org/packages?name=rbw). You can install it with `apk add rbw`.

### Other

With a working Rust installation, `rbw` can be installed via `cargo install
--locked rbw`. This requires that the
[`pinentry`](https://www.gnupg.org/related_software/pinentry/index.en.html)
program is installed (to display password prompts).

## Configuration

Configuration options are set using the `rbw config` command. Available
configuration options:

* `email`: The email address to use as the account name when logging into the
  Bitwarden server. Required.
* `sso_id`: The SSO organization ID. Defaults to regular login process if unset.
* `base_url`: The URL of the Bitwarden server to use. Defaults to the official
  server at `https://api.bitwarden.com/` if unset.
* `identity_url`: The URL of the Bitwarden identity server to use. If unset,
  will use the `/identity` path on the configured `base_url`, or
  `https://identity.bitwarden.com/` if no `base_url` is set.
* `ui_url`: The URL of the Bitwarden UI to use. If unset,
  will default to `https://vault.bitwarden.com/`.
* `notifications_url`: The URL of the Bitwarden notifications server to use.
  If unset, will use the `/notifications` path on the configured `base_url`,
  or `https://notifications.bitwarden.com/` if no `base_url` is set.
* `lock_timeout`: The number of seconds to keep the master keys in memory for
  before requiring the password to be entered again. Defaults to `3600` (one
  hour).
* `sync_interval`: `rbw` will automatically sync the database from the server
  at an interval of this many seconds, while the agent is running. Setting
  this value to `0` disables this behavior. Defaults to `3600` (one hour).
* `pinentry`: The
  [pinentry](https://www.gnupg.org/related_software/pinentry/index.html)
  executable to use. Defaults to `pinentry`.
* `touch_id`: Set to `true` to unlock with Touch ID instead of the master
  password. Only on macOS. Defaults to `false`. See "Touch ID" below.

### Touch ID

On a Mac with Touch ID, `rbw config set touch_id true` lets a fingerprint
unlock the agent. The next time you type the master password, the agent
encrypts the vault key to a new key in the Secure Enclave, which only works
after a fingerprint match, and stores the result next to the local copy of the
vault. The master password itself is not stored.

If you cancel the Touch ID dialog, or it can't be used (for example because
the lid is closed), the agent asks for the master password through `pinentry`.
Adding or removing a fingerprint makes the stored key unusable; the next unlock
with the master password replaces it. `rbw config unset touch_id` and `rbw
purge` delete it.

A fingerprint only unlocks the agent. Entries with master password reprompt
still ask for the master password, also right after unlocking with Touch ID.

The enclave key is not tied to `rbw-agent`: something running as you can read
the stored file and show a Touch ID dialog of its own, and if you approve that,
it has the vault key. Look at what the dialog says before you touch the sensor.

### Master password reprompt

While the agent is unlocked, anything running as you can read your entries
through it. For an entry that has "master password reprompt" enabled in
Bitwarden, `rbw-agent` asks for the master password again, through
`pinentry`, before it releases a secret. Names, usernames, URIs, folders and
ssh public keys are still released without asking. Everything else in the
entry (passwords, TOTP secrets, notes, custom fields, cards, identities, ssh
private keys, password history) is a secret. The agent also asks for any
encrypted value that it has not seen in a sync of its own. Before it asks about
such a value, it syncs once, at most once a minute, in case the value comes
from a sync that it could not take in, such as one that happened while it was
locked and before it was stopped.

The prompt names the entry and the program that asked. An answer covers the
other secrets of the same entry for the same process for ten seconds, so
that `rbw get --full` asks once. When a command first made you type
the master password to unlock the agent, that also covers the first such
entry the command reads. `rbw search` does not look at the notes and custom
fields of these entries.

Signing with an ssh key from the vault does not ask, because the key does not
leave the agent: see "SSH Agent" below.

`rbw reprompt <name>` turns the setting on. Nothing is decrypted for this
except what is needed to find the entry (names, usernames, URIs and folders),
and the rest of the entry is sent back to the server as it was. For an entry
of an organization, the setting applies to all of its members. Turning it off
is only possible in the official clients.

To recognize these entries, the agent keeps a record of what it has seen in
its syncs, authenticated with a key derived from your master key. It is
created at `rbw login`. If it is missing or was changed, the agent refuses to
unlock until you run `rbw purge` and `rbw login` again; this is also needed
once after upgrading from a version without this feature.

What this does not protect against: something running as you can replace the
`rbw-agent` binary, the `pinentry` program or the agent's socket, or show a
prompt of its own. It can also read the access token from the cache directory
and use it to change what is stored on the server, including turning off
master password reprompt for an entry. The process name in the prompt is a
hint, not a proof, and so is the text after "Requested" when unlocking: it is
what the program says it wants.

### Pinning settings

Anything running as you can change the values from `rbw config`. The ones
below can be pinned in `/etc/rbw/policy.json`. The file and its directory
must be owned by root and not be writable by anyone else, or `rbw` refuses to
work. The file is optional, and so are all keys:

```json
{
  "base_url": "https://vault.example.com",
  "pinentry": "/opt/homebrew/bin/pinentry-mac"
}
```

The keys are `base_url`, `identity_url`, `ui_url`, `notifications_url` and
`pinentry`. When set, they replace the values from `rbw config`.

### Profiles

`rbw` supports different configuration profiles, which can be switched
between by using the `RBW_PROFILE` environment variable. Setting it to a name
(for example, `RBW_PROFILE=work` or `RBW_PROFILE=personal`) can be used to
switch between several different vaults - each will use its own separate
configuration, local vault, and agent.

## Usage

Commands can generally be used directly, and will handle logging in or
unlocking as necessary. For instance, running `rbw ls` will run `rbw unlock` to
unlock the password database before generating the list of entries (but will
not attempt to log in to the server), `rbw sync` will automatically run `rbw
login` to log in to the server before downloading the password database (but
will not unlock the database), and `rbw add` will do both.

Logging into the server and unlocking the database will only be done as
necessary, so running `rbw login` when you are already logged in will do
nothing, and similarly for `rbw unlock`. If necessary, you can explicitly log
out by running `rbw purge`, and you can explicitly lock the database by running
`rbw lock` or `rbw stop-agent`.

When a command has to unlock the database, the prompt says what it was asked to
do, such as `Requested: get "example.com"`, and so do the prompts for the
secrets that the same command reads afterwards. A plain `rbw unlock` has
nothing to show there, so scripts should call the command they need directly
instead of running `rbw unlock` first.

`rbw help` can be used to get more information about the available
functionality.

Run `rbw get <name>` to get your passwords. If you also want to get the username
or the note associated, you can use the flag `--full`. You can also use the flag
`--field={field}` to get whatever default or custom field you want. The `--raw`
flag will show the output as JSON. In addition to matching against the name,
you can pass a UUID as the name to search for the entry with that id, or a
URL to search for an entry with a matching website entry.

`rbw edit <name> --field={field}` changes a custom field, or adds it as a hidden
field. It opens an editor, or reads the value from standard input in a script.
`rbw remove <name> --field={field}` removes a custom field and keeps the rest of
the entry. The value of a hidden field stays in the password history, which
`rbw history <name>` shows.

*Note to users of the official Bitwarden server (at bitwarden.com)*: The
official server has a tendency to detect command line traffic as bot traffic
(see [this issue](https://github.com/bitwarden/cli/issues/383) for details). In
order to use `rbw` with the official Bitwarden server, you will need to first
run `rbw register` to register each device using `rbw` with the Bitwarden
server. This will prompt you for your personal API key which you can find using
the instructions [here](https://bitwarden.com/help/article/personal-api-key/).

### SSH Agent

`rbw-agent` includes a built-in SSH agent for signing SSH authentication
challenges directly. To use it, ensure that rbw is running (in order to make
it start handling ssh agent requests), and then point your SSH client to the
SSH agent socket:

```sh
rbw unlock
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rbw/ssh-agent-socket"
```

If you're using a profile, the socket will be located at
`"XDG_RUNTIME_DIR/rbw-<profile>/ssh-agent-socket"`. Without
`XDG_RUNTIME_DIR`, such as on macOS, it is
`"${TMPDIR%/}/rbw-$(id -u)/ssh-agent-socket"`.

`rbw add --ssh-key <name>` adds a key from standard input and prints its public
key. It must have no passphrase:

```sh
rbw add --ssh-key laptop < id_ed25519
rbw reprompt laptop
```

With master password reprompt, reading the private key needs the master
password, but signing with it does not: while the agent is unlocked, anything
running as you can sign, as with `ssh-agent`. Each signature restarts the lock
timeout. When the agent is locked, `ssh` waits until you unlock it.

The agent offers every ssh key in the vault. To use only one of them, save its
public key and name it in `~/.ssh/config`:

```
Host *
  IdentitiesOnly yes
  IdentityFile ~/.ssh/laptop.pub
```

### 2FA support

`rbw` supports the following 2FA mechanisms :

* Email
* Authenticator App
* Yubico OTP security key (https://support.yubico.com/hc/en-us/articles/360013712639-Testing-Yubico-OTP)

WebAuthn / Passkey and Duo security are unsupported 2FA mechanisms.

If you use only unsupported 2FA mechanism, you need to add a supported 2FA
mechanism on your bitwarden account to use rbw. It allows you to use rbw
with a supported mechanism, and use other clients with you preferred
2FA mechanism.

## Related projects

* [rofi-rbw](https://github.com/fdw/rofi-rbw): A rofi frontend for Bitwarden
* [bw-ssh](https://framagit.org/Glandos/bw-ssh/): Manage SSH key passphrases in Bitwarden
* [rbw-menu](https://github.com/rbuchberger/rbw-menu): Tiny menu picker for rbw
* [ulauncher-rbw](https://0xacab.org/varac-projects/ulauncher-rbw): [Ulauncher](https://ulauncher.io/) rbw extension
* [fuzzel-rbw](https://github.com/sammhansen/fuzzel-rbw): A fuzzel frontend for Bitwarden
