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

### Release archives of this fork

The [releases of this fork](https://github.com/alexmohr/rbw/releases) are
meant to be installed where only root can write, so that something running as
you can't replace the programs that see the master password. Their `rbw` only
starts `/usr/local/bin/rbw-agent` (see "Fixed path of the agent" below).

| Archive                                           | For                     |
|---------------------------------------------------|-------------------------|
| `rbw-<version>-x86_64-unknown-linux-musl.tar.gz`  | Linux on x86_64, static |
| `rbw-<version>-aarch64-apple-darwin.tar.gz`       | macOS on Apple silicon  |

Each has a directory of the same name with `bin/rbw` and `bin/rbw-agent`. The
macOS one also has `libexec/rbw/pinentry-mac.app`, which loads only libraries
of the system, and the licenses of what it is built from. The macOS programs
are signed ad hoc with the hardened runtime, not by an Apple developer. They
are cross compiled on an Intel machine and not run before they are released.

#### Verify

Download the archive with the [GitHub CLI](https://cli.github.com/), copy it
into a directory that only root can write to, and check the copy, so that it
can't be swapped after the check:

```sh
tag=v1.17.0  # the release you want
name=rbw-${tag#v}-aarch64-apple-darwin  # the archive, without .tar.gz
gh release download "$tag" -R alexmohr/rbw -p "$name.tar.gz"
dir=$(sudo mktemp -d /tmp/rbw.XXXXXX)
sudo cp "$name.tar.gz" "$dir/"
sudo chmod 755 "$dir"
sudo chmod 644 "$dir/$name.tar.gz"
gh attestation verify "$dir/$name.tar.gz" -R alexmohr/rbw \
    --signer-workflow alexmohr/rbw/.github/workflows/release.yaml \
    --source-ref "refs/tags/$tag"
```

Continue only if this succeeds. It shows that the release workflow of this
repository built the archive from that tag. `SHA256SUMS` in the release only
helps to notice a broken download. The check runs as you, so something that
already controls your account can fake its result.

#### Install

`/usr/local`, `/usr/local/bin` and, if it exists, `/usr/local/libexec` have to
belong to root and not be writable by others. Some installations of Homebrew
change that:

```sh
ls -ld /usr/local /usr/local/bin /usr/local/libexec
```

Then, in the same shell as above:

```sh
sudo tar -xzf "$dir/$name.tar.gz" --no-same-owner -C "$dir"
sudo mkdir -p /usr/local/bin
sudo install -m 755 "$dir/$name/bin/rbw" "$dir/$name/bin/rbw-agent" \
    /usr/local/bin/
```

On macOS, also install `pinentry-mac`:

```sh
sudo mkdir -p /usr/local/libexec/rbw
sudo rm -rf /usr/local/libexec/rbw/pinentry-mac.app
sudo cp -R "$dir/$name/libexec/rbw/pinentry-mac.app" /usr/local/libexec/rbw/
sudo chmod -R u=rwX,go=rX /usr/local/libexec/rbw
```

Pin `pinentry` in `/etc/rbw/policy.json`, or `rbw config` can still point the
agent at another program. On Linux, use the `pinentry` of your distribution,
such as `/usr/bin/pinentry`. This replaces an existing policy file:

```sh
sudo mkdir -p /etc/rbw
sudo tee /etc/rbw/policy.json <<'JSON'
{
  "pinentry": "/usr/local/libexec/rbw/pinentry-mac.app/Contents/MacOS/pinentry-mac"
}
JSON
sudo chmod 755 /etc/rbw
sudo chmod 644 /etc/rbw/policy.json
sudo rm -rf "$dir"
rbw stop-agent
```

Remove other installations of `rbw`, such as the one of Homebrew or in
`~/.cargo/bin`, and check that `command -v rbw` says `/usr/local/bin/rbw`.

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
* `yubikey`: Set to `true` to unlock with a YubiKey instead of the master
  password. Needs a build with the `yubikey` feature. Defaults to `false`. See
  "YubiKey" below.
* `phone_unlock`: Set to `true` to also be able to unlock with an approval in
  the Bitwarden app on your phone. Defaults to `false`. See "Unlocking with
  your phone" below.
* `ssh_keys`: The SHA256 fingerprints of the ssh keys that the ssh agent may
  use on this computer, separated by commas. Defaults to every key in the
  vault if unset. See "SSH Agent" below.
* `ssh_confirm_keys`: The SHA256 fingerprints of the ssh keys that need a
  confirmation for every signature, separated by commas. Defaults to none. See
  "SSH Agent" below.
* `ssh_confirm_logins`: Set to `true` to confirm every ssh login, except to
  exempt machines. Defaults to `false`. See "Confirming logins" below.
* `ssh_hosts`: The names and host keys of the machines that you log in to, and
  which of them are exempt. Defaults to none. See "Confirming logins" below.

### Touch ID

On a Mac with Touch ID, `rbw config set touch_id true` lets a fingerprint
unlock the agent. The next time you type the master password, the agent
encrypts the vault key to a new key in the Secure Enclave, which only works
after a fingerprint match, and stores the result next to the local copy of the
vault. The master password itself is not stored.

If you cancel the Touch ID dialog, the agent refuses the request and asks for
nothing else. If Touch ID can't be used, for example because the lid is closed
or after too many wrong fingers, it asks for the master password through
`pinentry`. Adding or removing a fingerprint makes the stored key unusable; the
next unlock with the master password replaces it. `rbw config unset touch_id`
and `rbw purge` delete it.

A fingerprint only unlocks the agent. Entries with master password reprompt
still ask for the master password, also right after unlocking with Touch ID.

The enclave key is not tied to `rbw-agent`: something running as you can read
the stored file and show a Touch ID dialog of its own, and if you approve that,
it has the vault key. Look at what the dialog says before you touch the sensor.

### YubiKey

`rbw config set yubikey true` lets a YubiKey unlock the agent, with its FIDO2
PIN and a touch. This needs a YubiKey 5 or another security key with the FIDO2
extension `hmac-secret`, a PIN on it (`ykman fido access change-pin` sets one),
and a build with the `yubikey` feature, which is off by default:

    cargo install --locked rbw --features yubikey

The feature needs Rust 1.89 and, on Linux, `pkg-config` and the headers of
`libudev` (`libudev-dev` on Debian). It can't be built for musl, so the static
binaries don't have it, but the macOS release archive of this fork does. On
Linux, your user also needs access to the key, which the udev rules of current
distributions give to whoever is logged in locally.

The next time you type the master password with the YubiKey plugged in, the
agent asks for the PIN and for two touches. It encrypts the vault key with a
secret that only this YubiKey can calculate, and stores the result next to the
local copy of the vault. Neither the master password nor the PIN is stored.

With `touch_id` turned on too, the agent skips Touch ID for unlocking while the
YubiKey is plugged in and not set up yet, so that you get to type the master
password. To set it up right away, plug it in and run:

    rbw lock
    rbw unlock

If the YubiKey is not plugged in when you type the master password, `rbw unlock`
says so and still unlocks the agent. Plug it in and do the same again.

From then on, the agent asks for the PIN through `pinentry`, and then for a
touch. If you cancel either, it refuses the request and asks for nothing else.
If the YubiKey is not plugged in or if anything goes wrong, it asks for the
master password, so you don't need a second YubiKey as a backup. It never tries
a PIN twice, but keep in mind that the YubiKey blocks FIDO2 after 8 wrong ones
in a row.

`rbw config unset yubikey` and `rbw purge` delete the stored file. To use
another YubiKey, unset the option and set it again.

As with Touch ID, this unlocks the agent and confirms ssh signatures and logins
(see `ssh_confirm_keys` below), but entries with master password reprompt still
ask for the master password. And something running as you can read the stored
file and ask for the PIN and a touch itself, so look at what the dialog says
first.

The YubiKey has to be plugged into the computer where `rbw-agent` runs. This is
not about the two-factor login to the server, for which WebAuthn is not
supported.

Once Touch ID and the YubiKey are both set up, the agent asks for a fingerprint
first. It asks for the PIN and a touch of the YubiKey if Touch ID can't be used,
for example with the lid closed, and for the master password if the YubiKey
can't be used either. The same goes for confirming ssh signatures and logins. If
you turn on `touch_id` after the YubiKey is set up, or change your fingerprints,
unplug the YubiKey for the next unlock: only the master password sets up Touch
ID.

### Unlocking with your phone

`rbw config set phone_unlock true` lets you unlock the agent from another
device where you are logged in to Bitwarden, such as your phone, for when you
are not at the computer. It uses what the official clients call "log in with
device", so there is nothing to install, but the app has to be allowed to
notify you. It works with the official server and with servers that support
this feature, and only after `rbw login`.

Whenever the agent asks for the master password to unlock, it also sends a
request to your devices. Whichever you answer first counts. The app shows a
fingerprint phrase; approve the request only if `rbw` shows the same one, in
the password dialog and in the terminal. A different phrase means that the
request is not from this agent, or that something between it and your phone
replaced it, and approving it would give away your vault key.

The app can't show what the request is for, only the kind of device, its
address and the time. That is in the password dialog. If you didn't just start
something that needs your vault, deny the request. Requests that you don't
answer expire after 15 minutes.

With `touch_id` or `yubikey` turned on too, the agent asks for those first, and
asks the phone only if they can't be used. If you cancel their dialogs, it
refuses the request. In an ssh session it skips both. It can't tell that you are
away inside of `tmux` or `screen`: their dialogs come first there.

Like a fingerprint, an approval only unlocks the agent: entries with master
password reprompt still ask for the master password.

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
agent's socket, or show a prompt of its own. It can also replace the
`rbw-agent` binary and the `pinentry` program, unless both are installed where
only root can write to them: see "Fixed path of the agent" and "Pinning
settings" below. It can also read the access token from the cache directory
and use it to change what is stored on the server, including turning off
master password reprompt for an entry. The process names in the prompt are
hints, not a proof, and so is what the prompt says the request is for: it is
what the program says it wants.

### Pinning settings

Anything running as you can change the values from `rbw config`. The ones
below can be pinned in `/etc/rbw/policy.json`. The file and its directory
must be owned by root and not be writable by anyone else, or `rbw` refuses to
work. The file is optional, and so are all keys:

```json
{
  "base_url": "https://vault.example.com",
  "pinentry": "/usr/local/libexec/rbw/pinentry-mac.app/Contents/MacOS/pinentry-mac"
}
```

The keys are `base_url`, `identity_url`, `ui_url`, `notifications_url` and
`pinentry`. When set, they replace the values from `rbw config`.

### Fixed path of the agent

`rbw` starts the program that `RBW_AGENT` names, or else the first `rbw-agent`
in `PATH`. Both are controlled by anything running as you. For an installation
that only root can write to, set the absolute path when building:

```sh
RBW_AGENT_PATH=/usr/local/bin/rbw-agent cargo build --release --locked
```

Such an `rbw` starts exactly this program and ignores `RBW_AGENT` and `PATH`.
It only helps if you also run that `rbw`, and not another one that comes first
in your `PATH`, and if `pinentry` is pinned to a root-owned program. It does
not stop an agent that something else has already started on the socket. On
Linux, `pinentry` gets the environment of `rbw-agent`, so something like
`LD_PRELOAD` still reaches a dynamically linked `pinentry`.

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

When a command has to unlock the database, the prompt says what for and where
the request comes from:

```
Unlock the vault 'rbw' to get "example.com"

Asked for by: rbw (pid 4242)
Started by: iTerm2 > zsh > deploy.sh (bash)
```

The prompts for the secrets that the same command reads afterwards say the
same. A plain `rbw unlock` can't say what it is for, so scripts should call the
command they need directly instead of running `rbw unlock` first.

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

The agent offers every ssh key in the vault, and signs with any of them. If
several computers share the vault but each has a key of its own, limit each one
to its key:

```sh
rbw config set ssh_keys "$(rbw get --field=fingerprint laptop)"
```

The agent then neither lists the other keys nor signs with them. Separate
several fingerprints with commas. An empty value allows no key, and `rbw config
unset ssh_keys` allows every key again.

For a key that opens something important, the agent can ask you before every
signature:

```sh
rbw config set ssh_confirm_keys "$(rbw get --field=fingerprint admin)"
```

It asks for a fingerprint if `touch_id` is set up. If that can't be used, it
asks for the PIN and a touch of the YubiKey if `yubikey` is set up, and
otherwise for the master password. If you cancel, it refuses to sign. The prompt
names the key, the program that asked and the user you log in as, but not the
machine. Unlocking the agent for a signature also confirms that signature,
except from the phone. If `ssh_keys` is set too, the key has to be in both.

Changing either list needs the master password, and the prompt shows the new
list. The keys have to be in the vault. The lists are not in the config file:
the agent keeps them in its authenticated record of the vault (see "Master
password reprompt" above), and refuses to unlock if something else changed it.
If you have to start a new record with `rbw purge` and `rbw login`, set them
again. They are only for this computer, and `rbw config show` shows them while
the agent is unlocked.

What this does not protect against: something running as you can put back an
older copy of the record, which counts once the agent is started again, or
replace the programs, as described there. The lists also only limit the ssh
agent: `rbw get` can still read the private keys, so turn on master password
reprompt for those entries.

To only choose which key `ssh` offers, save its public key and name it in
`~/.ssh/config`:

```
Host *
  IdentitiesOnly yes
  IdentityFile ~/.ssh/laptop.pub
```

#### Confirming logins

With one key for many machines, `ssh_confirm_keys` asks for all of them. The
agent can instead ask by machine:

```sh
rbw config set ssh_confirm_logins true
```

It then asks before every login, in the same way as for `ssh_confirm_keys`.
`ssh_hosts` gives machines a name for the prompt, and marks those that need no
confirmation. Each entry is `name=` and the SHA256 fingerprint of a host key.
`exempt:` in front turns off the prompt, and a user in front of the name limits
the entry to that user:

```sh
rbw config set ssh_hosts "
  server=SHA256:...
  exempt:backup@server=SHA256:...
  exempt:lab=SHA256:...
"
```

Here a login to `lab` never asks. One to `server` asks unless it is as
`backup`, and the prompt says `log in to "server" as "root"`. For a machine that
is not listed, it shows the fingerprint of the host key. Entries are separated
by commas, spaces or new lines, and the whole list is replaced each time. If
several entries fit, one with a user counts more than one without, and asking
counts more than an exemption: `exempt:server` and `root@server` together ask
only for `root`.

The prompt for the master password shows the entries that are added or removed.
If they are too many, it shows only the names and how many host keys each has,
exempt ones first. To see the keys too, make the change in smaller steps.

A machine usually has several host keys, and `ssh` can choose which one is
used. List all of them. One that is missing only costs a prompt. `rbw ssh-hosts`
finds them and changes only the entries of that machine:

```sh
rbw ssh-hosts add server
rbw ssh-hosts add --exempt backup@server
rbw ssh-hosts remove server
```

`add` takes the name as you would write it for `ssh`, and looks up the address
and port in your ssh config. It never removes an entry, so after a machine got
new host keys, use `remove` first. `remove` with a user removes only the entries
for that user.

The host keys come over the network from whatever answered. `add` shows whether
they are in `known_hosts`, and adds nothing if one of them is different there.
Something running as you can change that file, so check them before you type the
master password, above all for an exempt machine. Compare them with what this
prints on the machine itself:

```sh
for key in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$key"; done
```

A machine behind another one (`ProxyJump` or `ProxyCommand`) can't be asked like
this. Pass its fingerprints with `--key`, which can be repeated.

The agent recognizes a machine by its host key, in one of two ways. With
OpenSSH 8.9 or later on both sides, the host key is part of the data that is
signed, and the server refuses a signature that was made for another one. For
other servers, such as older versions of OpenSSH or dropbear, the agent uses
what `ssh` sends it before the login: the host key and the server's signature
over the session, which the agent checks. This also needs OpenSSH 8.9 or later,
but only on the client, and the servers need no special treatment.

Every other login is one to an unknown machine, always asks and can't be
exempted: those from clients that send neither, those with a certificate for
the user or the host, and data that the agent can't read. For a server that is
only recognized by its signature, the same goes for logins that come through a
forwarded agent, and for host keys other than ed25519, ecdsa and rsa with SHA-2.

Signatures made by `ssh-keygen -Y sign`, for example for git, are not logins
and don't ask. A key in `ssh_confirm_keys` always asks, also for an exempt
machine. When a login makes you unlock the agent, that is also the confirmation
if the prompt named the machine. After the agent was started, it can only check
the list once it is unlocked. If something changed the list to show another name,
the agent refuses to unlock or asks again.

Both settings are kept like `ssh_keys`: changing them needs the master password,
and the prompt shows the new list. `rbw config unset ssh_confirm_logins` turns
this off again, and `rbw config unset ssh_hosts` empties the list.

A version of `rbw` without these settings ignores them, asks for no login, and
forgets them when it next saves its record. Before you go back to one, unset
both, which leaves the record as that version would write it. If you still want
to be asked there, set `ssh_confirm_keys`.

What this does not protect against: `ssh` can use an open connection again
(`ControlMaster`), and only the first login on it is confirmed. An exempt
machine that can log in to others with keys of its own is a way around the
prompt. So is its host key: a program that runs as you and has the private host
key of an exempt machine can make any login look like one to that machine. Only
exempt machines that you trust as much as this computer. The prompt shows what is signed, but not what is done
after the login.

#### Approving a command

A script that logs in many times would ask every time. `rbw ssh-approve` asks
once and then runs it:

```sh
rbw ssh-approve --host server --host lab -- ./deploy.sh all
```

The prompt shows the machines, the command and what started it. Until the
command ends, it and the processes that it started can log in to these machines
without another prompt, as often as they want. The names have to be in
`ssh_hosts`. `--host deploy@server` approves only logins as `deploy`; without a
user, it is all of them. Every other login asks as before: as another user, to
another machine or an unknown one, with a key in `ssh_confirm_keys`, or by a
process that the command didn't start. If you refuse, the command doesn't run
and the exit status is 1. Otherwise it is that of the command, which also gets
the terminal, the input and the signals. While `ssh_confirm_logins` is off, the
command runs without a prompt.

If something is in doubt, the login asks. That is so for a process whose parent
has exited, such as a daemon, and for requests that come from another machine
through a forwarded agent.

The agent does not lock itself while the command runs, also if `lock_timeout`
passes. That time starts again when the command ends. So that a command that
hangs doesn't keep the vault open, the approval ends after an hour, or after
the number of seconds in `--max-time`, at most a day. The command goes on, but
its logins ask again. `rbw lock`, a logout, stopping the agent and changing one
of the ssh settings end the approval at once.

What this does not protect against: the approval is for whatever the command
does, and a user that may use `sudo` on the machine can become another one
there. Something running as you can change the script before or while it runs,
or make one of its processes do something else, for example with a debugger. The
agent can't check that the command in the prompt is the one that is run.
Connections that the command opened stay open after it ends if it leaves them
running (`ControlPersist`).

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
