# Command-line reference

This reference describes `main`. certlease is pre-alpha, and its commands, flags and output change without notice.

The help texts below are copied from the flag definitions in the source. Where a help text carries an internal tracker reference in parentheses, the reference is left out. Flag types are Go flag types: `string`, `bool`, `int`, `uint` and `duration` (a Go duration such as `30m`, `12h` or `5s`). A flag marked "repeatable" can be given more than once.

Binaries:

| Binary | Runs on | What it is |
|---|---|---|
| [`certlease`](#certlease) | Linux, macOS, Windows (the `agent` command: Windows only) | the admin and user command line |
| [`certlease-signer`](#certlease-signer) | Linux | the signing process that holds the CA keys |
| [`certlease-server`](#certlease-server) | Linux | the HTTPS front |
| [`certlease-agent`](#certlease-agent) | Linux | the root applier on an enrolled host |
| [`certlease-agent-fetch`](#certlease-agent-fetch) | Linux | the unprivileged fetcher on an enrolled host |

On other systems the four Linux binaries build, print a message to standard error and exit with status 1. For the procedures that use these commands, see the [runbooks](runbooks).

# certlease

```
certlease <command> [arguments]
```

Run with no command, or with an unknown command, it prints the command list to standard error and exits with status 2. A usage error (a bad flag, a missing argument) prints the same list and exits with status 2. Any other error prints `certlease <command>: <message>` to standard error and exits with status 1. Some commands use other exit statuses; they are named under the command. Most commands accept flags before or after the positional arguments; `audit verify` wants its flags before the export file.

Commands that act as an admin read the admin key from `ssh-agent` (`SSH_AUTH_SOCK`) and the server and trust pins from the config that `certlease init` saved.

Commands: [`agent`](#agent), [`audit`](#audit), [`breakglass`](#breakglass), [`ca`](#ca), [`directory`](#directory), [`group`](#group), [`host`](#host), [`host-group`](#host-group), [`init`](#init), [`known-hosts`](#known-hosts), [`login`](#login), [`machine`](#machine), [`revoke`](#revoke), [`role`](#role), [`root`](#root), [`trust`](#trust), [`user`](#user), [`version`](#version).

## Shared flags

Many commands share these flags. They are listed here once and named under each command as "edit flags", "revoke flags" or `--admin-key`.

### `--admin-key`

| Flag | Type | Default | Help |
|---|---|---|---|
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |

### Edit flags

The commands that change the admin-signed directory share these flags. Each builds a new directory version, shows the difference, asks for confirmation, signs it with the admin key in `ssh-agent`, and installs it or writes a proposal.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--yes` | bool | false | sign without asking (needed when stdin is not a terminal); check the printed diff first |
| `--out` | string | empty | write a proposal directory for co-signing (certlease directory sign, install) instead of installing |
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |

### Revoke flags

| Flag | Type | Default | Help |
|---|---|---|---|
| `--reason` | string | empty | a short reason, printable ASCII, recorded in the audit log (at most 256 bytes) |
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |

## agent

Windows only. `certlease agent` serves an in-memory ssh-agent on a named pipe of the current account, `\\.\pipe\certlease-agent-<your SID>`. It takes no flags and no arguments. Keys added to it are held in memory only and leave it when their lifetime ends. The agent exits once its last key has expired, or 5 minutes after start when no key was added. `certlease login` starts it on its own. Only `certlease login` should add keys to it. The command prints the pipe name and an `IdentityAgent` block for `~/.ssh/config`. An agent started from an elevated shell cannot be used from a normal shell.

## audit

### audit verify

```
certlease audit verify --pin SHA256:... [--pin ...] --threshold N [--installation-id ID | --any-installation] [--previous FILE] [--json] EXPORT.jsonl
```

Verifies an audit log export from `certlease-signer export-log`, offline. Reads the export file (exactly one). Prints a summary to standard output, or the result as JSON with `--json`. Exits 0 when the export verifies, 1 when it does not, 2 for a usage error. When the trust bundle in force names an installation, it refuses to verify unless `--installation-id` or `--any-installation` is given.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--pin` | string, repeatable | none | SHA256 fingerprint of an offline root key, obtained out of band (repeatable, required; the only trust anchor). The pins name the root set of one trust bundle in the log (the anchor), for example the current roots after a rotation; the log key and CA keys come from the root-signed bundles chained to it |
| `--threshold` | int | 0 | root signatures the anchor bundle needs (required; must equal that bundle's threshold) |
| `--previous` | string | empty | an earlier signed checkpoint, or an earlier export, that this log must extend |
| `--json` | bool | false | print the result as JSON |
| `--installation-id` | string | empty | the installation ID this export must be the log of: 32 lowercase hex digits, from the ceremony transcript's Installation ID line |
| `--any-installation` | bool | false | verify without binding the result to one installation; the output still names the installation |

## breakglass

The offline break-glass key and its certificates ([break-glass.md](runbooks/break-glass.md)). These commands run on the offline machine and do not contact the server. Subcommands: `init`, `sign`.

### breakglass init

```
certlease breakglass init --out-dir DIR [--passphrase-fd N]
```

Creates an age-encrypted software break-glass key, an Ed25519 key. Writes `DIR/breakglass.age` (mode 0600, created exclusively) and `DIR/breakglass.pub` with the comment `custody=software`, the file `root sign --breakglass-key` reads; refuses if either exists. The passphrase follows `root init`'s rules. Prints the key's SHA256 fingerprint to standard output and a notice to standard error. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--out-dir` | string | empty | directory for breakglass.age and breakglass.pub; neither may exist (required) |
| `--passphrase-fd` | int | -1 | read the passphrase from this inherited file descriptor instead of the terminal |

### breakglass sign

```
certlease breakglass sign (--key FILE.age | --agent-key FP) --bundle FILE --pub FILE --operator NAME [--ttl D] --out FILE [--passphrase-fd N]
```

Signs a break-glass certificate offline for the key in `--pub`: principal `breakglass`, extension `permit-pty` only, a `kbg1/sub=<operator>/at=<unix seconds>/ser=<serial>` key ID with a random serial, valid from 5 minutes before issuance for `--ttl`, at most 1 hour. The signing key must be the break-glass key of the bundle in `--bundle`, which is read but whose signatures are not verified. Writes the certificate to `--out` and prints the certificate file, the key ID, the serial, the principal, the validity, the default account (`certlease-breakglass`; a host whose agent sets `--breakglass-account` serves that account instead) and the break-glass and subject key fingerprints. Refusals sign nothing; each message starts with its code: `no_breakglass_key` (the bundle names no break-glass key), `breakglass_key_mismatch` (the signing key is not the bundle's break-glass key), `breakglass_custody_mismatch` (`--key` for a key the bundle says is held in hardware), `breakglass_ttl_too_long` and `breakglass_subject_key_in_bundle` (the `--pub` key is a key of the bundle). It also refuses an `--out` that exists, a `--pub` that holds a certificate and a root key file as `--key`. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--key` | string | empty | age-encrypted software break-glass key breakglass.age that signs (this or --agent-key) |
| `--agent-key` | string | empty | SHA256 fingerprint of the break-glass key in ssh-agent that signs: a PIV, PKCS#11 or FIDO key (this or --key) |
| `--passphrase-fd` | int | -1 | with --key: read the passphrase from this inherited file descriptor instead of the terminal |
| `--bundle` | string | empty | the trust bundle in force, bundle.json, which names the break-glass key (required) |
| `--pub` | string | empty | the operator's public key, which the certificate is for (required) |
| `--operator` | string | empty | who uses the certificate, as the kbg1 key ID's sub field records it (required) |
| `--ttl` | duration | 1h0m0s | validity, at most 1h0m0s |
| `--out` | string | empty | certificate output file; must not exist (required) |

## ca

### ca issue

```
certlease ca issue --pubkey FILE --subject NAME --principal P [--principal ...] --admin-key FP [--admin-key ...] [flags]
```

Asks `certlease-signer` for a certificate. Signs the request with each `--admin-key` from `ssh-agent`, sends it over the signer's Unix socket, and writes the certificate to `--out`. It asks the signer for its custody first and refuses to issue when that fails. When any CA key is held in software, it prints a framed evaluation-only banner to standard error; no flag suppresses it. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--socket` | string | /run/certlease-signer/signer.sock | certlease-signer Unix socket |
| `--ca` | string | user | certificate authority: user, host or machine |
| `--pubkey` | string | empty | OpenSSH public key file of the subject (required) |
| `--subject` | string | empty | subject recorded in the key ID, e.g. u:alice (required) |
| `--ttl` | duration | 1h | certificate validity |
| `--out` | string | empty | certificate output file (default: {pubkey without .pub}-cert.pub) |
| `--installation-id` | string | empty | the installation ID the request is for: 32 lowercase hex digits from the installation id line of your ceremony transcript, certlease init or certlease trust verify; required when the signer's trust bundle names one, and never copied from the signer |
| `--principal` | string, repeatable | none | principal to certify (repeatable, at least one) |
| `--admin-key` | string, repeatable | none | SHA256 fingerprint of an admin key in ssh-agent (SSH_AUTH_SOCK) that signs the request (repeatable, at least one; the policy's admin quorum decides how many) |
| `--extension` | string, repeatable | none | certificate extension to request on top of the CA's defaults, if its policy profile allows it (repeatable) |

`--ttl` must be a positive whole number of seconds.

## directory

The admin-signed directory: users, groups, roles, hosts and host groups. Subcommands: `show`, `sign`, `install`, `rebind`.

### directory show

```
certlease directory show [--admin-key FP]
```

Fetches the directory the server serves, checks its signatures against the admins of the root-verified policy, and prints its version, SHA-256, signers, and every user, credential fingerprint, group, role and host group. Flags: `--admin-key`. No positional arguments. That the signer installed the version is the server's word; the output says so.

### directory sign

```
certlease directory sign DIR [--yes] [--admin-key FP]
```

Adds the caller's signature to a proposal directory `DIR` (written by an edit command with `--out`). Checks that the proposal follows the installed directory and fits the policy, shows the difference, and asks for confirmation. An admin who already signed is refused.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--yes` | bool | false | sign without asking (needed when stdin is not a terminal); check the printed diff first |
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |

### directory install

```
certlease directory install DIR [--yes] [--admin-key FP]
```

Posts a fully signed proposal directory to the server. The signer decides whether the signatures meet the quorum. It signs nothing, so it asks nothing, unless the version removes hosts that hold live certificates: then it asks for consent, revokes those certificates, installs, and sweeps once more.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--yes` | bool | false | revoke the host certificates the version's host losses name without asking (needed when stdin is not a terminal) |
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |

### directory rebind

```
certlease directory rebind [edit flags]
```

Writes the next directory version with every list unchanged and only the installation ID set, copied from the root-verified trust bundle. It is the one re-sign a deployment needs after its trust bundle first gains an installation ID. It refuses when the bundle has no installation ID, when the installed directory already carries it, and when it carries another. Flags: edit flags. No positional arguments.

## group

A group is a named set of users that roles are granted to. All subcommands take the edit flags.

| Command | Arguments | Own flags | What it does |
|---|---|---|---|
| `group add` | `NAME` | `--member` | adds an empty group, or a group with the given members |
| `group remove` | `NAME` | none | removes the group; refuses while a role is granted to it, naming the roles |
| `group add-member` | `NAME USER...` | none | adds users to the group |
| `group remove-member` | `NAME USER...` | none | removes users from the group |

| Flag | Type | Default | Help |
|---|---|---|---|
| `--member` | string, repeatable | none | a user in the group (repeatable) |

## host

Hosts in the directory, agent enrollment, and manual host setup. Subcommands: `add`, `remove`, `list`, `join-token`, `pending`, `approve`, `forget`, `status`, `principals`, `ca-key`.

### host add

```
certlease host add NAME --group G --key FILE... --principal P... [edit flags]
```

Registers host `NAME` in a host group with its host public keys and the names its host certificate carries. Nothing about the host is taken from the host itself.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--group` | string | empty | the host group the host belongs to (required; exactly one) |
| `--key` | string, repeatable | none | a host public key file, such as /etc/ssh/ssh_host_ed25519_key.pub (repeatable, 1 to 8; Ed25519 or ECDSA) |
| `--principal` | string, repeatable | none | a name clients use for the host, in its host certificate (repeatable, 1 to 8): short name, FQDN or address, lowercase, no trailing dot |

Also the edit flags.

### host remove

```
certlease host remove NAME [edit flags]
```

Removes the host entry, so the signer no longer issues the host a host certificate.

### host list

```
certlease host list [--admin-key FP]
```

Lists the hosts of the admin-signed directory the server serves, after verifying its signatures. Flags: `--admin-key`. No positional arguments.

### host join-token

```
certlease host join-token NAME [--ttl D] --out FILE [--admin-key FP]
```

Mints a one-time join token for host `NAME` through the admin API and writes the join string to `FILE`. The string carries the agent listener's URL, the saved TLS roots and pins, the trust pins and threshold, and the installation ID. It is never printed to standard output or logged.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--ttl` | duration | 30m | how long the token stays valid (whole seconds, at most 1h) |
| `--out` | string | empty | the file to write the join string to, mode 0600 (required; must not exist) |
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |

### host pending

```
certlease host pending [--admin-key FP]
```

Lists the enrolled agents that wait for approval, with the key and identity fingerprints to compare with `certlease-agent identity` on the host. Flags: `--admin-key`. No positional arguments.

### host approve

```
certlease host approve NAME --group G --principal P... [--host-key FP...] [edit flags]
```

Shows the pending host's key and identity fingerprints, then signs a directory version with a new host entry `NAME`, the enrolled host keys, the host group and the principals the admin typed.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--group` | string | empty | the host group the host belongs to (required; exactly one) |
| `--principal` | string, repeatable | none | a name clients use for the host, in its host certificate (repeatable, 1 to 8): short name, FQDN or address, lowercase, no trailing dot |
| `--host-key` | string, repeatable | none | the SHA256 fingerprint of a host key, as certlease-agent identity prints it on the host (repeatable: every host key; required with --yes) |

Also the edit flags.

### host forget

```
certlease host forget [NAME] [--identity SHA256:...] [--host-gone] [--admin-key FP]...
```

Deletes one agent on the server, so its identity is refused from then on and its host keys can enroll again with a new join token. The signer authorizes the admins' signed forget and logs it. Needs `NAME`, `--identity`, or both. An agent that the directory still approves is refused: remove its entry first. Signs with each `--admin-key` from one `ssh-agent`; an agent approved once needs the policy's admin quorum.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--admin-key` | string, repeatable | none | SHA256 fingerprint of an admin key in ssh-agent that signs the forget (repeatable: an agent approved once needs the policy's admin quorum, each key from one ssh-agent; the first also signs the request to the server; default: admin_key from certlease init) |
| `--identity` | string | empty | the agent identity to forget, SHA256:... as certlease host pending prints it (needed when more than one agent has the name) |
| `--host-gone` | bool | false | forget an agent approved once although its host never confirmed applying its removal (a host that is gone for good); printed and logged |

### host status

```
certlease host status [--json] [--admin-key FP]
```

Per host: when it was last seen, the bundle, directory and KRL versions it applied against the current ones, drift, its last apply, a swap in progress, and the stuck, silent, KRL-stale and clock-skew flags. Header lines count the hosts converged on each version. Each host also gets a break-glass note, `<host>: break-glass: usable, account <account>`, `<host>: break-glass: NOT USABLE (<problem codes>), account <account>` or `<host>: break-glass: -` (no break-glass key in force, an older agent, or no heartbeat), and a host whose emergency account is not usable has the alert `break-glass: not usable`. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |
| `--json` | bool | false | print the server's answer as JSON (after the same checks) |

### host principals

```
certlease host principals GROUP ACCOUNT [--admin-key FP]
certlease host principals --host NAME ACCOUNT [--admin-key FP]
```

Renders the `AuthorizedPrincipalsFile` of `ACCOUNT` in host group `GROUP`, or in the one host group of host `NAME`, from the verified directory. Standard output carries exactly the file. An account that the host group does not map gets the header-only file, which grants nothing. An unknown host group is an error.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |
| `--host` | string | empty | render for this host of the directory (its one host group) instead of naming a GROUP |

### host ca-key

```
certlease host ca-key
```

Prints one `authorized_keys` line for every user CA key that the trust bundle the server serves trusts at the client's clock, for `TrustedUserCAKeys`. It verifies the bundle against the saved root pins. It needs the saved config but no admin key and no flags.

## host-group

A host group maps local accounts to the roles they accept. All subcommands take the edit flags and no other flags.

| Command | Arguments | What it does |
|---|---|---|
| `host-group add` | `NAME` | adds an empty host group |
| `host-group remove` | `NAME` | removes it; refuses while a host names it and while it maps an account |
| `host-group map` | `NAME ACCOUNT ROLE...` | sets the roles `ACCOUNT` accepts in the host group (at least one) |
| `host-group unmap` | `NAME ACCOUNT` | removes the entry of `ACCOUNT`, so its re-rendered principals file grants nothing |

## init

```
certlease init --server https://HOST[:PORT] [--tls-pin PIN]... [--root-pin FP]... --threshold N [--user NAME] [--admin-key FP] [flags]
```

Probes the server's TLS chain, pins the TLS roots and the trust roots, verifies the trust bundle against the root pins, and saves the client config to `certlease/config.json` in the user's config directory. Without `--tls-pin` it only prints the roots it sees and exits with status 2. It refuses to replace a saved config without `--force`. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--server` | string | empty | server URL, https://HOST[:PORT]; HOST is the server's DNS name (required) |
| `--tls-pin` | string, repeatable | none | sha256/<base64> pin of a TLS root the server presents, confirmed out of band (repeatable); without it init only prints the roots it sees |
| `--tls-root-file` | string | empty | PEM file of the TLS root CA(s) to verify the server with, for a private CA (default: the system roots) |
| `--root-pin` | string, repeatable | none | SHA256 fingerprint of a trust root, obtained out of band (repeatable) |
| `--threshold` | int | 0 | number of trust roots that must have signed the trust bundle |
| `--user` | string | empty | your certlease user name |
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent, if you are an admin |
| `--force` | bool | false | replace an existing config |

## known-hosts

### known-hosts sync

```
certlease known-hosts sync [--admin-key FP]
```

Refreshes the files `certlease_known_hosts`, `certlease_revoked_hosts.krl` and `certlease_ssh_config` in `~/.ssh` from the admin-signed directory and the KRL, both verified. `certlease login` refreshes them too. Exit status: 0 refreshed or unchanged, 3 partly refreshed, 1 the refresh failed. The trust check that runs first can already have removed CA lines that the trust bundle no longer trusts from `certlease_known_hosts`, so files are not guaranteed to be unchanged after a failure. Flags: `--admin-key`. No positional arguments.

## login

```
certlease login [--role R]... [--ttl D] [--no-browser] [--no-known-hosts]
```

Gets a short-lived SSH certificate into your `ssh-agent`. It makes an ephemeral Ed25519 key in memory, prints its fingerprint, begins the login with PKCE, has you approve the exact request with a passkey on the approval page, takes the code from a `127.0.0.1` loopback listener and redeems it. The certificate is accepted only from the root-pinned user CA, for its own key, with exactly the requested principals, and with at least 60 seconds left. The private key is never written to a file. It needs `SSH_AUTH_SOCK` on Unix. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--role` | string, repeatable | all your roles | log in with only this role (repeatable; default: all your roles) |
| `--ttl` | duration | 0 | certificate lifetime, at least 2m (default and maximum: the smallest cap of the selected roles) |
| `--no-browser` | bool | false | print the approval URL instead of opening a browser |
| `--no-known-hosts` | bool | false | do not refresh the host trust files in ~/.ssh (certlease_known_hosts, certlease_revoked_hosts.krl, certlease_ssh_config); CA lines the trust bundle no longer trusts are still removed from certlease_known_hosts |

## machine

Machine identities: an automation's key, roles and max TTL in the directory, and its certificate.

### machine add

```
certlease machine add NAME --key FILE --role R... [--max-ttl D] [edit flags]
```

Registers a machine with its public key, the roles whose principals its certificates carry, and its max TTL.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--key` | string | empty | the machine's public key file (required; Ed25519, ECDSA or a security key) |
| `--role` | string, repeatable | none | a role the machine's certificates carry (repeatable, 1 to 16) |
| `--max-ttl` | duration | 0 | the machine's max certificate TTL, at most the machine CA cap (default: that cap) |

Also the edit flags.

### machine remove

```
certlease machine remove NAME [edit flags]
```

Removes the machine entry. It revokes nothing: the output ends with a hint to run `certlease revoke machine`.

### machine list

```
certlease machine list [--admin-key FP]
```

Lists the machines of the verified directory. Flags: `--admin-key`. No positional arguments.

### machine renew

```
certlease machine renew NAME (--agent-key FP | --key FILE [--passphrase-fd N]) --out CERTFILE [--expect-principal P]... [--if-due] [--no-known-hosts]
```

An automation host renews its own machine certificate by proof of possession of its key. It signs the request locally (the private key is never sent), checks the server's answer against the root-verified trust bundle, and writes the certificate to `CERTFILE` by temporary file and rename. It needs no admin key. Unless `--no-known-hosts` is given, it also adds the host CA lines that `~/.ssh/certlease_known_hosts` lacks. Exit status: 0 certificate written or not due, 4 certificate in place but host trust not refreshed, 1 refusal or failure, 2 usage.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--key` | string | empty | the machine's private key file (Ed25519 or ECDSA, plain or encrypted) |
| `--agent-key` | string | empty | the SHA256 fingerprint of the machine key in ssh-agent |
| `--passphrase-fd` | int | -1 | read the key file's passphrase from this inherited file descriptor (needs --key) |
| `--out` | string | empty | where to write the certificate (required) |
| `--expect-principal` | string, repeatable | none | a principal the certificate must carry (repeatable) |
| `--if-due` | bool | false | renew only when CERTFILE is missing, does not verify, is for another key, name or CA, lacks an expected principal, or is due |
| `--no-known-hosts` | bool | false | do not add host CA lines to ~/.ssh/certlease_known_hosts or move its bundle floor; CA lines the trust bundle no longer trusts are still removed from it |

## revoke

Revokes certificates, keys, users, hosts and machines. `serial`, `key-id` and `key` report the server's answer as the server's, and exit 0 only when the KRL the server then serves verifies against the root-pinned bundle and lists the revocation. Who enforces a revocation, and when, depends on the certificate. A host's sshd refuses a revoked user or machine certificate once the host's certlease agent has applied the new KRL. A revoked host certificate is refused by SSH clients, once `certlease login` or `certlease known-hosts sync` has written the KRL to `~/.ssh/certlease_revoked_hosts.krl`. All subcommands except `recover` take the revoke flags; `recover` has its own flags. Subcommands: `serial`, `key-id`, `key`, `user`, `host`, `machine`, `recover`.

### revoke serial

```
certlease revoke serial SERIAL [--ca user|host|machine] [revoke flags]
```

Revokes the certificate with that serial.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--ca` | string | user | the CA that issued the certificate: user, host or machine |

### revoke key-id

```
certlease revoke key-id KEY_ID [--ca user|host|machine] [revoke flags]
```

Revokes every certificate with that key ID, signed by a CA key of the role. The signer refuses a key ID it never issued. `ssh-keygen -L -f CERT` shows the key ID.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--ca` | string | user | the CA whose certificates carry the key ID: user, host or machine |

### revoke key

```
certlease revoke key FILE [revoke flags]
```

Revokes the public key in `FILE` (`authorized_keys` format, such as a `.pub` file) as an explicit KRL key. This refuses the plain key and every certificate for it, whichever CA signed it. A certificate file revokes its key, with a note.

### revoke user

```
certlease revoke user NAME [--yes] [--out DIR] [revoke flags]
```

Revokes every live certificate of the user, disables the user in a signed directory version, then revokes what was issued in between. Exit status: 0 done, 1 failure, 3 partial (revoked but the user is not disabled, or the second sweep failed), 4 the disable is only a proposal.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--yes` | bool | false | sign the directory version that disables the user without asking (needed when stdin is not a terminal) |
| `--out` | string | empty | write the disable as a proposal directory for co-signing instead of installing it |

### revoke host

```
certlease revoke host NAME [--keys] [--yes] [--out DIR] [revoke flags]
```

The same four steps for a host: its live certificates, the entry disabled, its keys with `--keys`, then a second sweep. Exit status: 0 all done, 1 first sweep or setup failed, 3 partial result, 4 only a proposal for the disable is pending.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--yes` | bool | false | sign the directory version that disables the host without asking (needed when stdin is not a terminal) |
| `--out` | string | empty | write the disable as a proposal directory for co-signing instead of installing it |
| `--keys` | bool | false | also revoke the host keys of the entry as explicit keys (a compromised host key; explicit keys never leave the KRL) |

### revoke machine

```
certlease revoke machine NAME [--keys] [--yes] [--out DIR] [revoke flags]
```

The same as `revoke host`, for a machine, with the same exit statuses.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--yes` | bool | false | sign the directory version that disables the machine without asking (needed when stdin is not a terminal) |
| `--out` | string | empty | write the disable as a proposal directory for co-signing instead of installing it |
| `--keys` | bool | false | also revoke the machine key of the entry as an explicit key (a compromised machine key; explicit keys never leave the KRL) |

### revoke recover

```
certlease revoke recover --restored FILE --saved FILE --out FILE [--krl FILE]... [--revoke-lost SERIAL]... [--yes] [--admin-key FP]
```

Offline. Recovers the revocations that a signer restore lost. It compares the export of the restored signer with the latest export saved before the restore, imports the KRL documents given with `--krl`, prints a summary, asks for confirmation unless `--yes`, signs the request with the admin key in `ssh-agent`, and writes it to `--out` (mode 0600, never over an existing file). Every lost user certificate is revoked; a lost host or machine certificate only when `--revoke-lost` names its serial. `certlease-signer recover-revocations` applies the file. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--restored` | string | empty | the export of the restored signer, taken before it ever started (required) |
| `--saved` | string | empty | the latest export saved before the restore (required) |
| `--out` | string | empty | write the signed recovery request to this new file (required) |
| `--yes` | bool | false | sign without asking (needed when stdin is not a terminal) |
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |
| `--installation-id` | string | empty | the installation ID to check the restored export against when your saved config pins none: 32 lowercase hex digits, from the ceremony transcript's Installation ID line; never written to the config |
| `--krl` | string, repeatable | none | a KRL document certlease-server kept (krl-served.json) to import (repeatable) |
| `--revoke-lost` | string, repeatable | none | the serial of a lost host or machine certificate to revoke as well (repeatable) |

## role

A role grants principals, a max TTL and extensions to users and groups. All subcommands take the edit flags.

### role add

```
certlease role add NAME --max-ttl D [--principal P]... [--extension E]... [--user U]... [--group G]... [edit flags]
```

Without `--principal` the role grants `role:NAME`.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--max-ttl` | duration | 0 | the longest certificate the role allows, as a Go duration (1h, 30m), at least 1m and at most the user CA cap (required) |
| `--principal` | string, repeatable | none | a principal the role grants (repeatable; default role:NAME) |
| `--extension` | string, repeatable | none | a certificate extension the role allows, from the user CA profile (repeatable) |
| `--user` | string, repeatable | none | a user the role is granted to (repeatable) |
| `--group` | string, repeatable | none | a group the role is granted to (repeatable) |

### role update

```
certlease role update NAME [--max-ttl D] [--principal P]... [--extension E]... [--no-extensions] [edit flags]
```

A list flag that is given replaces the role's list; an omitted one keeps it. Grants are left as they are.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--max-ttl` | duration | 0 | the new max TTL, as a Go duration, at least 1m and at most the cap of each CA the role is used under (the user CA; the machine CA for a role only machines use) |
| `--principal` | string, repeatable | none | a principal the role grants (repeatable; replaces the role's principals) |
| `--extension` | string, repeatable | none | an extension the role allows (repeatable; replaces the role's extensions) |
| `--no-extensions` | bool | false | remove every extension from the role |

### role remove

```
certlease role remove NAME [edit flags]
```

Removes the role. Refuses while a host group maps it, naming the host groups.

### role grant, role revoke

```
certlease role grant NAME [--user U]... [--group G]... [edit flags]
certlease role revoke NAME [--user U]... [--group G]... [edit flags]
```

Adds users and groups to the role's grants, or removes them. Granting what is granted already, or revoking what is not, is refused.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--user` | string, repeatable | none | a user (repeatable) |
| `--group` | string, repeatable | none | a group (repeatable) |

## root

The offline root ceremony. These commands run on the offline machine and do not contact the server. Subcommands: `init`, `genesis-policy`, `successor-policy`, `sign`.

### root init

```
certlease root init --out FILE.age [--passphrase-fd N]
```

Creates an age-encrypted software root key. Writes `FILE.age` (mode 0600, created exclusively) and `FILE.age.pub`; refuses if either exists. Prints the key's SHA256 fingerprint to standard output and a notice to standard error. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--out` | string | empty | encrypted root key file FILE.age; FILE.age and FILE.age.pub must not exist (required) |
| `--passphrase-fd` | int | -1 | read the passphrase from this inherited file descriptor instead of the terminal |

### root genesis-policy

```
certlease root genesis-policy --admin NAME=FILE.pub [--admin ...] --out FILE [flags]
```

Writes the first policy. Prints the policy path and its SHA-256. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--admin` | string, repeatable | none | NAME=FILE.pub: an admin whose SSHSIG may authorize issuance (repeatable, at least one) |
| `--admin-quorum` | uint | 1 | number of admin signatures an authorization needs |
| `--user-max-ttl` | duration | 12h | maximum user certificate validity |
| `--host-max-ttl` | duration | 720h | maximum host certificate validity |
| `--machine-max-ttl` | duration | 24h | maximum machine certificate validity |
| `--out` | string | empty | policy output file; must not exist (required) |
| `--webauthn-rp-id` | string | empty | WebAuthn relying party ID: the DNS hostname every passkey is bound to, forever (optional; logins need it) |
| `--webauthn-origin` | string, repeatable | none | allowed WebAuthn origin https://HOST[:PORT] (repeatable; default https://<rp-id>; needs --webauthn-rp-id) |

### root successor-policy

```
certlease root successor-policy --prev POLICY --out FILE [--webauthn-rp-id HOST [--webauthn-origin URL]...] [--pop-hosts] [--pop-machines] [--timelock DURATION]
```

Writes the successor of the policy in force that sets or changes its WebAuthn relying party, enables proof-of-possession issuance, or sets the timelock. Refuses an existing `--out`, a `--prev` that is not a canonical policy, a successor that changes nothing (a `--timelock` equal to the policy in force included), a negative or fractional `--timelock`, and one that turns `--pop-hosts` off. Needs `--webauthn-rp-id`, `--pop-hosts`, `--pop-machines` or `--timelock`. The timelock is written as `timelock_seconds` and printed as `timelock_seconds: OLD (duration) -> NEW (duration)`; no rule limits lowering it and nothing reads it yet.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--prev` | string | empty | the canonical policy in force: policy.json of the bundle in force (required) |
| `--out` | string | empty | successor policy output file; must not exist (required) |
| `--webauthn-rp-id` | string | empty | WebAuthn relying party ID: the DNS hostname every passkey is bound to, forever |
| `--webauthn-origin` | string, repeatable | none | allowed WebAuthn origin https://HOST[:PORT] (repeatable; default https://<rp-id>) |
| `--pop-hosts` | bool | false | enable host certificates for enrolled host agents on proof of possession (one-way: cannot be turned off again) |
| `--pop-machines` | bool | false | enable machine certificate renewals on proof of possession |
| `--timelock` | duration | not set | set the policy's timelock_seconds: a whole number of seconds, 0 or more (for example 24h); without the flag the timelock is carried over |

### root sign

```
certlease root sign --policy FILE --roots FILE --threshold N --out-dir DIR (--agent-key FP | --key FILE.age) [--ca-pubkeys FILE | --prev DIR --prev-sha256 HEX [CA flags] [--log-rotate FILE --log-rotate-fingerprint SHA256:...] [--ops-rotate FILE --ops-rotate-fingerprint SHA256:...]] [--breakglass-key FILE | --breakglass-remove] [flags]
```

Builds the trust bundle and signs the bundle and the policy with one root key. Prints a summary, asks you to type the first 8 hex digits of the bundle hash unless `--confirm` is given, and writes `bundle.json`, `policy.json` and their `.sigs` files into `--out-dir`. A genesis bundle needs `--ca-pubkeys`; a successor needs `--prev`. A successor replaces the log key with `--log-rotate` and the key's fingerprint; a fingerprint that is not the prepare file's key is refused as `log_rotate_fingerprint_mismatch` before anything is written or signed. It replaces the ops key in the same way with `--ops-rotate` and the key's fingerprint, and a wrong fingerprint is refused as `ops_rotate_fingerprint_mismatch`, again before anything is written or signed. Each of the two takes only its own role's prepare file and names the flag that takes any other. Root sign and `trust verify --prev` print the change on the `Ops key change:` line. Whether the new ops key is a newer generation is checked when the signer installs the bundle. A document that already holds a signature by the key is not signed again. No positional arguments.

The break-glass key: `--breakglass-key` sets it in a genesis bundle, or adds or replaces it in a successor; `--breakglass-remove` removes it from a successor; with neither, a successor carries the key in force. Both together, and `--breakglass-remove` without `--prev`, are usage errors. An age file, a file with other than one key or without a `custody=` comment, the key in force given again, a removal when no key is in force, and a policy admin equal to the break-glass key are refused before anything is written or signed. The summary prints the `Break-glass key:` line (`none` when absent), and root sign and `trust verify --prev` print the `Break-glass key change:` line (`unchanged`, `ADDED`, `CHANGED` or `REMOVED`) after the `Ops key change:` line.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--ca-pubkeys` | string | empty | ca-pubkeys.json from the CA host (required for a genesis bundle; refused with --prev) |
| `--prev` | string | empty | directory holding the bundle.json and policy.json in force and their .sigs files; builds their successor (version+1) instead of a genesis bundle, which needs signatures by the previous roots' threshold AND the new roots' threshold |
| `--prev-sha256` | string | empty | with --prev (and required by it): the SHA-256 of the bundle.json in force, as recorded in the transcript when it was installed, 64 lowercase hex digits; never take it from the copy in --prev |
| `--policy` | string | empty | canonical policy file (required) |
| `--roots` | string | empty | roots.pub: one root key per line with comment custody=<value> (required) |
| `--threshold` | int | 0 | number of root signatures a verifier requires (required) |
| `--out-dir` | string | empty | directory for bundle.json, policy.json and their .sigs files (required) |
| `--agent-key` | string | empty | SHA256 fingerprint of the root key in ssh-agent that signs (this or --key) |
| `--key` | string | empty | age-encrypted software root FILE.age that signs (this or --agent-key) |
| `--passphrase-fd` | int | -1 | with --key: read the passphrase from this inherited file descriptor instead of the terminal |
| `--confirm` | string | empty | first 8 hex digits of the bundle hash (default: prompt on stdin) |
| `--installation-id` | string | empty | with --prev: the literal "new" adds a fresh installation ID to a successor whose previous bundle has none (a genesis bundle always gets one) |
| `--ca-next` | string, repeatable | none | with --prev, repeatable: ROLE=FILE adds the CA key of the prepare file FILE (certlease-signer ca-rotate prepare) as the role's next CA; ROLE is user, host or machine |
| `--ca-next-fingerprint` | string, repeatable | none | with --ca-next, repeatable: ROLE=SHA256:... is the next key's fingerprint as read from the signer console; required for every --ca-next role |
| `--ca-retire` | string, repeatable | none | with --prev, repeatable: ROLE:GEN aborts the role's next CA entry of generation GEN (it becomes retired) |
| `--ca-switch` | string, repeatable | none | with --prev, repeatable: ROLE switches the role's CA (ceremony 2): its next entry becomes active and its active entry draining until the floor plus --drain-allowance. A switch bundle the signer refuses is burned: it never leaves the signer host, every copy is destroyed, and the ceremony is repeated in a fresh --out-dir |
| `--ca-emergency` | string, repeatable | none | replace a compromised CA key of ROLE in one ceremony: ROLE promotes its next key, ROLE=FILE makes the prepare file's key active (needs --ca-emergency-fingerprint) |
| `--ca-emergency-fingerprint` | string, repeatable | none | the fingerprint of the --ca-emergency file's key, as read from the signer console |
| `--log-rotate` | string | empty | with --prev: FILE is the log key's prepare file (certlease-signer ca-rotate prepare --role log), whose key becomes the successor's log key (needs --log-rotate-fingerprint) |
| `--log-rotate-fingerprint` | string | empty | with --log-rotate: SHA256:... is the new log key's fingerprint as read from the signer console |
| `--ops-rotate` | string | empty | with --prev: FILE is the ops key's prepare file (certlease-signer ca-rotate prepare --role ops), whose key becomes the successor's ops key (needs --ops-rotate-fingerprint) |
| `--ops-rotate-fingerprint` | string | empty | with --ops-rotate: SHA256:... is the new ops key's fingerprint as read from the signer console |
| `--breakglass-key` | string | empty | FILE holds the break-glass public key, one line with the comment custody=<value> (breakglass init writes it as breakglass.pub): the genesis bundle's break-glass key, or with --prev the successor's, added or replacing the one in force |
| `--breakglass-remove` | bool | false | with --prev: the successor has no break-glass key; the one in force is removed |
| `--drain-allowance` | duration | 24h | with --ca-switch: what the switch adds to the floor of the draining key's trusted_until, a whole number of seconds from 0 to 168h0m0s; the printed "install by" is the issued_at plus this, the time by which the signer must stop issuing with the old key (advice) |

## trust

### trust verify

```
certlease trust verify --pin FP [--pin ...] --threshold N --bundle FILE --policy FILE [--prev DIR --prev-sha256 HEX]
```

Verifies a signed trust bundle and policy offline. Reads `--bundle` and its `.sigs` file, and `--policy` and its `.sigs` file. Prints a summary of the bundle, the signers it found, and an `OK:` line. The summary includes the `Break-glass key:` line, and with `--prev` the change lines include `Break-glass key change:`, as root sign prints them. Exits 1 when verification fails. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--pin` | string, repeatable | none | SHA256 fingerprint of a root key, obtained out of band (repeatable, at least one) |
| `--threshold` | int | 0 | number of distinct pinned roots that must have signed (required) |
| `--bundle` | string | empty | bundle.json; signatures are read from bundle.json.sigs (required) |
| `--policy` | string | empty | policy.json; signatures are read from policy.json.sigs (required) |
| `--prev` | string | empty | directory holding the bundle.json and policy.json in force and their .sigs files; verifies --bundle as its successor, and --pin/--threshold name the successor's NEW root set |
| `--prev-sha256` | string | empty | with --prev (and required by it): the SHA-256 of the bundle.json in force, as recorded in the transcript when it was installed, 64 lowercase hex digits; never take it from the copy in --prev |

## user

Subcommands: `add`, `pending`, `approve`, `list`, `disable`, `enable`.

### user add

```
certlease user add NAME [--reinvite] [--admin-key FP]
```

Asks the server for a pending account and an invite. Prints the invite URL, the `certlease init` line built from your own verified config, and the pinned TLS root PEM that line reads. The pending account grants nothing until an admin-signed directory binds a passkey.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--reinvite` | bool | false | replace the invite of a pending account (the old link stops working), or invite a directory user to register one more passkey |
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |

### user pending

```
certlease user pending NAME [--admin-key FP]
```

Prints the passkey that the pending account `NAME` registered through its invite: its fingerprint, algorithm, backup flags and registration time. With no passkey yet it says whether the invite is open, expired or used. Flags: `--admin-key`.

### user approve

```
certlease user approve NAME --fingerprint FP [--yes] [--out DIR] [--admin-key FP]
```

Binds a pending passkey of `NAME` through an admin-signed directory version. The passkey is the one whose fingerprint equals `--fingerprint`, which the user read off the registration page. Without `--fingerprint` it lists the pending fingerprints and exits with status 2. A fingerprint that matches none is refused and nothing is signed.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--fingerprint` | string | empty | SHA256:... fingerprint of the passkey, as the user read it off the registration page |
| `--yes` | bool | false | sign without asking (needed when stdin is not a terminal); check the printed diff first |
| `--out` | string | empty | write a proposal directory for co-signing (certlease directory sign, install) instead of installing |
| `--admin-key` | string | empty | SHA256 fingerprint of your admin key in ssh-agent (default: admin_key from certlease init) |

### user list

```
certlease user list [--admin-key FP]
```

Lists the users of the verified directory with the fingerprints computed from their keys, and the server's pending accounts. Flags: `--admin-key`. No positional arguments.

### user disable, user enable

```
certlease user disable NAME [--yes] [--out DIR] [--admin-key FP]
certlease user enable NAME [--yes] [--out DIR] [--admin-key FP]
```

Sets the user's status through the directory pipeline. A disabled user keeps its credentials and cannot sign in. An enabled user needs at least one credential. Flags: the same as the edit flags.

## version

```
certlease version
```

Prints `certlease <module version> (<revision> <time>) <go version>`. No flags, no arguments.

# certlease-signer

Linux only. The signing process: it holds the CA keys through a keystore backend, listens only on a Unix socket and is the only process that signs certificates.

```
certlease-signer <command> [arguments]
```

Run with no command, an unknown command or a usage error, it prints the command list and exits with status 2. Exit status 78 means the key store refused the PIN or auth value (restarting would spend another attempt on the device). Any other error exits with status 1. Every file it creates starts private (umask 0077).

Commands: `ca-init`, `ca-rotate`, `doctor`, `export-log`, `install-bundle`, `recover-revocations`, `serve`, `version`. The commands take no positional arguments.

The commands `ca-init`, `ca-rotate`, `install-bundle`, `recover-revocations` and `serve` open the state directory and refuse one that the calling user does not own or whose mode is not 0700. Run them as the user that owns it, for example with `runuser -u certlease-signer --`, as the runbooks do ([signer-install](runbooks/signer-install.md) shows the form). `doctor` and `export-log` open the database read-only. The synopses of `ca-init`, `ca-rotate` and `install-bundle` show the `runuser` prefix; the other synopses are shown without it.

Backends named by the source: `agent`, `software`, `tpm`, and `piv` (only in a build with `-tags piv`).

### ca-init

```
runuser -u certlease-signer -- \
  certlease-signer ca-init --state-dir DIR --backend NAME [--key ROLE=SHA256:...]... [--backend-opt K=V]... [--out FILE]
```

Selects or creates the user, host and machine CA keys, the ops key and the log key; writes `ca-pubkeys.json` for the root ceremony; prints each key's role, fingerprint, algorithm and custody. Refuses to overwrite an existing output file.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--state-dir` | string | empty | state directory (required; owned by this user, mode 0700); holds signer.db |
| `--backend` | string | empty | keystore backend holding the keys (required), e.g. agent |
| `--out` | string | empty | ca-pubkeys.json for the root ceremony; must not exist (default {state-dir}/ca-pubkeys.json) |
| `--backend-opt` | string, repeatable | none | backend option key=value (repeatable), e.g. socket=PATH |
| `--key` | string, repeatable | none | ROLE=SHA256:... selects the key for a role: user, host, machine, ops, log (repeatable; all five, or none for a backend that creates keys) |

### ca-rotate

```
runuser -u certlease-signer -- \
  certlease-signer ca-rotate prepare --state-dir DIR --role ROLE --out FILE [--key SHA256:...] [--backend-opt K=V]...
runuser -u certlease-signer -- \
  certlease-signer ca-rotate retire-key --state-dir DIR --role ROLE [--backend-opt K=V]...
```

`prepare` records the next key generation of a CA role (user, host or machine), of the log key (role log) or of the ops key (role ops) and writes the prepare file that a later root ceremony reads. It refuses an existing `--out`, and never opens the ops key in force. `retire-key` removes the draining CA keys of a role after a CA switch, with the signer stopped, and prints one line per draining generation. It exits 0 only when no draining key of the role is held. It takes the CA roles only: role log or ops is refused with `rotation_role_not_supported` (removing an earlier log or ops key is 03-13d's).

| Flag | Command | Type | Default | Help |
|---|---|---|---|---|
| `--state-dir` | both | string | empty | state directory initialised by ca-init (required) |
| `--role` | prepare | string | empty | the role to prepare a key generation for: user, host or machine (a CA key), or log (the log key) or ops (the ops key) (required) |
| `--role` | retire-key | string | empty | the CA role whose draining keys to remove: user, host or machine (required) |
| `--key` | prepare | string | empty | SHA256:... selects the new key in the backend (agent; software and tpm: a key file you placed; piv refuses it); without it the backend creates one (software, tpm, piv) |
| `--out` | prepare | string | empty | the prepare file for the root ceremony; must not exist (required) |
| `--backend-opt` | both | string, repeatable | none | override a backend option stored by ca-init, key=value (repeatable) |

### doctor

```
certlease-signer doctor --state-dir DIR [--backend-opt K=V]...
```

Checks the state directory, the database, the audit log, the clock and the key custody. It only reads: the database is opened read-only. Prints one line per check, `LEVEL code: message`, to standard output. Exits 1 when any check is `FAIL`.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--state-dir` | string | empty | state directory of the signer (required) |
| `--backend-opt` | string, repeatable | none | override a backend option stored by ca-init, key=value (repeatable), as given to serve; used to reach the TPM or the agent |

### export-log

```
certlease-signer export-log --state-dir DIR [--out FILE]
```

Exports the audit log as JSON lines, for `certlease audit verify`. Reads `signer.db` in the state directory, read-only. Writes to standard output, or to `--out` through a temporary file and a rename. Prints the number of exported entries to standard error.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--state-dir` | string | empty | state directory holding signer.db (required) |
| `--out` | string | empty | output file (default: standard output) |

### install-bundle

```
runuser -u certlease-signer -- \
  certlease-signer install-bundle --state-dir DIR --bundle FILE --policy FILE [--pin FP]... [--threshold N] [--previous FILE] [--backend-opt K=V]...
```

Verifies a root-signed trust bundle and policy and installs them. Reads `FILE`, `FILE.sigs` for both documents. Prints the installed version, the roots, the CA, ops and log keys and the policy hash. When `--pin` is given without `--threshold`, the threshold is the number of pins.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--state-dir` | string | empty | state directory initialised by ca-init (required) |
| `--threshold` | int | 0 | root signatures a genesis bundle needs (genesis only; must equal the bundle's threshold) |
| `--bundle` | string | empty | bundle.json (required); its signatures are read from FILE.sigs |
| `--policy` | string | empty | policy.json (required); its signatures are read from FILE.sigs |
| `--pin` | string, repeatable | none | SHA256 fingerprint of a root key, obtained out of band (repeatable; genesis only: the bundle's root set must be exactly the pinned set) |
| `--backend-opt` | string, repeatable | none | override a backend option stored by ca-init, key=value (repeatable) |
| `--previous` | string | empty | an export-log file of this log kept off the box; its last line, the signed checkpoint, must be extended by the log (required for a CA switch and for a log-key change) |

### recover-revocations

```
certlease-signer recover-revocations --state-dir DIR [--backend-opt K=V]...
certlease-signer recover-revocations --state-dir DIR --no-recovery-needed
certlease-signer recover-revocations --state-dir DIR --migrate-only
```

Applies the signed recovery request that `certlease revoke recover --out` wrote, read from standard input, in one transaction. The signer must not be running. A refusal exits 1 with its name and reason, and nothing is written. A successful recovery removes the restore-recovery-pending marker. The two flags exclude each other and read no standard input.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--state-dir` | string | empty | state directory of the restored signer (required); the signer must not be running |
| `--no-recovery-needed` | bool | false | remove the restore-recovery-pending marker without a recovery; reads no standard input and opens no database |
| `--migrate-only` | bool | false | open signer.db under the restore-recovery-pending marker to apply a pending migration, write nothing else and keep the marker |
| `--backend-opt` | string, repeatable | none | override a backend option stored by ca-init, key=value (repeatable) |

### serve

```
certlease-signer serve --state-dir DIR [--socket PATH] (--allow-uid UID | --allow-group GROUP)... [flags]
```

Serves signing requests on the Unix socket until it receives SIGINT or SIGTERM. Holds the state directory's lock for the whole run, so `ca-init` and `install-bundle` refuse while it runs. An empty list of allowed peers is refused. `--refusal-log-per-minute` and `--refusal-log-burst` must be at least 1.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--state-dir` | string | empty | state directory (required; owned by this user, mode 0700); holds signer.db |
| `--socket` | string | /run/certlease-signer/signer.sock | Unix socket path |
| `--refusal-log-per-minute` | int | 10 | refused requests logged individually in the audit log per minute; the rest are counted in summary entries |
| `--refusal-log-burst` | int | 10 | refused requests that may be logged individually at once |
| `--allow-uid` | string, repeatable | none | uid allowed to connect (repeatable) |
| `--allow-group` | string, repeatable | none | group name or gid allowed to connect (repeatable); the first one also owns the socket |
| `--backend-opt` | string, repeatable | none | override a backend option stored by ca-init, key=value (repeatable), e.g. socket=PATH; the keys and their custody must still match the trust bundle |

### version

```
certlease-signer version
```

Prints `certlease-signer <module version> (<revision> <time>) <go version>`.

# certlease-server

Linux only. The web front: the untrusted server that proposes but never decides. It takes its identity (the WebAuthn relying party) and every custody fact from the signer's status.

```
certlease-server serve --tls-cert FILE --tls-key FILE [--listen ADDR] [--agent-listen ADDR] [--signer-socket PATH] [--state-dir DIR]
```

`serve` is the only command. With no command or another command it prints the usage line and exits with status 2; a usage error exits with status 2 and any other error with status 1. It retries the signer's status for 30 seconds at start-up, refuses to start when the installed policy has no WebAuthn relying party or when the certificate does not cover it, and logs JSON lines to standard error. It reloads the certificate files on SIGHUP and when they change (checked every 60 seconds), and stops on SIGINT or SIGTERM. No positional arguments.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--listen` | string | :443 | TCP address to serve HTTPS on |
| `--tls-cert` | string | empty | TLS certificate chain file, leaf first (required) |
| `--tls-key` | string | empty | TLS private key file (required) |
| `--signer-socket` | string | /run/certlease-signer/signer.sock | certlease-signer Unix socket |
| `--state-dir` | string | /var/lib/certlease-server | directory of the server's state database (created 0700); nothing in it is authority |
| `--agent-listen` | string | empty | TCP address of the agent listener: the agent routes only, a client certificate required; empty: no agent listener |

# certlease-agent

Linux only. The root applier on an enrolled host. It verifies signed documents from a spool directory against the pins it alone stores, and installs them into sshd's trust files atomically, with a self-test and a rollback. It has no HTTP, TLS or RPC code; `certlease-agent-fetch` fills the spool.

```
certlease-agent <command> [arguments]
```

Run with no command, an unknown command or a usage error, it prints the command list and exits with status 2. Any other error exits with status 1. The commands `check` and `preflight` also exit with status 3, as named below. The commands take no positional arguments.

Commands: `apply`, `check`, `identity`, `install`, `krl-version`, `preflight`, `reset-directory`, `run`, `version`.

## Shared flags

### Service flags

Used by `apply`, `check`, `identity`, `preflight` and `run`. `--reload` exists only on `apply` and `run`. Each path given must be absolute. Without `--sshd` and `--sshd-config` (and `--reload`) the service that runs sshd is detected (systemd or OpenRC).

| Flag | Type | Default | Help |
|---|---|---|---|
| `--root` | string | / | the root of the file system sshd's configuration and the agent's files are under |
| `--sshd` | string | empty | absolute path of the service's sshd binary (default: detected) |
| `--sshd-config` | string | empty | absolute path of the service's sshd_config (default: detected) |
| `--ssh-keygen` | string | empty | absolute path of ssh-keygen (default: /usr/bin/ssh-keygen or /bin/ssh-keygen) |
| `--reload` | string | empty | reload strategy: signal, systemd:<unit>.service, systemd-socket:<unit>.service or openrc (default: detected) |

### Probe flags

`--probe-account` and `--breakglass-account` are used by `apply`, `check`, `preflight` and `run`. `--probe-self-test` is used by `apply` and `run`.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--probe-account` | string | certlease-probe | the probe account the probe self-test authenticates as |
| `--breakglass-account` | string | certlease-breakglass | the emergency account the drop-in's break-glass Match block names |
| `--probe-self-test` | string | required | the probe self-test: required (off exists only in the e2e test build) |

A `--breakglass-account` that is not a valid account name, or that is the probe account, is a usage error. While the bundle in force names a break-glass key, the drop-in ends with a `Match User` block for that account; the agent leaves the block out when its account guard refuses the account (for example uid 0, or an account the directory maps on this host), and the apply report's `breakglass_withheld` names the code ([host-setup.md](runbooks/host-setup.md), "The break-glass account").

The state directory default is `/var/lib/certlease-agent`. `--state-dir` must be an absolute path.

## apply

```
certlease-agent apply --once [--spool DIR] [--state-dir DIR] [--dry-run] [--recover-to-last-good] [service flags] [probe flags]
```

Verifies the signed documents in the spool against the pins in the state directory and installs the newest state under `ROOT/etc/ssh/certlease`: a new generation, the sshd drop-in on first install, a self-test over loopback, and a rollback to last-good when it fails. Prints the report as JSON. The first apply, and every drop-in change, runs the preflight checks first and refuses on any refusal. A host set up by hand with the manual runbook's layout is taken over by this command, and only by it. `--once` is required.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--once` | bool | false | apply once and exit (the only mode in this version) |
| `--spool` | string | empty | the spool directory (default <state-dir>/spool) |
| `--state-dir` | string | /var/lib/certlease-agent | the applier's state directory (pins.json, accepted/) |
| `--dry-run` | bool | false | verify and render, print the difference, install nothing |
| `--recover-to-last-good` | bool | false | leave a layout the agent did not make, back to last-good |

Also the service flags (with `--reload`) and the probe flags.

## check

```
certlease-agent check [--state-dir DIR] [service flags] [--probe-account NAME] [--breakglass-account NAME]
```

Compares `sshd -T` (and `sshd -T -C` for every managed account) with the agent's drop-in, and re-hashes the current generation against its record. Fixes nothing. Prints the report as JSON. Exit status: 0 nothing drifted, 3 drift, 2 for a usage or tool error. It also prints the emergency account's check on standard error, one line that never counts as drift: `break-glass: -` while the bundle in force names no break-glass key, `break-glass: usable, account <account>`, or `break-glass: configured: NOT USABLE (<problem codes>), account <account>` (the codes: [host-setup.md](runbooks/host-setup.md), "The break-glass account").

| Flag | Type | Default | Help |
|---|---|---|---|
| `--state-dir` | string | /var/lib/certlease-agent | the applier's state directory |

Also the service flags (without `--reload`), `--probe-account` and `--breakglass-account`.

## identity

```
certlease-agent identity [--state-dir DIR] [--spool DIR] [service flags]
```

Prints the fetcher's TLS identity (from `identity.pub` in the spool) and the SHA256 fingerprint of every host key an enrollment signs with, in the lines `certlease host pending` and `certlease host approve` print. Compare them out of band before an admin approves the host. Changes nothing.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--state-dir` | string | /var/lib/certlease-agent | the applier's state directory |
| `--spool` | string | empty | the spool directory (default <state-dir>/spool) |

Also the service flags (without `--reload`).

## install

```
certlease-agent install --join-file FILE [--root DIR] [--state-dir DIR] [--fetch-user NAME] [--bin-dir DIR]
```

Run as root. Reads the join string that `certlease host join-token` made (a mode 0600 file, never an argument) and lays out the agent's state directory, the fetcher's directory, `pins.json`, `fetch.json` and the two services (systemd units, or OpenRC scripts; with neither it refuses before it writes anything). It does not enable or start the services. A path that exists as a symlink, as the wrong type, with another owner or with a wider mode is refused before anything is written, and so is a `pins.json` that pins something else. The system user given by `--fetch-user` must exist.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--join-file` | string | empty | the file holding the join string (required) |
| `--root` | string | / | the root of the file system the agent's files are under |
| `--state-dir` | string | /var/lib/certlease-agent | the applier's state directory |
| `--fetch-user` | string | certlease-agent | the fetcher's system user (tests set another) |
| `--bin-dir` | string | /usr/local/bin | the directory the units run certlease-agent and certlease-agent-fetch from |

## krl-version

```
certlease-agent krl-version [--root DIR] [--state-dir DIR]
```

Prints one line, `installed KRL version: N`: the KRL version this host enforces (0: none yet). It only reads, takes no lock and changes nothing.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--root` | string | / | the root of the file system the agent's files are under |
| `--state-dir` | string | /var/lib/certlease-agent | the applier's state directory |

## preflight

```
certlease-agent preflight [--state-dir DIR] [--spool DIR] [service flags] [--probe-account NAME] [--breakglass-account NAME]
```

Checks whether the agent can manage this host's sshd without editing `sshd_config`, and prints the result as JSON. It changes nothing except a trial copy of the drop-in, which is removed before it exits. Exit status: 0 when nothing refuses the host, 3 when something does, 2 for a usage or tool error. While the state directory does not exist, as before enrollment, the policy and account checks do not run. It prints the same break-glass line on standard error as `check`, report only: it does not change the exit status.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--state-dir` | string | /var/lib/certlease-agent | the applier's state directory (absent before enrollment) |
| `--spool` | string | empty | the spool directory (optional) |

Also the service flags (without `--reload`), `--probe-account` and `--breakglass-account`.

## reset-directory

```
certlease-agent reset-directory [--root DIR] [--state-dir DIR] [--spool DIR]
```

Run as root. For a host that accepted a directory version a signer restore lost, so that it refuses the re-made chain. Under the apply lock it drops the accepted directory (the bundle, policy and KRL stay), removes every directory file from the spool, and rewrites the outbox's `accepted.json`. The next apply takes the newest directory from the server, as a first install does. Prints what it dropped.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--root` | string | / | the root of the file system the agent's files are under |
| `--state-dir` | string | /var/lib/certlease-agent | the applier's state directory |
| `--spool` | string | empty | the spool directory (default <state-dir>/spool) |

## run

```
certlease-agent run [--spool DIR] [--state-dir DIR] [--interval D] [service flags] [probe flags]
```

Run as root. The applier's loop. Every `--interval` it answers the fetcher's enrollment request in the outbox and applies new signed documents from the spool, as `apply --once` would, except that it never takes over a host set up by hand. Each apply that changed something prints its report as one JSON line. It logs an error and retries; it never ends on one.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--spool` | string | empty | the spool directory (default <state-dir>/spool) |
| `--state-dir` | string | /var/lib/certlease-agent | the applier's state directory (pins.json, accepted/, outbox/) |
| `--interval` | duration | 5s | how often the spool is looked at (at least 1s) |

Also the service flags (with `--reload`) and the probe flags.

## version

```
certlease-agent version
```

Prints `certlease-agent <module version> (<revision>) <go version>`.

# certlease-agent-fetch

Linux only. The agent's unprivileged fetcher, run as the system user `certlease-agent`. It enrolls the host with the join token that `certlease-agent install` left, then polls the agent server over pinned mTLS and writes the signed state into the spool, where the root applier verifies it. It runs no program and opens no listening socket.

```
certlease-agent-fetch [--config FILE] [--dir DIR] [--spool DIR] [--outbox DIR] [--poll D]
certlease-agent-fetch --rotate-identity [--config FILE] [--dir DIR] [--spool DIR] [--outbox DIR]
```

Exit status: 0 on a clean stop or a finished rotation, 1 on an error, 2 for a usage error (a bad flag, an argument, a path that is not absolute, or `--poll` below 1s). It stops on SIGINT or SIGTERM. Every poll ends with a heartbeat, the applier's status with this host's clock offset. The poll interval has a uniform jitter of a sixth of it either way.

`--rotate-identity` replaces the agent's TLS identity once and exits. A new key is written to `identity.next`, the server is asked to switch, signed by the current key, and on its answer `identity.next` becomes `identity.key`. A rotation that was cut off is finished by the next poll or the next `--rotate-identity`. The server allows one rotation an hour.

| Flag | Type | Default | Help |
|---|---|---|---|
| `--config` | string | /etc/certlease-agent/fetch.json | fetch.json |
| `--dir` | string | /var/lib/certlease-agent-fetch | the fetcher's own directory |
| `--spool` | string | /var/lib/certlease-agent/spool | the spool directory |
| `--outbox` | string | /var/lib/certlease-agent/outbox | the applier's outbox |
| `--poll` | duration | 1m0s | the poll interval (at least 1s) |
| `--rotate-identity` | bool | false | rotate the agent's TLS identity once and exit |
