# epistle

A self-hosted mail server for your own domains. epistle runs SMTP, IMAP, POP3
and JMAP with modern email security, on rootless Podman, driven from one CLI.
It has no web interface: you run it through the CLI and its API.

[![CI](https://github.com/Glyndor/epistle/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Glyndor/epistle/actions/workflows/ci.yml)

## Features

- 📨 **SMTP in and out, submission on 587 and 465**, IMAP4rev2, POP3 and JMAP, plus basic CalDAV and CardDAV.
- 🔏 **SPF, DKIM, DMARC, ARC, MTA-STS and DANE**, with DMARC aggregate reports and automatic DKIM key rotation.
- 🧹 **Sieve filters with ManageSieve**, greylisting, DNSBL, ClamAV, and Bayesian and reputation antispam.
- 👥 **Accounts, aliases, catch-all and masked addresses**, TOTP and app passwords; LDAP, SQL and OIDC directories.
- 🌐 **DNS records published for you** on Cloudflare, Route 53, Google Cloud DNS, DigitalOcean, OVH, GoDaddy, Namecheap, Porkbun, Spaceship, Bunny, deSEC, DNSimple, or your own nameserver over RFC 2136. Certificates through ACME.
- 🔒 **Fails closed**: an unknown config key, broken TLS material or a missing secret stops the server instead of degrading it.

## Install

epistle needs **Podman 6.2 or newer** and **podup 8.6.1 or newer**. The Glyndor apt
repository carries both for Debian 13 and Ubuntu 24.04 and 26.04, on x86_64 or
arm64. To install Podman on its own on Debian or Ubuntu:

```sh
curl -fsSL https://apt.glyndor.net/install/podman | sudo sh
```

The mail server installs the same way:

```sh
curl -fsSL https://apt.glyndor.net/install/epistle | sudo sh
sudo epistle init
sudo epistle stack up
```

The installer adds the signed Glyndor apt repository and runs
`sudo apt install epistle`, which brings Podman, podup and `wireguard-tools`. The tools are only installed: epistle configures no WireGuard interface. `init` writes the
configuration, and `stack up` starts the containers and brings them back after
a reboot. `apt upgrade` keeps the server current.

## Quick start

```sh
sudo epistle stack ps        # the containers and their state
sudo epistle status          # is everything running?
sudo epistle dns-records     # the records to publish for your domains
sudo epistle verify-dns      # check that they are published
sudo epistle account add alice --address alice@example.org   # reads the password from stdin
```

Everything else follows `epistle <resource> <action>`: accounts, aliases,
domains, limits, queue, antispam. [Common tasks](docs/cli.md#common-tasks) maps
what you want to do to the command that does it.

## How it runs

```mermaid
flowchart LR
	net([Internet]) -->|25 · 465 · 587 · 993 · 995| mail[mail: epistle]
	mail -->|Unix socket| db[(PostgreSQL)]
	mail -->|Unix socket| clamd[clamd]
	freshclam[freshclam] -->|signatures| clamd
	mail --> data[(Mail data)]
	cli[epistle CLI] -->|podup| mail
```

The mail container keeps the real client address. PostgreSQL and clamd have no
network at all and are reached only through Unix sockets.

## Documentation

| Guide | What it covers |
|---|---|
| [CLI reference](docs/cli.md) | Every command, starting with common tasks |
| [Roundcube](docs/roundcube.md) | IMAP and SMTP setup, authentication, folders, bans and upload limits; client installation remains unverified |
| [Configuration](docs/configuration.md) | The `mail.toml` file, every section and key, secrets |
| [HTTP API](docs/api.md) | Keys and scopes, sending, the delivery log, webhooks, JMAP, SCIM, errors and limits; the routes as [OpenAPI](src/api/openapi/openapi.yaml) |
| [Input validation](docs/validation.md) | Every input rule, where it is defined, which entry points use it and why |
| [Message headers](docs/headers.md) | Which headers the server adds, removes and leaves alone, path by path |
| [Storage](docs/storage.md) | On-disk layout, at-rest encryption, the spool hardening |
| [DNS setup](docs/dns.md) | The records to publish and the supported DNS providers |
| [IP warm-up](docs/operations/warmup.md) | Ramping a new sending address up per receiver group |
| [Receiver groups](docs/operations/queue.md) | The provider behind a recipient domain, the queue they share, and the limits each group has |
| [Sender panels](docs/operations/providers.md) | Enrolling in the provider portals (Postmaster Tools, SNDS, the Yahoo complaint loop), what each shows and the limits it asks the sender to stay inside |
| [Attachments](docs/attachments.md) | What the attachment policy detects, its defaults and limits |
| [Evidence of sending](docs/evidence.md) | Mail classes, the signed and timestamped evidence log, bundles a third party can check |
| [Recovery after a compromise](docs/operations/recovery.md) | What rotating keys fixes and does not, the order to work in, what to tell users |
| [Migration](docs/operations/migration.md) | Moving from Mox, Stalwart or any IMAP server |
| [Reboot test](docs/operations/reboot-test.md) | A script that reboots a throwaway machine and proves the stack came back with nothing recreated, pulled or built |
| [Container stack](docs/operations/container.md) | What `epistle stack` runs and how it is built |
| [Certificates container](docs/operations/container-split.md) | The optional `certs` container that holds the DNS credential and the ACME account key |
| [Security](docs/security.md) and [threat model](docs/threat-model.md) | The controls, what they protect and what they assume |
| [ASVS mapping](docs/asvs.md) | The controls mapped to OWASP ASVS |
| [Performance](docs/operations/performance.md) | The measured hot paths and how to reproduce them |
| [Repository structure](docs/structure.md) | Where the code and its tests live, and the layout rules |
| [Contributing](CONTRIBUTING.md) | Building from source, tests and the contribution flow |

## License

[MIT](LICENSE). Report vulnerabilities privately through the **Security** tab,
never in a public issue.
