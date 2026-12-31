<p align="center">
  <img src="app/web/static/img/logo.png" alt="Honeypot Shelf" height="90">
</p>

<p align="center">
  <b>Run a fleet of OpenCanary, Cowrie and Dionaea honeypots from one browser tab.</b><br>
  Put decoys at every site, see who touches them, and keep them patched and healthy, for many companies at once.
</p>

<p align="center">
  <a href="https://github.com/sparkycz1/honeypot-shelf/releases/latest"><img src="https://img.shields.io/github/v/release/sparkycz1/honeypot-shelf?color=f2a83a" alt="Latest release"></a>
  <a href="https://github.com/sparkycz1/honeypot-shelf/actions/workflows/ci.yml"><img src="https://github.com/sparkycz1/honeypot-shelf/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/sparkycz1/honeypot-shelf/actions/workflows/codeql.yml"><img src="https://github.com/sparkycz1/honeypot-shelf/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/sparkycz1/honeypot-shelf"><img src="https://api.securityscorecards.dev/projects/github.com/sparkycz1/honeypot-shelf/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-blue" alt="License"></a>
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="https://github.com/sparkycz1/honeypot-shelf/wiki"><b>Documentation</b></a> ·
  <a href="https://github.com/sparkycz1/honeypot-shelf/wiki/REST-API"><b>REST API</b></a> ·
  <a href="https://github.com/sparkycz1/honeypot-shelf/releases"><b>Releases</b></a>
</p>

![Dashboard: every company's honeypots, their health and what they caught](docs/screenshots/dashboard.png)

## What it does

A honeypot is a fake server nobody should ever touch, so any connection to it
is worth a look. [OpenCanary](https://github.com/thinkst/opencanary) turns a
cheap Raspberry Pi into one. Honeypot Shelf looks after many of them.

- **From a fresh system to a working honeypot in one form**, over SSH, with
  live progress. Nothing else runs on the honeypot: no agent, no open port on
  your side.
- **Cowrie and Dionaea too**, read-only: their events, updates and monitoring
  sit next to OpenCanary's, their own settings are never touched.
- **Events, attackers, map.** Every alert, one row per attacking address, and
  a blocklist your firewall can download.
- **Convincing decoys.** 14 templates (a NAS, a mail server, a camera) with
  matching sign-in pages and banners.
- **Upkeep.** Updates with rollback, monitoring, logs, a browser terminal,
  scheduled tasks and maintenance windows.
- **Notifications** by email, webhook and eight chat services, and regular
  reports.
- **Many companies.** Each user gets read or read and write access per
  company, and never sees the others.
- **Secure.** LDAP, OIDC, TOTP and passkeys, a tamper-evident audit log, and a
  REST API scoped like the web. English and Czech.

| | |
|---|---|
| ![Honeypot list](docs/screenshots/honeypots.png) | ![Map of attack sources](docs/screenshots/map.png) |
| **Honeypots**: how each one is doing | **Map**: where the attempts come from |
| ![Activity of one honeypot](docs/screenshots/honeypot-activity.png) | ![Attackers](docs/screenshots/attackers.png) |
| **Activity**: what one honeypot caught | **Attackers**: who, how often, on how many |

## Quick start

You need Linux with Docker and Compose 2.23.1 or newer.

```bash
git clone https://github.com/sparkycz1/honeypot-shelf.git
cd honeypot-shelf
python3 scripts/setup.py
```

The script asks a few questions, creates the secrets and the first
superadmin, and starts everything. Then open `http://<host>:8080` and add a
honeypot, or turn a fresh Raspberry Pi into one with **Initialize**.

> [!WARNING]
> The app speaks plain HTTP. Put TLS in front of it: the bundled
> [Caddy](https://github.com/sparkycz1/honeypot-shelf/wiki/Reverse-Proxy-Caddy), or your own
> [nginx](https://github.com/sparkycz1/honeypot-shelf/wiki/Reverse-Proxy-Nginx) or
> [Traefik](https://github.com/sparkycz1/honeypot-shelf/wiki/Reverse-Proxy-Traefik).

The defaults suit about 50 honeypots. For more, see
[Host Requirements](https://github.com/sparkycz1/honeypot-shelf/wiki/Host-Requirements).
Update later with `./scripts/upgrade.sh`.

## Documentation

- [Installation](https://github.com/sparkycz1/honeypot-shelf/wiki/Installation) and [Configuration](https://github.com/sparkycz1/honeypot-shelf/wiki/Configuration): setup by hand, choice of database, every setting, backups
- [Honeypot Management](https://github.com/sparkycz1/honeypot-shelf/wiki/Honeypot-Management) and [Initialize](https://github.com/sparkycz1/honeypot-shelf/wiki/Honeypot-Initialize)
- [REST API](https://github.com/sparkycz1/honeypot-shelf/wiki/REST-API)
- [Everything else](https://github.com/sparkycz1/honeypot-shelf/wiki), feature by feature

## Security, contributing, license

Report a vulnerability privately, see [SECURITY.md](.github/SECURITY.md).
Issues and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).
Honeypot Shelf is the sister project of
[debcontrol](https://github.com/sparkycz1/debcontrol), was first built for
[Faster CZ](https://www.faster.cz/), and most of it is vibecoded.

[PolyForm Noncommercial 1.0.0](LICENSE): free for noncommercial use.
Commercial use needs a separate agreement.
