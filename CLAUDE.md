# CLAUDE.md

Honeypot Shelf: a FastAPI + htmx web app that manages and monitors
[OpenCanary](https://github.com/thinkst/opencanary) honeypots at the sites of **many companies**, over SSH.

Python 3.15, SQLAlchemy 2.1 async, PostgreSQL, Celery + Redis, Jinja2 + htmx 4, Docker Compose only.

Derived from [debcontrol](https://github.com/sparkycz1/debcontrol): stack, sign-in and the whole SSH layer
are the same, and a `Honeypot` is its `Machine`. Different here: companies instead of roles and groups,
OpenCanary events, no AI assistant.

## Standing rules from the maintainer

- **Security, speed and efficiency come first**, in that order.
- **Merge a PR only after the maintainer has reviewed it**, unless they say otherwise for that PR. Open it, get CI green, answer
  comments, then stop and wait.
- **Use the skills available** (code review, security review, docs, design) for the work they cover.
- **Latest stable versions only.** Close a Dependabot PR that proposes an alpha, beta or rc, with a
  one-line comment saying why.
- **Ask when something is unclear** instead of guessing.
- **Pushing the wiki needs no approval.** The maintainer allows `git push` of the wiki from their own
  PC once the version it describes is released.

## Read first

The [wiki](https://github.com/sparkycz1/honeypot-shelf/wiki) is the source of truth. Read the page before
changing what it describes:

- [Development](https://github.com/sparkycz1/honeypot-shelf/wiki/Development): recipes, htmx 4 differences,
  how pages look.
- [Architecture](https://github.com/sparkycz1/honeypot-shelf/wiki/Architecture): structure, security model,
  FIPS.
- [Home](https://github.com/sparkycz1/honeypot-shelf/wiki/Home#decided-on-purpose): product decisions that are
  settled. Ask before reopening one.

## Commands

```bash
uv sync
uv run pytest -n auto                      # no Postgres, Redis or SSH needed
uv run pytest tests/test_x.py::test_name
uv run ruff check .
uv run mypy app alembic tests
uv run alembic revision --autogenerate -m "..."   # then READ the generated file
uv run --group e2e pytest e2e              # every page in a real browser
uv run --group e2e python -m e2e.screenshots      # docs/screenshots/
uv run --python 3.14 --group fuzz python -m fuzz.run <target> -max_total_time=60   # Linux only
uvx pip-audit --strict -r <(uv export --frozen --no-hashes --no-dev)
```

**Gate before a commit**, all clean: `ruff check .`, `mypy app alembic tests`, `pytest -n auto`,
`alembic heads` (exactly one). The app itself runs only in Docker.
On Windows add `--ignore=tests/test_vpn.py`; five mypy errors in the VPN files and two `test_facts.py` failures
there are known. CI on Linux decides.

**One PR per change, based on `main`.** A PR stacked on another one's branch lands there, and its
release goes missing.

**Every round bumps the version**: `APP_VERSION` in `app/core/version.py` and `version` in
`pyproject.toml` (patch for a fix, minor for a feature, major only when asked), then `uv lock`, all
in one commit. Without `uv lock` the Docker build fails for everyone.

## Access: companies, not roles

A user is a **superadmin** (sees everything) or has `CompanyMembership` rows, each `READ` or `READ_WRITE`
for one company. A honeypot can belong to any number of companies, also none.

- Every path to a honeypot, event, company or schedule goes through `app/auth/scope.py` or
  `app/scheduling/targets.py`. Never trust an id from the client. **Out of scope is 404, never 403.**
- `require_write` means "may write somewhere"; `ensure_company_access(..., write=True)` means "here". Check the
  route itself, not only that a link is hidden.
- Reading a schedule uses `task_within_scope`, changing it `target_within_scope(..., write=True)`.
- A shared honeypot never names its other companies: `companies_shown`.
- Queries over events start from `event_search.event_conditions`.

## What the code does not tell you

**Honeypots**

- `is_reachable` (SSH answers) and `last_seen_at` (OpenCanary's log was read) are two separate signals.
- What is wrong with a honeypot is decided only in `app.services.attention`.
- Every write of `opencanary.conf` goes through `settle` and `problems`: OpenCanary does not start when two
  ports are equal, even of services that are off.
- Scripts that prepare a device only **add**: check before appending to `authorized_keys` or sudoers. Find a
  home with `getent passwd`, since `~` is root's under `sudo`. Give tools such as `gpg` `--batch --yes`.
- The blocklist never lists internal or ignored addresses or honeypots, and its URL is a secret.

**Code**

- **Celery**: the work is `async def _do_thing`, wrapped by a one-line task; tests call the coroutine. Open
  sessions as `db_session.AsyncSessionLocal()` through the module, because workers fork. A task name never
  changes.
- **Compare times** with `as_aware_utc`. SQLite in tests drops the time zone, PostgreSQL does not, so a bare
  comparison can pass the tests and fail in production.
- **Lists** load with `without_details`, `names_only` or `honeypot_of`; `Company.honeypots` raises unless
  loaded. A new list page gets a budget in `tests/test_page_budgets.py`.
- **SQLAlchemy 2.1**: a select of one entity is `Select[Honeypot]`, not `Select[tuple[Honeypot]]`.
- **WebSockets and API tokens skip the middleware**, so they check second factor and access themselves. A
  route that deletes, opens a shell or changes sign-in takes `recent_auth_or_back_to` or
  `require_recent_auth`. A `fetch` that refreshes by itself sends `X-Background-Refresh`.
- **CSP and Trusted Types**: no inline scripts or styles, no `innerHTML`, no CDN. A violation is silent on the
  server, so check in a browser (`e2e`).
- **Crypto stays FIPS-aligned** (AES-256-GCM, SHA-256, limited SSH algorithms). Argon2id for passwords is a
  deliberate exception.
- **Notifications** reach only what the rule's owner sees now. A muted one is logged, never dropped.
- **Outgoing HTTP** is `httpx2`. Its logger stays silenced: URLs hold secrets.
- **A Jinja macro that uses `t(request, ...)`** needs `request` as a parameter.

## Same look as debcontrol

debcontrol is the reference: port its markup, CSS and scripts instead of making a variant; only colors and
logos differ. Files in `shared-ui.json` are identical in both and hold nothing specific to one app. Change them
in debcontrol first, then run its `scripts/sync_shared_ui.py --update` and `--to <this checkout>`, with a PR in
both.

## Checklist for every change

1. **Company scoping**, as above. `tests/test_foreign_company_routes.py` tries every route as an outsider.
2. **API**: what the web can do, the API can too, except what the wiki's REST API page lists.
3. **Wiki**: its own repository (`https://github.com/sparkycz1/honeypot-shelf.wiki.git`, checked out next to
   this one as `../honeypot-shelf.wiki`). Short sentences and tables. Link pages without `.md`, repo files with
   a full `blob/main` URL. Retake a screenshot when its page changed.
4. **Translations**: every text through `t()`, with the key in `en.json` and `cs.json`. Counts pass `count=`.
   Errors from forms and jobs are English where they arise and translated through `message.*`. When a guard
   test fails, fix the locale file.
5. **Upgrade safety**: real installations update in place. A new column is nullable or has a server default; a
   renamed route, setting or task keeps working. New defaults that affect existing installations are named in
   the release notes.
6. **Security**: CSRF on every change, secrets through `encrypt_secret` or hashed.
7. **Audit**: `app.audit.log_event(...)` once, after the commit. A new code needs `audit.action_label.<code>`.
8. **Size**: the defaults fit 50 honeypots in 4 GB. Something that needs more memory changes the limits in
   `docker-compose.yml`, `.env.example` and the wiki's Host Requirements together.

A push to `main` that changes `app/core/version.py` is tagged and released by `release.yml`, with the
commit messages as release notes. So the version commit has a subject users understand and a body
listing **everything** that changed under short headings: features, changed behavior, moved pages,
fixes, API, migrations, upgrade notes. Keep that body in a squash merge, and check that the workflow
went green. A missed version: Actions → Release → Run workflow.

- **Pins**: Docker images by tag *and* digest, Actions by commit SHA with `# vX.Y.Z`. Vendored JS/CSS is
  copied verbatim from the npm tarball after checking `dist.integrity`.
- **CodeQL blocks a PR.** Usual catches: a regex with a nested quantifier, logging something named like a
  secret, an empty `except`. Fix the code instead of dismissing the alert.
