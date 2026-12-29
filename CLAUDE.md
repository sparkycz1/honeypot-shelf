# CLAUDE.md

Guidance for Claude Code when working in this repo.

## Standing rules from the owner

Jakub (GitHub `sparkycz1`) set these for every change, by Claude or anyone
else. They come first; the rest of this file is how to follow them here.

1. **Security, speed and efficiency come first** — in the code you write
   and in how you work.
2. **Never merge a pull request until Jakub has reviewed it**, unless he
   explicitly says otherwise for that PR. Open it, get CI green, and stop.
3. **Use every skill and tool available** (code review, security review,
   documentation, testing, ...) instead of doing by hand what a skill
   already does well.
4. **The wiki, the REST API and the translations stay current with the
   code, always.** Every feature is documented in the wiki, reachable
   through the REST API, and translated in every locale — in the same
   round of work, not "later". A feature the API can't reach yet is a gap
   to close (or a deliberate exception listed on the wiki's REST API page).
5. **Latest stable technology only** — no alpha, beta or release
   candidate versions of anything. Close a Dependabot PR that proposes a
   pre-release, with a short comment saying why.
6. **When something is unclear or doesn't make sense, ask** before
   building on a guess.
7. **The wiki is for reading**: clear structure, short paragraphs,
   screenshots and diagrams, color (badges, callouts). Screenshots are
   regenerated with `python -m e2e.screenshots` (see
   [wiki/Development](https://github.com/sparkycz1/honeypot-shelf/wiki/Development)).

## What this is

Honeypot Shelf: FastAPI + htmx, **manages and monitors a fleet of
[OpenCanary](https://github.com/thinkst/opencanary) honeypots** (Raspberry
Pis at customer sites) across **multiple companies**, with per-company
RBAC. Server-rendered Jinja2 + htmx, no SPA. Python 3.15, SQLAlchemy 2.1
async + PostgreSQL, Celery + Redis, Docker Compose only.

**Derived from a sister project, [debcontrol](https://github.com/sparkycz1/debcontrol)**
(Debian fleet management, same team) — reused near-verbatim: the stack,
reverse-proxy setup, project layout, the *entire* auth system (local/LDAP/
OIDC, sessions, TOTP, WebAuthn/passkeys, API tokens, audit log, CSRF/CSP/
headers), and the **entire SSH management layer** (`app/ssh/`, host-key
pinning, the browser terminal, facts/packages/services/monitoring/update
sweeps, power actions, Scheduling, the REST API) — a `Honeypot` is managed
exactly like debcontrol's `Machine`. **Not** reused: debcontrol's
`Role`/`Permission` matrix (see RBAC below), its machine-group scoping
(replaced by `Company` scoping), and its AI assistant. When something
isn't explained here, debcontrol's repo/wiki is probably the reference
this was ported from.

**Genuinely new here**: OpenCanary event ingestion — an SSH poll of each
honeypot's own log, no forwarder/push endpoint (`app/db/models/
honeypot_event.py`, `app.services.honeypot_events`) — and the
company-scoped Dashboard on top of it — see
[wiki/Architecture](https://github.com/sparkycz1/honeypot-shelf/wiki/Architecture).

## RBAC: the one thing genuinely different from debcontrol

**No roles, no groups — but not single-company either.** Every user
either:

- is a **superadmin** (`User.is_superadmin`) — sees/manages every company,
  every honeypot, Users, Companies, Settings, the Audit log; no
  memberships at all; or
- holds zero or more `CompanyMembership` rows
  (`app/db/models/company_membership.py`), each naming one `Company` and
  one **`AccessLevel`** (`READ`/`READ_WRITE`), independent per company —
  the same person can be `READ_WRITE` at one company and `READ`-only at
  another. `READ_WRITE` on a company covers everything for *that*
  company — no separate "terminal permission" the way debcontrol's
  `action.terminal` was its own grant.

**`Honeypot` is many-to-many with `Company` too** (`honeypot_companies`,
a plain link table) — a honeypot can belong to any number of companies,
including zero (superadmin-visible only). A company's own page can
*attach* an already-existing honeypot/grant an already-existing user
access, additively, alongside creating a brand-new one — see
[`app/web/routes/companies.py`](app/web/routes/companies.py)'s
`attach_existing_honeypot`/`attach_existing_user` (and their `detach_*`
counterparts). Deleting a `Company` only ever removes those links now,
never the honeypot or user account itself.

See [`app/db/models/user.py`](app/db/models/user.py)'s docstring for the
full reasoning, and [`app/auth/scope.py`](app/auth/scope.py) for
enforcement (`require_write` = "can write at all, on any company",
`ensure_company_access`/`visible_company_ids`/`has_company_access`/
`can_write_company` = "which company/companies"). **Out-of-scope reads
404, never 403** — a 403 would itself leak that the company/honeypot
exists. Companies, Users, Settings, and the Audit log are
**superadmin-only** end to end — see [wiki/Home](https://github.com/sparkycz1/honeypot-shelf/wiki/Home).

## Commands

```bash
uv sync                          # install deps into .venv (needed for tests/lint/mypy)
uv run pytest -n auto            # full suite on every core — no real Postgres/Redis/Celery broker touched
uv run pytest tests/test_x.py    # one file
uv run ruff check .              # lint
uv run mypy app alembic tests    # type check (strict for app/ and alembic/)
uv run alembic revision --autogenerate -m "..."   # after changing a model — READ the generated file
uv run alembic upgrade head
uv run alembic heads             # must show exactly one head before committing a migration
uv run --python 3.14 --group fuzz python -m fuzz.run <target> -max_total_time=60   # Linux only; Atheris has no 3.15 wheels yet, so 3.14 (and no `uv sync --all-groups`)
uvx pip-audit --strict -r <(uv export --frozen --no-hashes --no-dev)   # known CVEs, same as CI
```

On Windows the suite needs `--ignore=tests/test_vpn.py` (it imports
Linux-only `pwd`/Unix sockets), mypy reports 5 platform-only errors in
`app/services/wireguard.py`/`vpn_control_server.py`/`tests/test_vpn.py`,
and two `tests/test_facts.py` lscpu-parsing tests fail locally while
passing in CI — none of these is a regression; CI (Linux) is the
reference.

No supported way to run the app outside Docker: `docker compose up -d
--build`. See [wiki/Installation](https://github.com/sparkycz1/honeypot-shelf/wiki/Installation).

**Before committing**, run the gate: `ruff check .`, `mypy app alembic
tests`, `pytest`, `alembic heads` (single head) — all clean. CI
(`.github/workflows/ci.yml`) runs the exact same gate plus `pip-audit` on
every push/PR.

**One PR per change, always based on `main`.** Never stack a PR on
another open PR's branch: merging the upper one first lands it in that
branch instead of `main`, so no tag or release is cut and the change
silently goes missing (this happened with #38 → re-opened as #41). If
work depends on an unmerged PR, rebase onto `main` once it merges, then
open the next PR against `main`.

**Every round of changes** bumps `APP_VERSION` (`app/core/version.py`)
**and** `version` in `pyproject.toml` together (patch for a fix, minor for
a feature, major only if explicitly asked) — then `uv lock` and commit
`uv.lock` in the same commit.

## Current state

Everything in [wiki/Home](https://github.com/sparkycz1/honeypot-shelf/wiki/Home)'s highlights table is real and
verified end-to-end against real Postgres, not just "imports without
error": the full domain model and auth stack, company scoping, event
ingestion, the Dashboard, full Honeypot CRUD (terminal, facts/packages/
services, updates with rollback, power, the read-only-root + OpenCanary
module-editor Config tab), Company CRUD, Scheduling, the REST API,
Initialize (provisions a bare Pi into a working honeypot over SSH — see
[wiki/Honeypot-Initialize](https://github.com/sparkycz1/honeypot-shelf/wiki/Honeypot-Initialize)), VPN
connectivity (NetBird/WireGuard, see
[wiki/Architecture](https://github.com/sparkycz1/honeypot-shelf/wiki/Architecture)), complete English+Czech
i18n, and CI. Check `uv run pytest` for the current test count rather
than trusting a number in prose. Settled product decisions (only a
superadmin creates companies/honeypots/users, self-service per-user
Notifications rather than admin-authored rules, audit log/Settings
superadmin-only, ...) live in
[wiki/Home](https://github.com/sparkycz1/honeypot-shelf/wiki/Home) — don't relitigate those without asking.

Periodically synced against upstream debcontrol for fixes that apply to
both (proxy-header support, FIPS-aligned crypto defaults, backup/restore
scripts, ...) — check that project's release history when in doubt why
something here works a certain way.

### Lessons worth remembering (not obvious from the code alone)

- **A "the mechanical port was verified end-to-end" claim covers what was
  *tested* at the time, not a guarantee nothing was missed.** Real bugs
  have slipped through this exact way more than once (a debcontrol
  leftover CSS class, a whole client-side asset never actually copied
  over, a Celery beat schedule silently missing 11 of its 14 entries since
  the first commit) — re-check a claim like this against the files on
  disk before trusting it, don't just trust the prose.
- **Any SSH-provisioning code (Initialize, onboarding, key pushes) must
  stay strictly additive.** `grep -qxF`-check before appending to
  `authorized_keys`/sudoers — never remove or overwrite something already
  there by hand. Use `getent passwd` for a home directory, never `~` —
  scripts often run wrapped under one `sudo`, where `~` resolves to the
  escalated account's home, not the target's.
  See [wiki/Honeypot-Management#superadmin-personal-ssh-keys](https://github.com/sparkycz1/honeypot-shelf/wiki/Honeypot-Management#superadmin-personal-ssh-keys).
- **A `POST` used as a testing/debugging tool without a pty (e.g. `gpg
  --dearmor`) can silently prompt on `/dev/tty` and fail with a cryptic
  error instead of just doing the thing** — prefer `--batch --yes`-style
  non-interactive flags over trusting a tool won't ever prompt.
- **`READ` vs `READ_WRITE` gating is per-route, not per-page** — a page
  can look gated in the nav while an underlying route has no
  `require_write` at all. When adding a tab/page, check the route itself,
  not just whether a nav link is hidden.
- **FIPS-aligned crypto is a deliberate, ongoing constraint** (AES-256-GCM
  at rest, SHA-256 signed tickets, a restricted SSH KEX/cipher/MAC set) —
  see [wiki/Architecture#fips-alignment](https://github.com/sparkycz1/honeypot-shelf/wiki/Architecture#fips-alignment).
  The one intentional exception is Argon2id for password hashing (not
  FIPS-approved, kept anyway — meaningfully more GPU/ASIC-resistant than
  PBKDF2). Don't "fix" that without asking.

## Architecture, beyond what one file shows

- **Two independent "is this honeypot alive" signals coexist — don't
  conflate them.** `Honeypot.is_reachable`/`last_ping_at` is the
  SSH-management-plane check (a periodic unauthenticated TCP connect).
  `Honeypot.last_seen_at`/`last_seen_ip` is when it last pushed an
  OpenCanary *event* (see `app.services.honeypot_status.is_online`/
  `status_of`) — a honeypot can be SSH-reachable with OpenCanary down, or
  vice versa. The Dashboard's "online" count uses the event signal; the
  SSH-facts-derived counts (`needs_updates`, etc.) use the other.
  `CompanySnapshot` (the Dashboard trend chart's daily rollup) stores
  both.
- **Every timestamp comparison in Python (not SQL) must normalize
  naive-vs-aware first** — SQLite (what tests run against) drops tzinfo on
  round-trip; real Postgres columns never do. Reuse
  `app.services.honeypot_status.as_aware_utc`/`is_online` (or the
  identical pattern in `User.is_locked_out`/`app.audit._normalized_timestamp`)
  for any new Python-side datetime comparison — a bare `a >= b` that works
  against SQLite in a hand-run test can still `TypeError` against real
  Postgres, and `pytest` won't catch it unless a test actually exercises
  it (see `tests/test_dashboard.py`).
- **Every `ScheduledTask` belongs to exactly one company**
  (`owner_company_id`) — `ALL_HONEYPOTS` means "every honeypot in this
  schedule's own company," not the whole fleet. `app.scheduling.targets.
  task_within_scope` (read, `write=False`) vs. `target_within_scope(...,
  write=True)` (create/edit) are genuinely distinct — mixing them up
  silently makes schedules invisible to `READ`-only users.
- **The async/sync seam** and **fork safety** (Celery workers rebuild the
  DB engine after forking) are copied verbatim from debcontrol — see
  [`app/tasks/celery_app.py`](app/tasks/celery_app.py)'s docstring.
- **CSP is strict — no inline scripts or styles, no CDN.** htmx, Swagger
  UI, xterm.js (+ fit/webgl addons) and OS-badge SVGs are vendored under
  `app/web/static/`. New CSS reads colors through `--color-*` custom
  properties in `style.css`. htmx's own indicator styles are switched
  off in `base.html` (`htmx-config`), and the terminal's DOM-renderer
  fallback gets its rules from `css/xterm-csp.css` — a CSP violation is
  silent server-side, so check the browser console for anything
  CSP-adjacent.
- **SQLAlchemy 2.1 typing**: a select of one entity is `Select[Honeypot]`,
  not the 2.0-style `Select[tuple[Honeypot]]` (which 2.1 reads as "one
  column of type tuple" and breaks every `.scalars()` downstream).
- **Maintenance windows** (`app.services.maintenance_windows`) belong to
  one company each, like a scheduled task. While active they always mute
  "unavailable"/"available again" notifications for covered honeypots,
  mute new-alert notifications only when `mute_alerts` is set (an alert
  is a security signal), and skip covered honeypots in scheduled tasks
  when `pause_scheduled_tasks` is set. A muted send is logged with
  `NotificationLog.muted_by`, never dropped silently.
- **Events grouped or filtered anywhere go through
  `app.services.event_search.event_conditions`** (company scope, ignored
  sources, ranges) — a new event query that builds its own `WHERE` is how
  one company sees another's data. How serious an event is comes from
  `app.services.event_severity`, never stored.
- **The blocklist** (`app.services.blocklist`) never lists an internal or
  ignored address or a honeypot, and one whose sender can be forged
  (`SPOOFABLE_TYPES`) only when the company asked for scans; sharing
  between companies gives addresses only. Its feed URL is a secret: only
  the hash is stored, and `app.core.logging` keeps it out of the access log.
- **What is wrong with a honeypot** is decided in one place,
  `app.services.attention`: the Dashboard's list and tiles, the list's
  order and `status` filter and `GET /api/v1/attention` all read it. A new
  problem gets a `Kind`, a Python and (if a list sorts by it) an SQL form,
  and `attention.*` keys; colour on a page is for problems only.
- **Theme and contrast**: every `--color-*` is `light-dark(<light>,
  <dark>)`, and `data-theme` (dark, light, system; `app.services.ui_theme`)
  only sets `color-scheme`. Red and green *text* uses
  `--color-danger-text`/`--color-ok-text`, the plain ones are for borders
  and fills. Aim for WCAG AA: 4.5:1, 24px targets, a name on every control.
- **One look for every page** (`tests/test_ui_consistency.py`): icons come
  from `partials/_icon.html` (Lucide, one stroke), never an emoji; a page has
  one filled `.button`, the rest are `.button-secondary` (and a filled red one
  only where something is confirmed); buttons and fields share the height
  `--control`; spacing sits on a 4 px grid; tabs of one thing use one width.
- **The hexagon** (`partials/_status_mark.html`) is the logo's cell and means
  only "how this honeypot is doing": full, half full, empty, from
  `app.services.attention`, always next to the words.
- **Unusual-activity notifications** (`app.services.unusual_events`) are
  announced once: `UnusualNotice` remembers it, `muted_until` marks one a
  maintenance window swallowed, so it is news again afterwards.
- **Regular reports** (`app.services.reports`, `NotificationReport`) belong
  to one user, like a notification rule, and work out what they cover from
  what that user can see when they are sent. `next_run_at` moves on before
  anything goes out, so a report never comes twice. The e-mail's HTML keeps
  every style in `templates/email/report.css`: the preview's CSP allows
  exactly that block by hash, so no `style=` attribute in it.
- **A notification rule reaches only what its owner sees now**
  (`app.tasks.jobs._matching_notification_rules`): it outlives their access.
- **OpenCanary templates** (`app.services.opencanary_templates`) decide
  every decoy service and nothing else in `opencanary.conf`; a service on
  the port the honeypot is managed over stays off. The Config tab
  (`?template=`), the API and the templates page share one `merge`.
- **Every write of `opencanary.conf` goes through `settle` and `problems`**
  (`app.ssh.opencanary_config`, called by the write job): OpenCanary does not
  start when two `*.port` settings are equal, even of services that are off,
  so `settle` parks those on 20001 and up, and `problems` refuses what would
  not run or would take the management port.
- **Skins** (`app.ssh.opencanary_skins`): web pages live in
  `app/opencanary_skins` and reach a honeypot only with a saved
  configuration, as `http.skin` = an absolute path; people and the API see
  the short name. A page is ASCII, loads nothing, names no maker and has
  `username`, `password` and the `STARTERR` marks. After changing one run
  `python -m e2e.skin_previews`. OpenCanary's own `basicLogin` answers `/`
  with an error, so no template uses it.
- **Lists load honeypots without their inventories**
  (`app.db.honeypot_columns`: `without_details`, `names_only`,
  `honeypot_of`); a column left out raises when read. `Company.honeypots`
  and `.memberships` are `lazy="raise"`: `selectinload` them or count
  (`company_stats.honeypot_counts`). `tests/test_page_budgets.py` fails a
  page that asks once per honeypot or parses too much JSON.
- **A honeypot shared by companies never names the others**: pages,
  exports and the API go through `app.auth.scope.companies_shown`, a
  company's syslog collector gets only its own name.
  `tests/test_foreign_company_routes.py` walks every route with a
  `{honeypot_id}`/`{company_id}` as an outsider and expects 404.
- **Every page fits every screen**, 320 px to 4K: `e2e/test_pages.py`
  opens each at `SIZES` and fails when something sticks out. On a phone
  `table-cards.js` turns a `.data-table` of more than two columns into
  cards.
- **Country names** are translated by `country_name(request, code, name)`
  from the `countries` section of a locale file, web pages and e-mail
  only.
- **Exports are streamed** (`app.web.streamed_export.export_response`), never
  collected in memory. **Metrics** (`GET /api/v1/metrics`,
  `app.services.prometheus_metrics`) are company-scoped like everything else.
- **Live updates are a doorbell, not a data feed** (`app/services/
  live_updates.py` → `app/web/routes/live_ws.py` → `static/js/
  live-updates.js`): a push carries only `{"kind": ...}` on a
  `honeypotshelf:live:...` Redis channel; the page then re-runs its own
  permission-checked fetch.
- **htmx is version 4** (vendored, configured in `base.html`), and most
  examples online are for 2.x. What bites: `htmx:before:swap` fires on the
  element that made the request, not on the target (targets are in
  `detail.tasks`), so a script that sets up swapped-in content listens for
  `htmx:after:settle`; attributes are not inherited without `:inherited`;
  a second request from the same element queues unless `hx-sync` says
  otherwise.
- **Trusted Types are enforced** (`security_headers.TRUSTED_TYPES`,
  `static/js/trusted-types.js`): assigning a string to `innerHTML` and the
  like throws in the browser. Build nodes, or let htmx swap server-rendered
  HTML; `tests/test_htmx_hardening.py` fails on a new sink.
- **Signing in has three gates after the session itself**, all set in
  Settings → Security and cached by `app.auth.session_policy`: a required
  second factor (`app.auth.second_factor`; also checked for API tokens and
  WebSockets, which the middleware never sees), inactivity (a request with
  `X-Background-Refresh` doesn't count, so a new self-refreshing `fetch`
  must send it), and a recent proof of identity (`app.auth.reauth`). A new
  route that deletes something for good, opens a shell or changes how
  someone signs in takes `recent_auth_or_back_to("<page>")` (a form) or
  `require_recent_auth` (a page).
- **Self-refreshing panels** swap with `innerMorph`/`outerMorph` (focus and
  open boxes stay), except where charts live, whose script expects new
  nodes. They carry `data-quiet-swap` (a whole page's
  content) or `data-flash-swap` (a smaller panel, highlighted when its
  text changed); `quiet-swap.js` drops a response identical to the last.
- **Error texts are written in English where they arise** (validation,
  jobs, shared by API, audit log and web) and translated when a page shows
  them: `{{ message_text(request, error) }}`, backed by `message.*` keys.
  A new one needs its key in every locale (`tests/test_messages.py`).
- **Audit logging** (`app.audit.log_event`) is hash-chained, called once
  per human-initiated mutation, action codes `lowercase.dot.separated`
  (e.g. `honeypot.create`, `user.access_level.update`).
- **UI strings go through `t()`**, backed by `app/i18n/` (English + Czech)
  — coverage is complete, including tab-navigation labels built in Python.
  Extend it by adding the key to **every** `app/i18n/locales/*.json` file,
  not just one. **A Jinja macro that calls `t(request, ...)` — directly,
  or via `{% include %}` inside its own body — needs `request` as an
  explicit parameter**: macros don't inherit the calling template's
  context by default, so omitting it fails at render time with
  `UndefinedError: 'request' is undefined` (not a syntax error — a plain
  parse check won't catch it).

## Same look as debcontrol

The two apps are meant to look and behave almost the same — layouts,
toolbars, cards, tables, charts, the log viewer — differing only in
colors and logos. debcontrol is the reference: when a page here differs
from its debcontrol counterpart, port debcontrol's markup, CSS and JS
rather than inventing a variant, and when a UI pattern changes in one
app, carry it to the other. Concretely:

- Charts are `app/web/charts.py` + `macros/charts.html`'s `chart_card`
  + `static/js/monitoring-chart.js`, all ported verbatim (Monitoring and
  Activity tabs, Dashboard). There is no second chart style — don't add
  one.
- A honeypot tab is a `.monitoring-toolbar`, then a `.monitoring-grid`
  of `.chart-card`s, then full-width `.chart-card-wide` table cards
  (`.monitoring-table-wrap`, `th[data-sort]`, `[data-table-filter]`).
- The Logs tab is debcontrol's: source cards, the labelled
  `.log-toolbar`, the `.log-viewer`; "Honeypot" stands where debcontrol
  has "Docker".
- New CSS uses only `--color-*` variables, so each app keeps its own
  palette.

**Shared files.** The files listed in `shared-ui.json` (the chart code and
script, a few templates, the search and time-window helpers) are
word-for-word identical to debcontrol's. `tests/test_shared_ui.py` fails
when one changes here only, and the weekly "Shared files" workflow compares
the two repositories directly. Change a shared file in debcontrol first,
run `python scripts/sync_shared_ui.py --update` there and `--to <this
checkout>`, and open a PR in both. Nothing app-specific goes into a shared
file — translation keys under `monitoring.*`, `ack.*` and `search.*` exist
in both apps for that reason.


## Checklist for every change

1. **Company scoping.** Any new read/write path touching a honeypot,
   event, company, or scheduled task must go through
   `app.auth.scope`/`app.scheduling.targets` — never trust a
   `company_id`/`honeypot_id` from the client without checking it against
   the current user, and never reuse a `write=True` scope check for a
   read-only listing.
2. **Wiki parity.** The wiki is **only** the live GitHub wiki now
   (https://github.com/sparkycz1/honeypot-shelf/wiki) — its own separate
   git repo (`honeypot-shelf.wiki.git`), not a folder in this one. Update
   the relevant page(s) in the same round of work — [Home](https://github.com/sparkycz1/honeypot-shelf/wiki/Home)'s
   highlights table, [Architecture](https://github.com/sparkycz1/honeypot-shelf/wiki/Architecture) for *why*/how it works — by cloning
   that repo (`git clone https://github.com/sparkycz1/honeypot-shelf.wiki.git`),
   editing, committing, and pushing directly; there's nothing to sync
   back into *this* repo. A link from a wiki page to another wiki page
   must **not** end in `.md` (e.g. `(Architecture)`, not
   `(Architecture.md)`) — GitHub's wiki renderer treats a `.md`-suffixed
   internal link as a raw-file path rather than a page reference, so it
   opens the raw source instead of the rendered page. A link from a wiki
   page to something in *this* repo (not another wiki page) does need a
   real URL — `blob/main/...` for a file, `raw.githubusercontent.com/
   .../main/...` for an image — since a relative path only resolves
   inside whichever repo the file is actually sitting in. A new or
   changed REST endpoint also goes on
   [REST API](https://github.com/sparkycz1/honeypot-shelf/wiki/REST-API), a
   new `.env` variable on
   [Configuration](https://github.com/sparkycz1/honeypot-shelf/wiki/Configuration),
   and a visibly changed page gets its screenshot retaken
   (`python -m e2e.screenshots`, images in `docs/screenshots/`).
3. **i18n parity.** Any new/changed user-facing string goes through
   `t(request, "...")` and gets a key in `app/i18n/locales/en.json` *and*
   `cs.json`. Guarded by tests: `tests/test_i18n_template_keys.py` fails
   on a `t()` key (template or Python) missing from `en.json`, and
   `tests/test_audit_labels_and_nav.py` on an audit action code without an
   `audit.action_label.<code>` in every locale. Fix the locale files, not
   the test.
4. **Upgrade safety.** Real Alembic migration, deployed with real data —
   a new column must be nullable or have a safe server default, and a
   renamed/removed route or config key must not break someone silently.
5. **Security.** CSRF on every mutating web route, `require_write` +
   company scoping on both web and API sides, secrets only ever
   `encrypt_secret`/stored hashed, no new inline script/style (CSP).
6. **Current, not legacy, tech.** Match what's already here (Python 3.15,
   SQLAlchemy 2.1 async, Pydantic v2, FastAPI, htmx 4.x, `httpx2` — not
   `httpx` — for outbound HTTP). `[tool.uv]
   prerelease = "disallow"` keeps `uv lock --upgrade` from reaching for an
   alpha (it once picked kombu 5.7.0a1 to get a newer redis-py).
   **Pinned versions stay pinned**: Docker base images by tag *and*
   digest, GitHub Actions by commit SHA with a `# vX.Y.Z` comment,
   Postgres/Redis/Caddy by exact patch — update tag and pin together.
   Vendored JS/CSS is copied verbatim from the npm tarball after checking
   its `dist.integrity` hash, never hand-edited.
7. **CodeQL runs on every PR** and blocks on a new alert. Typical catches:
   a regex with a nested quantifier (`py/redos` — keep it linear, one
   character class instead of `(?:\.[a-z.]+)+`), clear-text logging of a
   secret-looking name, an empty `except`. Fix the code (or comment an
   intentional `except`), don't dismiss the alert.
8. **Test it.** Add/extend a test in `tests/` — the suite runs against
   in-memory SQLite (see `tests/conftest.py`), fast, no real Postgres/
   Redis needed. Run the whole gate before considering the change done.
9. **Tag and release.** `.github/workflows/release.yml` does this
   automatically: a push to `main` that changes `app/core/version.py` gets
   tagged `vX.Y.Z` and a GitHub release (notes = each commit's subject
   *and full body* since the previous tag, minus commits that only touch
   CI, tests, docs or version numbers). So the version commit's message
   **is** the release notes — a user-facing subject plus a body listing
   everything that changed; with a squash-merged PR, make sure the squash
   commit keeps that body. Check the workflow run went green. A version
   that never got its tag: Actions → Release → Run workflow (`version` +
   the commit on `main` that carries it). Merged PR branches are deleted
   by `.github/workflows/cleanup-branches.yml`.

None of this means doing every possible thing for every tiny change — it
means actually checking each of these against what you just did, and
either handling it or explicitly deciding (and saying) it doesn't apply
this time.
