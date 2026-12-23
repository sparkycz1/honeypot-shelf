"""Honeypot Shelf user accounts.

Every account is created inside Honeypot Shelf first — there's no auto-provisioning
from LDAP or OIDC (see `app.auth.login`, `app.auth.oidc`). `auth_provider`
just decides *how* that account proves who it is:

- `LOCAL`: a password stored here (`password_hash`, argon2id — see
  `app.auth.security`).
- `LDAP`: binds against the directory configured in Settings, using this
  account's `username` as the LDAP username — no separate field for that
  (see `app.auth.ldap`).
- `OIDC`: redirected to the configured provider; the account is matched by
  comparing `username` against a claim from the ID token (which claim is
  configurable in Settings — `app.db.models.app_settings.AppSettings.oidc_username_claim`).

`LOCAL` and `LDAP` accounts can additionally enroll TOTP (`app.auth.totp`);
`OIDC` accounts can't — the provider's own MFA (if any) is what backs that
login instead.

## RBAC: any number of companies, each with its own access level — no roles, no groups

Still deliberately much flatter than debcontrol's role/permission matrix,
but **not** single-company any more: a non-superadmin user holds zero or
more `CompanyMembership` rows (`app.db.models.company_membership`), each
naming one `Company` and one `AccessLevel` (`READ` or `READ_WRITE`) —
independent per company, so the same person can be `READ_WRITE` at one
company and `READ`-only at another. Zero memberships means logged-in but
scoped to nothing. There is still nothing in between `READ`/`READ_WRITE`,
no per-honeypot grants, and no custom roles to define. A `READ` membership
sees that company's honeypots/events/dashboard only; `READ_WRITE`
additionally manages that company's honeypots (register/rename/delete/
attach/detach) and acknowledges/annotates events — see
`app.auth.permissions`/`app.auth.scope` for the exact matrix.

**`is_superadmin`** is the one deliberate exception: a superadmin holds no
`CompanyMembership` row at all — it can see and manage every company,
every honeypot, and the Users/Companies admin pages. It exists because
Honeypot Shelf itself (the operator running honeypots for many customer
companies) needs a cross-tenant view; it is not part of the per-company
READ/READ_WRITE model and is granted by another superadmin only.
"""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Integer,
    LargeBinary,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.models.access_level import AccessLevel as AccessLevel  # re-exported
from app.db.pg_enum import pg_enum


class AuthProvider(enum.StrEnum):
    LOCAL = "local"
    LDAP = "ldap"
    OIDC = "oidc"



class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)

    # Always stored lowercased (app.schemas.user normalizes it) — the login
    # identifier, the LDAP bind username, and (compared against a claim) the
    # OIDC identity, all at once. See the module docstring.
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # This account's own email — self-service (My account → Notifications),
    # or set by an admin from the Users edit form. Not used for login (see
    # `username` above); its only consumer today is Notifications, as the
    # default destination address for a rule with no per-rule `target_email`
    # override (`app.services.notifications.resolve_target`). Not validated
    # as deliverable (no confirmation email sent), only as a plausible
    # address shape (`app.schemas.user`).
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # This account's own UI language, self-service (My account → Language) —
    # a locale *code* (e.g. "en", "cs"). `None` means "use the default"
    # (English). See app/i18n/__init__.py.
    locale: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # Colour theme: "dark", "light" or "system" (follow the OS); None means
    # the `theme` cookie's choice, else dark (`app.services.ui_theme`).
    theme: Mapped[str | None] = mapped_column(String(8), nullable=True)
    # This account's own Dashboard: `{"order": [...], "hidden": [...]}` of
    # section keys, read through `app.services.dashboard_layout.resolve`.
    # None = the default order with everything shown.
    dashboard_layout: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    auth_provider: Mapped[AuthProvider] = mapped_column(
        pg_enum(AuthProvider, name="auth_provider"), nullable=False
    )
    # Only ever set for AuthProvider.LOCAL.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Set when an admin assigns a new password (creation, or a reset) — the
    # user is forced to pick their own before doing anything else. Never set
    # for LDAP/OIDC accounts (there's no Honeypot Shelf-side password to change).
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # A disabled account can't log in and gets no new sessions, but is kept
    # (not deleted) so its username stays out of the audit trail's history
    # without orphaning past entries.
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Whether this user is allowed to create/use API tokens at all — see
    # `app.auth.api_tokens`. Checked both at token-creation time and live on
    # every API request, so unchecking it cuts off existing tokens
    # immediately.
    api_access_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # --- RBAC: company + access level (see module docstring). Both NULL for
    # a superadmin, both required otherwise — enforced by the CheckConstraint
    # above. ---
    is_superadmin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # One row per company this user has access to, each with its own
    # `access_level` — see `app.db.models.company_membership`. A
    # superadmin holds none; enforced in application code (the New/Edit
    # user forms), not a DB constraint — see the module docstring.
    memberships: Mapped[list[CompanyMembership]] = relationship(
        back_populates="user", cascade="all, delete-orphan", lazy="selectin"
    )

    # --- TOTP (see app.auth.totp) — available for LOCAL and LDAP, not OIDC ---
    totp_secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    totp_confirmed_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # The time step of the last accepted code: that code and older ones are
    # refused from then on (`app.auth.login.consume_totp_code`).
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    # --- Brute-force lockout — shared by password checks and TOTP checks,
    # see app.auth.login. Reset to 0/None on any successful login step. ---
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(nullable=True)

    last_login_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # A superadmin's own personal SSH public key(s), self-service (My
    # account → SSH public keys) — one `authorized_keys`-ready line per
    # entry, newline-separated, never encrypted (these are public keys, not
    # secrets). Only ever read for a superadmin: Initialize
    # (`app.web.routes.initialize_ws`) pushes every superadmin's keys onto
    # a freshly provisioned device, and "Push to every honeypot" on the
    # account page (`app.tasks.jobs.push_superadmin_ssh_keys`) does the
    # same for the existing fleet — a company-scoped user can fill this in
    # too (nothing stops them), but nothing reads it for one, matching
    # `NEW_SSH_PORT`'s "superadmin-only, by design" reasoning: granting
    # host-level SSH into every honeypot fleet-wide is a superadmin-tier
    # capability, not something company scoping should ever widen.
    # `app.auth.ssh_keys.parse_ssh_public_keys` is what validates/parses
    # this at write time — never stored un-parsed.
    ssh_public_keys: Mapped[str | None] = mapped_column(Text, nullable=True)

    sessions: Mapped[list[UserSession]] = relationship(
        back_populates="user",
        foreign_keys="UserSession.user_id",
        cascade="all, delete-orphan",
    )
    totp_recovery_codes: Mapped[list[TotpRecoveryCode]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    webauthn_credentials: Mapped[list[WebAuthnCredential]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    api_tokens: Mapped[list[ApiToken]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    notification_rules: Mapped[list[NotificationRule]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    notification_reports: Mapped[list[NotificationReport]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )

    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), nullable=False
    )

    def can_write(self) -> bool:
        """Superadmin, or `READ_WRITE` on **at least one** company — the
        generic "may this account write at all" signal used for nav-level
        gating (Initialize, Scheduling's own landing page — neither is
        scoped to one company). Per-company enforcement is a separate,
        narrower check — see `app.auth.scope.has_company_access`/
        `can_write_company` below, and `app.auth.permissions`. Under a
        company-limited API token, only `READ_WRITE` on one of the token's
        companies counts."""
        scope = self.token_company_scope
        if scope is not None:
            return any(self.can_write_company(company_id) for company_id in scope)
        return self.is_superadmin or any(
            m.access_level == AccessLevel.READ_WRITE for m in self.memberships
        )

    # Not a column: set for the length of one REST API request by
    # `app.auth.dependencies.get_api_token_user` when the bearer token is
    # limited to some companies (`ApiToken.company_ids`). None = the
    # request is not token-limited (every browser session, most tokens).
    # `is_scope_limited` is what the superadmin shortcuts must check.
    @property
    def token_company_scope(self) -> frozenset[uuid.UUID] | None:
        scope: frozenset[uuid.UUID] | None = self.__dict__.get("_token_company_scope")
        return scope

    @token_company_scope.setter
    def token_company_scope(self, value: frozenset[uuid.UUID] | None) -> None:
        self.__dict__["_token_company_scope"] = value

    @property
    def sees_every_company(self) -> bool:
        """A superadmin acting without a company-limited API token — the
        only case in which "no company filter at all" is right."""
        return self.is_superadmin and self.token_company_scope is None

    def company_ids(self) -> set[uuid.UUID]:
        """Every company this user holds any membership in (empty for a
        superadmin — see `app.auth.scope.visible_company_ids`, which is
        what call sites should use: it also knows to treat a superadmin's
        empty set as "no filter", not "no access"). Under a company-limited
        API token: only those companies — the token's whole list for a
        superadmin, the overlap with the memberships for anyone else."""
        own = {m.company_id for m in self.memberships}
        scope = self.token_company_scope
        if scope is None:
            return own
        return set(scope) if self.is_superadmin else own & scope

    def can_write_company(self, company_id: uuid.UUID) -> bool:
        """Superadmin, or `READ_WRITE` membership in this exact company —
        and, under a company-limited API token, only within its companies."""
        scope = self.token_company_scope
        if scope is not None and company_id not in scope:
            return False
        if self.is_superadmin:
            return True
        return any(
            m.company_id == company_id and m.access_level == AccessLevel.READ_WRITE
            for m in self.memberships
        )

    @property
    def is_locked_out(self) -> bool:
        if self.locked_until is None:
            return False
        now = datetime.now(UTC)
        if self.locked_until.tzinfo is not None:
            return self.locked_until > now
        # Naive value (e.g. read back from SQLite in tests, which drops
        # tzinfo on round-trip) — this app always writes `locked_until` as
        # UTC, so a naive value here is treated as already being UTC rather
        # than local time.
        return self.locked_until > now.replace(tzinfo=None)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return f"User(id={self.id!r}, username={self.username!r})"


# Imported last, and only for type checking: every class above is already
# defined by the time this module points back at the models it relates
# to, so no import cycle can leave a class half-defined (CodeQL's
# "Module-level cyclic import"). SQLAlchemy resolves the relationship
# targets by name through its registry, never through these imports.
if TYPE_CHECKING:
    from app.db.models.api_token import ApiToken
    from app.db.models.company_membership import CompanyMembership
    from app.db.models.notification_report import NotificationReport
    from app.db.models.notification_rule import NotificationRule
    from app.db.models.totp_recovery_code import TotpRecoveryCode
    from app.db.models.user_session import UserSession
    from app.db.models.webauthn_credential import WebAuthnCredential
