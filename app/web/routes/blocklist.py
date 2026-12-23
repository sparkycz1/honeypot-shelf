"""The Blocklist page (`/events/blocklist`), its REST API
(`/api/v1/blocklists`) and the list itself
(`GET /api/blocklist/<token>.txt`) — see `app.services.blocklist`.

Anyone who may see a company sees whether its list is on and what is on
it; changing it, or making its secret address, takes write access to that
company. Sharing across companies is a superadmin's switch.

The list is fetched by firewalls, which can't sign in and mostly can't
send a header, so its address carries a 256-bit token. It works from
outside the networks allowed to sign in (`app.auth.middleware`): it shows
nothing but addresses.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import PlainTextResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import client_ip, log_event
from app.auth.dependencies import get_api_token_user, get_current_user, require_superadmin
from app.auth.rate_limit import check_rate_limit
from app.auth.scope import companies_visible_to, ensure_company_access
from app.core.app_settings import get_or_create_app_settings
from app.core.csrf import verify_csrf
from app.db.models.company import Company
from app.db.models.company_blocklist import CompanyBlocklist
from app.db.models.user import User
from app.db.session import get_db
from app.services import blocklist as service
from app.services.honeypot_status import as_aware_utc
from app.web.templating import templates

router = APIRouter(prefix="/events/blocklist")
api_router = APIRouter(prefix="/api/v1/blocklists")
feed_router = APIRouter(prefix="/api/blocklist")

_SHOWN = 500
# Wrong tokens from one address before it is refused for a while.
_REJECTED_LIMIT = 30
_REJECTED_WINDOW_SECONDS = 300
_FETCH_NOTED_EVERY = timedelta(minutes=5)


async def _company(
    db: AsyncSession, user: User, company_id: uuid.UUID, *, write: bool = False
) -> Company:
    """404 when not visible; 403 when visible but read-only."""
    ensure_company_access(user, company_id)
    company = await db.get(Company, company_id)
    if company is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found.")
    if write and not user.can_write_company(company_id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Read-only access.")
    return company


async def _blocklist(db: AsyncSession, company: Company) -> CompanyBlocklist:
    """The company's list; an unsaved one with the defaults if it has none."""
    found = await db.get(CompanyBlocklist, company.id)
    if found is not None:
        return found
    return CompanyBlocklist(
        company_id=company.id,
        enabled=False,
        min_events=5,
        min_honeypots=1,
        window_days=7,
        include_scans=False,
    )


async def _save(
    db: AsyncSession,
    request: Request,
    company: Company,
    *,
    enabled: bool,
    min_events: int,
    min_honeypots: int,
    window_days: int,
    include_scans: bool,
) -> CompanyBlocklist:
    blocklist = await _blocklist(db, company)
    blocklist.enabled = enabled
    blocklist.min_events = min_events
    blocklist.min_honeypots = min_honeypots
    blocklist.window_days = window_days
    blocklist.include_scans = include_scans
    db.add(blocklist)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="event.blocklist.update",
        summary=f'Blocklist of "{company.name}" switched {"on" if enabled else "off"} or changed',
        target_type="company",
        target_id=company.id,
        target_label=company.name,
        details={
            "enabled": enabled,
            "min_events": min_events,
            "min_honeypots": min_honeypots,
            "window_days": window_days,
            "include_scans": include_scans,
        },
    )
    return blocklist


async def _make_url(db: AsyncSession, request: Request, company: Company) -> str:
    """A new secret address; the previous one stops working."""
    blocklist = await _blocklist(db, company)
    if not blocklist.enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Switch the blocklist on first.")
    token, blocklist.token_hash = service.new_token()
    db.add(blocklist)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="event.blocklist.token",
        summary=f'New address for the blocklist of "{company.name}"',
        target_type="company",
        target_id=company.id,
        target_label=company.name,
    )
    return str(request.base_url).rstrip("/") + service.feed_path(token)


async def _set_sharing(db: AsyncSession, request: Request, sharing: bool) -> None:
    app_settings = await get_or_create_app_settings(db)
    app_settings.blocklist_sharing = sharing
    await db.commit()
    await log_event(
        db,
        request=request,
        action="settings.blocklist_sharing.update",
        summary=f"Sharing blocked addresses between companies: {'on' if sharing else 'off'}",
    )


async def _page(
    request: Request,
    db: AsyncSession,
    user: User,
    *,
    errors: list[str] | None = None,
    new_url: str | None = None,
    new_url_company: str = "",
    status_code: int = 200,
) -> Response:
    companies = (await db.execute(companies_visible_to(user).order_by(Company.name))).scalars()
    app_settings = await get_or_create_app_settings(db)
    response = templates.TemplateResponse(
        request,
        "events/blocklist.html",
        {
            "items": [
                {
                    "company": company,
                    "blocklist": await _blocklist(db, company),
                    "writable": user.can_write_company(company.id),
                }
                for company in list(companies)
            ],
            "sharing": app_settings.blocklist_sharing,
            "can_share": user.is_superadmin,
            "errors": errors or [],
            "new_url": new_url,
            "new_url_company": new_url_company,
            "csrf_token": request.state.csrf_token,
        },
        status_code=status_code,
    )
    if new_url:
        response.headers["Cache-Control"] = "no-store"
    return response


@router.get("")
async def blocklist_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    return await _page(request, db, user)


@router.post("/sharing", dependencies=[Depends(verify_csrf), Depends(require_superadmin)])
async def update_sharing(
    request: Request, db: AsyncSession = Depends(get_db), sharing: str = Form("")
) -> Response:
    await _set_sharing(db, request, bool(sharing))
    return RedirectResponse(url="/events/blocklist", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/{company_id}")
async def blocklist_addresses(
    request: Request,
    company_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    company = await _company(db, user, company_id)
    app_settings = await get_or_create_app_settings(db)
    listed = await service.addresses(
        db, await _blocklist(db, company), sharing=app_settings.blocklist_sharing
    )
    return templates.TemplateResponse(
        request,
        "events/blocklist_addresses.html",
        {
            "company": company,
            "listed": listed[:_SHOWN],
            "total": len(listed),
            "can_ignore": user.can_write_company(company.id),
        },
    )


@router.post("/{company_id}", dependencies=[Depends(verify_csrf)])
async def update_blocklist(
    request: Request,
    company_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    enabled: str = Form(""),
    min_events: int = Form(5),
    min_honeypots: int = Form(1),
    window_days: int = Form(7),
    include_scans: str = Form(""),
) -> Response:
    company = await _company(db, user, company_id, write=True)
    errors = service.check_values(min_events, min_honeypots, window_days)
    if errors:
        return await _page(request, db, user, errors=errors, status_code=422)
    await _save(
        db,
        request,
        company,
        enabled=bool(enabled),
        min_events=min_events,
        min_honeypots=min_honeypots,
        window_days=window_days,
        include_scans=bool(include_scans),
    )
    return RedirectResponse(
        url=f"/events/blocklist#company-{company.id}", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post("/{company_id}/token", dependencies=[Depends(verify_csrf)])
async def make_blocklist_url(
    request: Request,
    company_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    """Shown on this one response only: just its hash is kept."""
    company = await _company(db, user, company_id, write=True)
    url = await _make_url(db, request, company)
    return await _page(request, db, user, new_url=url, new_url_company=company.name)


# --- REST API ----------------------------------------------------------------


class BlocklistSave(BaseModel):
    enabled: bool
    min_events: int = Field(default=5, ge=1, le=service.MAX_MIN_EVENTS)
    min_honeypots: int = Field(default=1, ge=1, le=service.MAX_MIN_HONEYPOTS)
    window_days: int = Field(default=7, ge=1, le=service.MAX_WINDOW_DAYS)
    include_scans: bool = False


class SharingSave(BaseModel):
    sharing: bool


def _to_dict(company: Company, blocklist: CompanyBlocklist) -> dict[str, object]:
    fetched = blocklist.last_fetched_at
    return {
        "company_id": str(company.id),
        "company_name": company.name,
        "enabled": blocklist.enabled,
        "has_url": blocklist.token_hash is not None,
        "min_events": blocklist.min_events,
        "min_honeypots": blocklist.min_honeypots,
        "window_days": blocklist.window_days,
        "include_scans": blocklist.include_scans,
        "last_fetched_at": fetched.isoformat() if fetched else None,
    }


@api_router.get("")
async def list_blocklists_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> dict[str, object]:
    """Every visible company's blocklist settings, and whether addresses are
    shared between companies."""
    companies = (await db.execute(companies_visible_to(user).order_by(Company.name))).scalars()
    app_settings = await get_or_create_app_settings(db)
    return {
        "sharing": app_settings.blocklist_sharing,
        "blocklists": [
            _to_dict(company, await _blocklist(db, company)) for company in list(companies)
        ],
    }


@api_router.put("/sharing")
async def update_sharing_api(
    request: Request,
    payload: SharingSave,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, bool]:
    """Superadmin only, with a token not limited to companies: may lists
    carry addresses that attacked other companies' honeypots."""
    if not user.sees_every_company:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Superadmin access required.")
    await _set_sharing(db, request, payload.sharing)
    return {"sharing": payload.sharing}


@api_router.put("/{company_id}")
async def update_blocklist_api(
    request: Request,
    company_id: uuid.UUID,
    payload: BlocklistSave,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    company = await _company(db, user, company_id, write=True)
    return _to_dict(company, await _save(db, request, company, **payload.model_dump()))


@api_router.post("/{company_id}/url", status_code=status.HTTP_201_CREATED)
async def make_blocklist_url_api(
    request: Request,
    company_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, str]:
    """A new secret address for the list, returned this once; the previous
    one stops working. 409 while the list is off."""
    company = await _company(db, user, company_id, write=True)
    return {"url": await _make_url(db, request, company)}


@api_router.get("/{company_id}/addresses")
async def blocklist_addresses_api(
    company_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """What the list holds right now (also while it is off: a preview)."""
    company = await _company(db, user, company_id)
    app_settings = await get_or_create_app_settings(db)
    listed = await service.addresses(
        db, await _blocklist(db, company), sharing=app_settings.blocklist_sharing
    )
    return {
        "count": len(listed),
        "addresses": [{"address": entry.address, "shared": not entry.own} for entry in listed],
    }


# --- What the firewall fetches -------------------------------------------------


@feed_router.get("/{token}.txt", include_in_schema=False)
async def blocklist_feed(
    request: Request, token: str, db: AsyncSession = Depends(get_db)
) -> Response:
    blocklist = await service.by_token(db, token)
    if blocklist is None:
        # One answer for a wrong token, a replaced one and a list that is off.
        if not await check_rate_limit(
            request.app.state.redis,
            f"rate_limit:blocklist:{client_ip(request) or 'unknown'}",
            limit=_REJECTED_LIMIT,
            window_seconds=_REJECTED_WINDOW_SECONDS,
        ):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many attempts.")
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found.")
    app_settings = await get_or_create_app_settings(db)
    listed = await service.addresses(db, blocklist, sharing=app_settings.blocklist_sharing)
    now = datetime.now(UTC)
    fetched = blocklist.last_fetched_at
    if fetched is None or as_aware_utc(fetched) < now - _FETCH_NOTED_EVERY:
        blocklist.last_fetched_at = now
        await db.commit()
    return PlainTextResponse(
        "".join(f"{entry.address}\n" for entry in listed), headers={"Cache-Control": "no-store"}
    )
