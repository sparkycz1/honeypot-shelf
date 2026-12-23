"""OpenCanary templates (`/opencanary-templates`): make any number of
honeypots look like a NAS, a Windows server, a printer... in one step, and
see how it went. See `app.services.opencanary_templates`. The REST API twin
is the second router below.

For accounts that may write, and only onto honeypots they may write — the
same rule as the Config tab this does in bulk.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import (
    get_api_token_user,
    get_current_user,
    require_api_write,
    require_write,
)
from app.core.csrf import get_or_create_csrf_token, set_csrf_cookie, verify_csrf
from app.db.models.opencanary_deployment import DeploymentStatus, OpenCanaryDeployment
from app.db.models.user import User
from app.db.session import get_db
from app.i18n import get_locale, translate
from app.services import opencanary_templates
from app.services.event_search import parse_uuid
from app.services.opencanary_templates import TEMPLATES, DeploymentRow, OpenCanaryTemplate
from app.ssh.opencanary_config import OPENCANARY_MODULES
from app.ssh.opencanary_skins import WEB_PAGES, our_page, preview, skin_choices
from app.web.templating import templates

_URL = "/opencanary-templates"
router = APIRouter(prefix=_URL, dependencies=[Depends(require_write)])
api_router = APIRouter(prefix="/api/v1/opencanary-templates")


async def _log_deployment(
    db: AsyncSession,
    request: Request,
    template: OpenCanaryTemplate,
    deployments: list[OpenCanaryDeployment],
    skipped: int,
    extras: Collection[str],
) -> None:
    await log_event(
        db,
        request=request,
        action="honeypot.opencanary_template.apply",
        summary=f'Applied the OpenCanary template "{template.key}" to {len(deployments)}'
        " honeypot(s)",
        details={
            "template": template.key,
            "honeypot_ids": [str(d.honeypot_id) for d in deployments],
            "skipped": skipped,
            **({"extras": sorted(extras)} if extras else {}),
        },
    )


async def _status_context(db: AsyncSession, user: User) -> dict[str, object]:
    rows = await opencanary_templates.recent(db, user)
    return {
        "deployments": rows,
        "unfinished": any(row.status == DeploymentStatus.PENDING for row in rows),
    }


async def _render_page(
    request: Request,
    db: AsyncSession,
    user: User,
    *,
    chosen: set[str],
    template_key: str = "",
    extras: Collection[str] = (),
    started: int = 0,
    skipped: int = 0,
    errors: list[str] | None = None,
) -> Response:
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request,
        "opencanary_templates/index.html",
        {
            "opencanary_templates": list(TEMPLATES.values()),
            "honeypots": await opencanary_templates.deployable_honeypots(db, user),
            "chosen": chosen,
            "template_key": template_key,
            "all_extras": opencanary_templates.EXTRAS,
            "extras": extras,
            "started": started,
            "skipped": skipped,
            "errors": errors or [],
            "csrf_token": csrf_token,
            **await _status_context(db, user),
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.get("")
async def templates_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    honeypot: str = "",
    template: str = "",
    started: int = 0,
    skipped: int = 0,
) -> Response:
    """`honeypot` and `template` preselect one, for links from elsewhere."""
    return await _render_page(
        request,
        db,
        current_user,
        chosen={honeypot},
        template_key=template,
        started=started,
        skipped=skipped,
    )


@router.get("/skins")
async def skins_page(request: Request) -> Response:
    """Every skin, by the service that can wear it."""
    # The four TCP ports share theirs, and so do HTTP and HTTPS.
    services = [
        (module, choices)
        for module in OPENCANARY_MODULES
        if module.key not in ("http", "https")
        and not module.key.startswith("tcpbanner_")
        and (choices := skin_choices({}, module.key, module.prefix))
    ]
    return templates.TemplateResponse(
        request,
        "opencanary_templates/skins.html",
        {"web_pages": WEB_PAGES, "services": services, "used_by": _templates_by_page()},
    )


def _templates_by_page() -> dict[str, list[str]]:
    used: dict[str, list[str]] = {}
    for template in TEMPLATES.values():
        for module_key in ("http", "https"):
            skin = template.skin_of(module_key) if module_key in template.services else None
            if skin is not None and template.key not in used.setdefault(skin.key, []):
                used[skin.key].append(template.key)
    return used


@router.get("/skins/{key}/preview")
async def skin_preview(key: str) -> Response:
    """The page an attacker sees, on its own: another policy than the app's,
    nothing in it can run, be sent or be reached."""
    skin = our_page(key)
    if skin is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    page, policy = preview(skin)
    return HTMLResponse(page, headers={"Content-Security-Policy": policy})


@router.get("/status")
async def deployments_status(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    return templates.TemplateResponse(
        request, "opencanary_templates/_deployments.html", await _status_context(db, current_user)
    )


@router.post("", dependencies=[Depends(verify_csrf)])
async def apply_template(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    form = await request.form()
    raw_ids = [str(value) for value in form.getlist("honeypot_ids")]
    honeypot_ids = [parsed for raw in raw_ids if (parsed := parse_uuid(raw))]
    template = TEMPLATES.get(str(form.get("template") or ""))
    extras = [extra for extra in opencanary_templates.EXTRAS if extra in form.getlist("extras")]
    errors = []
    if template is None:
        errors.append("Choose a template.")
    if not honeypot_ids:
        errors.append("Choose at least one honeypot.")
    if template is None or errors:
        return await _render_page(
            request,
            db,
            current_user,
            chosen=set(raw_ids),
            template_key=template.key if template else "",
            extras=extras,
            errors=errors,
        )
    deployments, skipped = await opencanary_templates.deploy(
        db, current_user, template, honeypot_ids, extras
    )
    await _log_deployment(db, request, template, deployments, skipped, extras)
    return RedirectResponse(
        f"{_URL}?started={len(deployments)}&skipped={skipped}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


# --- REST API ---------------------------------------------------------------


class TemplateDeploy(BaseModel):
    template: str = Field(description="A `key` from `GET /opencanary-templates`.")
    honeypot_ids: list[uuid.UUID] = Field(min_length=1, max_length=5000)
    extras: set[Literal["portscan", "llmnr"]] = Field(
        default_factory=set,
        description="Detectors to switch on as well. Those left out stay as they are.",
    )


def _row_to_dict(row: DeploymentRow) -> dict[str, Any]:
    deployment = row.deployment
    return {
        "id": str(deployment.id),
        "honeypot_id": str(deployment.honeypot_id),
        "honeypot_name": deployment.honeypot.name,
        "template": deployment.template,
        "status": row.status,
        "error": row.error,
        "left_out": row.left_out,
        "extras": row.extras,
        "created_by": deployment.created_by,
        "created_at": deployment.created_at.isoformat(),
        "finished_at": deployment.finished_at.isoformat() if deployment.finished_at else None,
    }


@api_router.get("", dependencies=[Depends(get_api_token_user)])
async def list_templates_api() -> list[dict[str, Any]]:
    """The templates, each with the services it switches on and the
    `opencanary.conf` settings it writes. Every other decoy service is
    switched off."""
    english = get_locale(None)
    return [
        {
            "key": template.key,
            "name": translate(english, f"canary_templates.name.{template.key}"),
            "description": translate(english, f"canary_templates.about.{template.key}"),
            "services": [
                {
                    "module": key,
                    "port": port,
                    "skin": skin.key if (skin := template.skin_of(key)) else None,
                    "settings": template.services[key],
                }
                for key, port in template.shown_services
            ],
        }
        for template in TEMPLATES.values()
    ]


@api_router.get("/skins", dependencies=[Depends(get_api_token_user)])
async def list_skins_api() -> list[dict[str, Any]]:
    """What the decoy services can look like. `source` is `opencanary` or
    `honeypotshelf`; `settings` is what to send to `PATCH
    /honeypots/{id}/config/opencanary` to put the skin on that service. A web
    page of Honeypot Shelf is copied to the honeypot when its configuration
    is saved."""
    english = get_locale(None)
    return [
        {
            "key": choice.skin.key,
            "module": module.key,
            "source": choice.skin.source,
            "name": choice.skin.label
            or translate(english, f"canary_skins.name.{choice.skin.key}"),
            "settings": choice.settings,
        }
        for module in OPENCANARY_MODULES
        for choice in skin_choices({}, module.key, module.prefix)
    ]


@api_router.get("/deployments", dependencies=[Depends(require_api_write)])
async def list_deployments_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> list[dict[str, Any]]:
    """The newest 50, on honeypots the caller may write."""
    return [_row_to_dict(row) for row in await opencanary_templates.recent(db, user)]


@api_router.post(
    "/deployments", dependencies=[Depends(require_api_write)], status_code=status.HTTP_202_ACCEPTED
)
async def deploy_template_api(
    request: Request,
    payload: TemplateDeploy,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Applies a template in the background, one job per honeypot.
    `skipped` counts the ids the caller may not write or that have no
    confirmed host key."""
    template = TEMPLATES.get(payload.template)
    if template is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Unknown template.")
    deployments, skipped = await opencanary_templates.deploy(
        db, user, template, payload.honeypot_ids, payload.extras
    )
    await _log_deployment(db, request, template, deployments, skipped, payload.extras)
    return {"deployment_ids": [str(d.id) for d in deployments], "skipped": skipped}
