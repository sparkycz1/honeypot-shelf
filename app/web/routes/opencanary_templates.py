"""OpenCanary templates (`/opencanary-templates`): make any number of
honeypots look like a NAS, a Windows server, a printer... in one step, and
see how it went. See `app.services.opencanary_templates`. The REST API twin
is the second router below.

For accounts that may write, and only onto honeypots they may write — the
same rule as the Config tab this does in bulk.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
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
from app.services import opencanary_templates
from app.services.event_search import parse_uuid
from app.services.opencanary_templates import TEMPLATES, DeploymentRow, OpenCanaryTemplate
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
    started: int = 0,
    skipped: int = 0,
) -> Response:
    """`honeypot` preselects one, for the link on its Config tab."""
    return await _render_page(
        request, db, current_user, chosen={honeypot}, started=started, skipped=skipped
    )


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
            errors=errors,
        )
    deployments, skipped = await opencanary_templates.deploy(
        db, current_user, template, honeypot_ids
    )
    await _log_deployment(db, request, template, deployments, skipped)
    return RedirectResponse(
        f"{_URL}?started={len(deployments)}&skipped={skipped}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


# --- REST API ---------------------------------------------------------------


class TemplateDeploy(BaseModel):
    template: str = Field(description="A `key` from `GET /opencanary-templates`.")
    honeypot_ids: list[uuid.UUID] = Field(min_length=1, max_length=5000)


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
        "created_by": deployment.created_by,
        "created_at": deployment.created_at.isoformat(),
        "finished_at": deployment.finished_at.isoformat() if deployment.finished_at else None,
    }


@api_router.get("", dependencies=[Depends(get_api_token_user)])
async def list_templates_api() -> list[dict[str, Any]]:
    """The templates, each with the services it switches on and the
    `opencanary.conf` settings it writes. Every other decoy service is
    switched off."""
    return [
        {
            "key": template.key,
            "services": [
                {"module": key, "port": port, "settings": template.services[key]}
                for key, port in template.shown_services
            ],
        }
        for template in TEMPLATES.values()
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
        db, user, template, payload.honeypot_ids
    )
    await _log_deployment(db, request, template, deployments, skipped)
    return {"deployment_ids": [str(d.id) for d in deployments], "skipped": skipped}
