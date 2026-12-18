"""FastAPI application entrypoint for CORP IT Ops Portal."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .config import (
    ALLOWED_VMS,
    FRONTEND_DIR,
    PS_BRIDGE_PATH,
    REPO_ROOT,
    SCREENSHOT_CATALOG,
    get_ops_mode,
)
from .executors import BaseOpsExecutor, EvidenceReplayExecutor, LiveHyperVExecutor
from .jobs import JobManager
from .models import (
    AclCheckResponse,
    AdDirectoryResponse,
    BackupRunRequest,
    BackupStatusResponse,
    DiagnoseRequest,
    DiagnoseResponse,
    DrRunRequest,
    DrScenarioId,
    DrScenarioMeta,
    FaultActionRequest,
    FirewallMatrixResponse,
    HealthResponse,
    HrAuditEventsResponse,
    JobDetail,
    JobSummary,
    KumaAlertsResponse,
    LifecyclePlanRequest,
    LifecyclePlanResponse,
    LiveBlocksResponse,
    NocOverviewResponse,
    RemediateResponse,
    TopologyResponse,
    VmPowerRequest,
    WireguardResponse,
)
from .sod import SodPolicyError, build_lifecycle_plan

app = FastAPI(
    title="CORP IT Ops Portal Control Plane API",
    version="1.0.0",
    description=(
        "Real operational control plane for corp-it-ops-lab (Hyper-V PowerShell Direct + OPNsense/Linux SSH) "
        "covering NOC Monitoring, AD Lifecycle/RBAC/SACL, Helpdesk Diagnosis/Remediation, Isolated Pull Backups, and DR-01~03 Drills."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8787",
        "http://localhost:8787",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://localhost:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

job_manager = JobManager()


def get_executor() -> BaseOpsExecutor:
    return LiveHyperVExecutor() if get_ops_mode() == "live" else EvidenceReplayExecutor()


def require_confirm(x_confirm_action: str | None = Header(default=None, alias="X-Confirm-Action")) -> None:
    if (x_confirm_action or "").strip().upper() != "YES":
        raise HTTPException(
            status_code=400,
            detail="Header 'X-Confirm-Action: YES' is required for mutating or fault-injection actions.",
        )


def _handle_error(exc: Exception) -> HTTPException:
    if isinstance(exc, SodPolicyError):
        return HTTPException(status_code=422, detail=str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=500, detail=str(exc))


@app.get("/api/health", response_model=HealthResponse, tags=["System"])
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        mode=get_ops_mode(),
        repoRoot=str(REPO_ROOT),
        bridgeAvailable=PS_BRIDGE_PATH.exists(),
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@app.get("/api/jobs", response_model=list[JobSummary], tags=["Jobs"])
def list_jobs() -> list[JobSummary]:
    return job_manager.list_jobs()


@app.get("/api/jobs/{job_id}", response_model=JobDetail, tags=["Jobs"])
def get_job(job_id: str) -> JobDetail:
    detail = job_manager.get_job(job_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Job '{job_id}' not found.")
    return detail


@app.get("/api/jobs/{job_id}/stream", tags=["Jobs"])
async def stream_job(job_id: str) -> StreamingResponse:
    if job_manager.get_job(job_id) is None:
        raise HTTPException(status_code=404, detail=f"Job '{job_id}' not found.")
    return StreamingResponse(
        job_manager.stream_job(job_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/noc/overview", response_model=NocOverviewResponse, tags=["NOC"])
def noc_overview(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_noc_overview()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.get("/api/noc/topology", response_model=TopologyResponse, tags=["NOC"])
def noc_topology(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_topology()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.get("/api/noc/firewall/matrix", response_model=FirewallMatrixResponse, tags=["NOC"])
def noc_firewall_matrix(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_firewall_matrix()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.get("/api/noc/firewall/live-blocks", response_model=LiveBlocksResponse, tags=["NOC"])
def noc_firewall_live_blocks(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_firewall_live_blocks()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.get("/api/noc/wireguard", response_model=WireguardResponse, tags=["NOC"])
def noc_wireguard(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_wireguard()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.get("/api/noc/kuma/alerts", response_model=KumaAlertsResponse, tags=["NOC"])
def noc_kuma_alerts(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_kuma_alerts()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.post(
    "/api/noc/vms/{vm_name}/power",
    tags=["NOC"],
    dependencies=[Depends(require_confirm)],
)
def noc_vm_power(
    vm_name: str,
    body: VmPowerRequest,
    executor: BaseOpsExecutor = Depends(get_executor),
) -> dict[str, Any]:
    if vm_name not in ALLOWED_VMS:
        raise HTTPException(status_code=400, detail=f"VM '{vm_name}' is outside allowlist {ALLOWED_VMS}.")
    try:
        return executor.set_vm_power(vm_name, body.action)
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.get("/api/ad/directory", response_model=AdDirectoryResponse, tags=["AD & RBAC"])
def ad_directory(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_ad_directory()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.post("/api/ad/lifecycle/plan", response_model=LifecyclePlanResponse, tags=["AD & RBAC"])
def ad_lifecycle_plan(body: LifecyclePlanRequest) -> LifecyclePlanResponse:
    try:
        plan = build_lifecycle_plan(
            action=body.action,
            sam_account_name=body.samAccountName,
            display_name=body.displayName,
            department=body.department,
            additional_groups=body.additionalGroups,
            current_groups=body.currentGroups,
            domain_name=body.domainName,
        )
        return LifecyclePlanResponse(mode=get_ops_mode(), **plan)
    except SodPolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post(
    "/api/ad/lifecycle/execute",
    response_model=JobSummary,
    tags=["AD & RBAC"],
    dependencies=[Depends(require_confirm)],
)
def ad_lifecycle_execute(
    body: LifecyclePlanRequest,
    executor: BaseOpsExecutor = Depends(get_executor),
) -> JobSummary:
    try:
        plan = build_lifecycle_plan(
            action=body.action,
            sam_account_name=body.samAccountName,
            display_name=body.displayName,
            department=body.department,
            additional_groups=body.additionalGroups,
            current_groups=body.currentGroups,
            domain_name=body.domainName,
        )
    except SodPolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if not plan["compliant"]:
        raise HTTPException(status_code=422, detail="; ".join(plan["violations"]))

    req_dict = body.model_dump()
    return job_manager.create_and_start(
        operation=f"ad-lifecycle:{body.action}:{body.samAccountName}",
        mode=executor.mode,
        worker=lambda log_cb: executor.execute_ad_lifecycle(req_dict, log_cb),
    )


@app.get("/api/fs/acl/check", response_model=AclCheckResponse, tags=["AD & RBAC"])
def fs_acl_check(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.check_fs_acl()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.get("/api/fs/audit/hr-events", response_model=HrAuditEventsResponse, tags=["AD & RBAC"])
def fs_hr_audit_events(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_hr_audit_events()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.post("/api/helpdesk/diagnose", response_model=DiagnoseResponse, tags=["Helpdesk"])
def helpdesk_diagnose(
    body: DiagnoseRequest | None = None,
    executor: BaseOpsExecutor = Depends(get_executor),
) -> Any:
    try:
        return executor.diagnose_pc((body or DiagnoseRequest()).model_dump())
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.post(
    "/api/helpdesk/inject-fault",
    response_model=DiagnoseResponse,
    tags=["Helpdesk"],
    dependencies=[Depends(require_confirm)],
)
def helpdesk_inject_fault(
    body: FaultActionRequest,
    executor: BaseOpsExecutor = Depends(get_executor),
) -> Any:
    try:
        return executor.inject_helpdesk_fault(body.cause)
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.post(
    "/api/helpdesk/remediate",
    response_model=RemediateResponse,
    tags=["Helpdesk"],
    dependencies=[Depends(require_confirm)],
)
def helpdesk_remediate(
    body: FaultActionRequest,
    executor: BaseOpsExecutor = Depends(get_executor),
) -> Any:
    try:
        return executor.remediate_helpdesk(body.cause)
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.get("/api/backup/status", response_model=BackupStatusResponse, tags=["Backup"])
def backup_status(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_backup_status()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.post("/api/backup/disk-check/run", response_model=JobSummary, tags=["Backup"])
def backup_run_disk_check(executor: BaseOpsExecutor = Depends(get_executor)) -> JobSummary:
    return job_manager.create_and_start(
        operation="disk-check",
        mode=executor.mode,
        worker=executor.run_disk_check,
    )


@app.post(
    "/api/backup/files/run",
    response_model=JobSummary,
    tags=["Backup"],
    dependencies=[Depends(require_confirm)],
)
def backup_run_files(
    body: BackupRunRequest | None = None,
    executor: BaseOpsExecutor = Depends(get_executor),
) -> JobSummary:
    tier = (body or BackupRunRequest()).tier
    return job_manager.create_and_start(
        operation=f"backup-files:{tier}",
        mode=executor.mode,
        worker=lambda log_cb: executor.run_file_backup(tier, log_cb),
    )


@app.post(
    "/api/backup/sql/run",
    response_model=JobSummary,
    tags=["Backup"],
    dependencies=[Depends(require_confirm)],
)
def backup_run_sql(
    body: BackupRunRequest | None = None,
    executor: BaseOpsExecutor = Depends(get_executor),
) -> JobSummary:
    tier = (body or BackupRunRequest()).tier
    return job_manager.create_and_start(
        operation=f"backup-sql:{tier}",
        mode=executor.mode,
        worker=lambda log_cb: executor.run_sql_backup(tier, log_cb),
    )


@app.get("/api/dr/scenarios", response_model=list[DrScenarioMeta], tags=["DR Drills"])
def dr_scenarios(executor: BaseOpsExecutor = Depends(get_executor)) -> Any:
    try:
        return executor.get_dr_scenarios()
    except Exception as exc:  # noqa: BLE001
        raise _handle_error(exc) from exc


@app.post(
    "/api/dr/{scenario_id}/run",
    response_model=JobSummary,
    tags=["DR Drills"],
    dependencies=[Depends(require_confirm)],
)
def dr_run(
    scenario_id: DrScenarioId,
    body: DrRunRequest | None = None,
    executor: BaseOpsExecutor = Depends(get_executor),
) -> JobSummary:
    dry_run = (body or DrRunRequest()).dryRun
    return job_manager.create_and_start(
        operation=f"dr:{scenario_id}",
        mode=executor.mode,
        worker=lambda log_cb: executor.run_dr_scenario(scenario_id, dry_run, log_cb),
    )


@app.get("/api/evidence/screenshots", tags=["Evidence"])
def list_screenshots() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for entry in SCREENSHOT_CATALOG:
        items.append(
            {
                "filename": entry["filename"],
                "category": entry["category"],
                "title": entry["title"],
                "caption": entry["caption"],
                "url": f"/api/evidence/screenshots/{entry['filename']}",
            }
        )
    return items


@app.get("/api/evidence/screenshots/{filename}", tags=["Evidence"])
def get_screenshot(filename: str) -> FileResponse:
    allowed = {entry["filename"]: entry["rel_path"] for entry in SCREENSHOT_CATALOG}
    rel = allowed.get(filename)
    if rel is None:
        raise HTTPException(status_code=404, detail=f"Screenshot '{filename}' not found.")
    full_path: Path = REPO_ROOT / rel
    if not full_path.is_file():
        raise HTTPException(status_code=404, detail=f"Screenshot file missing on disk: {rel}")
    return FileResponse(full_path, media_type="image/png")


if (FRONTEND_DIR / "dist" / "index.html").exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR / "dist"), html=True), name="frontend")
elif (FRONTEND_DIR / "index.html").exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
