"""Pydantic v2 request and response schemas for CORP IT Ops Portal."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field

from .config import OpsMode

PowerAction = Literal["start", "stop"]
LifecycleAction = Literal["Onboard", "Transfer", "Offboard"]
FaultCause = Literal["CauseA_DNS", "CauseB_Firewall445", "CauseC_NtfsAcl"]
DrScenarioId = Literal["DR-01", "DR-02", "DR-03"]
JobStatus = Literal["queued", "running", "succeeded", "failed"]


class HealthResponse(BaseModel):
    status: str
    mode: OpsMode
    repoRoot: str
    bridgeAvailable: bool
    timestamp: str


class VmInfo(BaseModel):
    name: str
    state: str
    role: str
    vlan: str
    ip: str
    vcpu: int
    ramGb: float
    domainJoined: str
    uptimeSec: int | None = None
    checkpoint: str = ""


class VmPowerRequest(BaseModel):
    action: PowerAction


class JobSummary(BaseModel):
    jobId: str
    operation: str
    status: JobStatus
    mode: OpsMode
    startedAt: str
    finishedAt: str | None = None
    durationSec: float | None = None


class JobDetail(JobSummary):
    logs: list[str] = Field(default_factory=list)
    result: dict[str, Any] | None = None
    error: str | None = None


class NocOverviewResponse(BaseModel):
    mode: OpsMode
    timestamp: str
    vms: list[VmInfo]
    kumaMonitors: list[dict[str, Any]]
    kumaContainerStatus: str
    sqlHealth: dict[str, Any]
    summaryMetrics: dict[str, Any]


class TopologyResponse(BaseModel):
    mode: OpsMode
    vlans: list[dict[str, Any]]
    portfolios: list[dict[str, Any]]
    vms: list[VmInfo]


class FirewallMatrixResponse(BaseModel):
    mode: OpsMode
    total: int
    passed: int
    cases: list[dict[str, Any]]


class LiveBlocksResponse(BaseModel):
    mode: OpsMode
    source: str
    count: int
    entries: list[str]


class WireguardResponse(BaseModel):
    mode: OpsMode
    interface: str
    listeningPort: int
    rawOutput: str
    peers: list[dict[str, Any]]


class KumaAlertsResponse(BaseModel):
    mode: OpsMode
    count: int
    alerts: list[dict[str, Any]]


class AdDirectoryResponse(BaseModel):
    mode: OpsMode
    domainName: str
    groups: list[str]
    users: list[dict[str, Any]]
    serviceAccount: str
    sodItDailyNotDomainAdmin: bool
    baselineGpo: str
    internalDnsResolved: bool
    externalDnsResolved: bool


class LifecyclePlanRequest(BaseModel):
    action: LifecycleAction
    samAccountName: str = Field(..., min_length=1, max_length=32)
    displayName: str = ""
    department: str = ""
    additionalGroups: list[str] = Field(default_factory=list)
    currentGroups: list[str] = Field(default_factory=list)
    domainName: str = "corp.internal"


class LifecyclePlanResponse(BaseModel):
    mode: OpsMode
    compliant: bool
    action: LifecycleAction
    samAccountName: str
    userPrincipalName: str
    displayName: str
    department: str
    departmentGroup: str
    accountEnabled: bool
    targetOuDn: str
    groupsToAdd: list[str]
    groupsToRemove: list[str]
    effectiveGroups: list[str]
    violations: list[str]
    allowedShares: list[dict[str, str]]
    deniedShares: list[str]
    commandPreview: str


class AclCheckResponse(BaseModel):
    mode: OpsMode
    mismatchCount: int
    shares: list[dict[str, Any]]
    pcRbacVerification: dict[str, Any]


class HrAuditEventsResponse(BaseModel):
    mode: OpsMode
    count: int
    events: list[dict[str, Any]]


class DiagnoseRequest(BaseModel):
    serverName: str = "CORP-FS-01"
    expectedIp: str = "10.10.20.20"
    shareName: str = "CAD_Release"


class DiagnoseResponse(BaseModel):
    mode: OpsMode
    exitCode: int
    causeCode: str
    verdict: str
    nextAction: str
    totalDurationMs: int
    steps: list[dict[str, Any]]


class FaultActionRequest(BaseModel):
    cause: FaultCause = "CauseC_NtfsAcl"


class RemediateResponse(BaseModel):
    mode: OpsMode
    cause: str
    actions: list[str]
    doubleVerify: dict[str, Any]
    postDiagnose: DiagnoseResponse


class BackupStatusResponse(BaseModel):
    mode: OpsMode
    disks: dict[str, Any]
    fileBackup: dict[str, Any]
    sqlBackup: dict[str, Any]
    scheduledTasks: list[dict[str, Any]]


class BackupRunRequest(BaseModel):
    tier: Literal["Daily", "Weekly"] = "Daily"


class DrScenarioMeta(BaseModel):
    id: DrScenarioId
    title: str
    targets: str
    targetRpo: str
    targetRtoMin: int
    lastMeasuredRpo: str
    lastMeasuredRtoSec: float
    lastMeasuredRtoMin: float
    timeline: list[str]
    lastRawLog: str


class DrRunRequest(BaseModel):
    dryRun: bool = False
