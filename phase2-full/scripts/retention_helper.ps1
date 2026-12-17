<#
.SYNOPSIS
    백업 보존 주기(Daily 7 / Weekly 4) 계산용 순수 헬퍼 모듈

.DESCRIPTION
    백업 스냅샷 항목 목록을 Tier(Daily / Weekly)별로 분리해 최신순으로 정렬한 뒤,
    각 티어에 지정된 KeepDaily / KeepWeekly 개수만 유지 목록(Keep)에 남기고
    초과분은 삭제 목록(Remove)으로 분류합니다. 티어 간 상호 삭제가 발생하지 않습니다.
#>

Set-StrictMode -Version Latest

function Get-BackupRetentionPlan {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowEmptyCollection()]
        [object[]]$BackupItems = @(),

        [ValidateRange(1, 365)]
        [int]$KeepDaily = 7,

        [ValidateRange(1, 365)]
        [int]$KeepWeekly = 4
    )

    $keepList = New-Object System.Collections.Generic.List[object]
    $removeList = New-Object System.Collections.Generic.List[object]

    $tierLimits = @(
        [PSCustomObject]@{ TierName = 'Daily'; Limit = $KeepDaily },
        [PSCustomObject]@{ TierName = 'Weekly'; Limit = $KeepWeekly }
    )

    foreach ($tierInfo in $tierLimits) {
        $matching = @(
            $BackupItems |
                Where-Object { $null -ne $_ -and "$($_.Tier)".Trim().ToUpperInvariant() -eq $tierInfo.TierName.ToUpperInvariant() } |
                Sort-Object -Property { [datetime]$_.Timestamp } -Descending
        )

        for ($i = 0; $i -lt $matching.Count; $i++) {
            if ($i -lt $tierInfo.Limit) {
                $keepList.Add($matching[$i])
            }
            else {
                $removeList.Add($matching[$i])
            }
        }
    }

    [PSCustomObject]@{
        Keep       = $keepList.ToArray()
        Remove     = $removeList.ToArray()
        KeepDaily  = $KeepDaily
        KeepWeekly = $KeepWeekly
    }
}
