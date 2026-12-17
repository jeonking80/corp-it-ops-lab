# Repository Tools

저장소 품질 점검 및 민감정보 마스킹 검사용 유틸리티를 관리합니다.

## `mask_check.ps1`

커밋 전 증적·설정·문서 파일에 공인 IP, WireGuard/PEM 개인키, API 토큰/Webhook URL, 하드코딩된 비밀번호가 남아 있는지 검사합니다.

- 사설 대역(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC5737 문서용 대역, 루프백, 공개 DNS(`1.1.1.1`, `8.8.8.8` 등)는 허용합니다.
- 종료 코드: `0`(통과), `2`(민감 패턴 검출), `1`(실행 오류)

```powershell
# 전체 저장소 점검
pwsh -NoProfile -File ./tools/mask_check.ps1 -Path .

# 특정 증적 디렉터리만 점검
pwsh -NoProfile -File ./tools/mask_check.ps1 -Path ./phase1-mvp/evidence
```
