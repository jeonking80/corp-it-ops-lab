# CORP IT Ops Portal 프론트엔드

빌드 도구 없이 동작하는 정적 SPA입니다. 백엔드(`ops-portal/backend`)가 `ops-portal/frontend/index.html`을 `/`에서 직접 서빙하므로 Node 개발 서버나 `npm install`이 필요 없습니다.

## 실행

```bash
cd ops-portal/backend
CORP_OPS_MODE=replay uvicorn app.main:app --port 8787
```

브라우저에서 `http://127.0.0.1:8787/`을 엽니다. Hyper-V 호스트(Windows)에서 `start_backend.ps1`로 띄우면 실기 모드(`LIVE HYPER-V`)로 동작합니다.

> 백엔드는 시작 시점에 프론트엔드 폴더를 마운트합니다. 프론트엔드 파일을 새로 만들었다면 백엔드를 다시 시작하세요. 수정만 했다면 브라우저 새로고침으로 충분합니다.

## 구조

| 파일 | 역할 |
| --- | --- |
| `index.html` | 셸(상단 모드 배지·상태·딥링크, 좌측 메뉴, 하단 작업 콘솔) |
| `assets/styles.css` | 전체 스타일(외부 폰트·CDN 없음) |
| `assets/core.js` | API 클라이언트, 모드 배지, 확인 모달, 토스트, SSE 작업 콘솔 |
| `assets/app.js` | 해시 라우터(`#/noc`, `#/ad`, `#/helpdesk`, `#/backup`, `#/dr`) |
| `assets/views/noc.js` | 통합 관제 대시보드 |
| `assets/views/ad.js` | AD 계정·공유 권한·감사 |
| `assets/views/helpdesk.js` | 헬프데스크 장애 진단·복구 |
| `assets/views/backup.js` | 격리 Pull 백업 관리 |
| `assets/views/dr.js` | DR 재해 복구 콘솔 |

## 동작 규칙

- 화면의 모든 수치·목록은 API 응답에서만 가져옵니다. 하드코딩된 목업 데이터는 없습니다.
- 응답의 `mode` 값(`live` / `replay`)에 따라 상단 배지가 `LIVE HYPER-V (실시간 제어)` 또는 `EVIDENCE REPLAY (증적 재생 모드)`로 바뀝니다.
- VM 전원, AD 반영, 장애 주입·복구, 파일/SQL 백업, DR 실행은 확인 모달을 거친 뒤에만 `X-Confirm-Action: YES` 헤더를 붙여 요청합니다.
- 비동기 작업은 `GET /api/jobs/{job_id}/stream`(SSE)의 `log`, `done`, `error` 이벤트를 하단 작업 콘솔에 실시간으로 출력합니다.
- 선택 목록(장애 원인, 백업 Tier, AD 동작)은 `/openapi.json` 스키마의 enum에서 읽습니다.
- OPNsense(`https://192.168.1.1`)와 Uptime Kuma(`http://10.10.10.15:3001`)는 새 창 딥링크로 엽니다.
