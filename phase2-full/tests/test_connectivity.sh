#!/usr/bin/env bash
# Phase 2 VLAN firewall matrix connectivity verifier for Linux / macOS test VMs.
# Executes TCP, UDP (real DNS/NTP request-response), and ICMP probes for a specified
# --vlan / --src-host / --stage against fw_test_matrix.csv and saves CSV + JSON evidence.
# Exit codes: 0 = all PASS, 1 = argument/host mismatch error, 2 = case FAIL (incl. REFUSED),
#             3 = missing required probe dependency.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MATRIX_PATH="${SCRIPT_DIR}/fw_test_matrix.csv"
FILTER_VLAN=""
FILTER_HOST=""
FILTER_STAGE="ALL"
SKIP_HOST_CHECK=0
OUT_CSV=""
EVIDENCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/evidence/fw_matrix"
TIMEOUT_SEC=2

usage() {
  cat <<'EOF'
Usage: test_connectivity.sh [options]
  --matrix <path>        Path to fw_test_matrix.csv (default: ./fw_test_matrix.csv)
  --vlan <src_vlan>      Filter source VLAN (e.g., YARD_OT, WH_BONDED, GUEST_WIFI, MGMT, WG_VPN)
  --src-host <host>      Filter source host/IP (required when multiple hosts exist in filtered rows)
  --stage <ALL|M2_BASE|M3_SVC>  Filter test stage (default: ALL)
  --skip-host-check      Skip verifying selected src_host IPv4 against local interfaces
  --out <csv_path>       Output CSV file path
  --evidence-dir <dir>   Directory for CSV/JSON evidence outputs
  --timeout <seconds>    Probe timeout in seconds (default: 2)
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --matrix)
      MATRIX_PATH="${2:?missing value for --matrix}"
      shift 2
      ;;
    --vlan)
      FILTER_VLAN="${2:?missing value for --vlan}"
      shift 2
      ;;
    --src-host)
      FILTER_HOST="${2:?missing value for --src-host}"
      shift 2
      ;;
    --stage)
      FILTER_STAGE="$(printf '%s' "${2:?missing value for --stage}" | tr '[:lower:]' '[:upper:]')"
      shift 2
      ;;
    --skip-host-check)
      SKIP_HOST_CHECK=1
      shift
      ;;
    --out)
      OUT_CSV="${2:?missing value for --out}"
      shift 2
      ;;
    --evidence-dir)
      EVIDENCE_DIR="${2:?missing value for --evidence-dir}"
      shift 2
      ;;
    --timeout)
      TIMEOUT_SEC="${2:?missing value for --timeout}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

case "${FILTER_STAGE}" in
  ALL|M2_BASE|M3_SVC) ;;
  *)
    echo "ERROR: Invalid --stage '${FILTER_STAGE}'. Must be ALL, M2_BASE, or M3_SVC." >&2
    exit 1
    ;;
esac

if [[ ! -f "${MATRIX_PATH}" ]]; then
  echo "ERROR: Matrix file not found: ${MATRIX_PATH}" >&2
  exit 1
fi

VLAN_LABEL="${FILTER_VLAN:-ALL}"
VLAN_LABEL="$(printf '%s' "${VLAN_LABEL}" | tr '[:lower:]' '[:upper:]')"
HOST_FILTER_LOWER="$(printf '%s' "${FILTER_HOST}" | tr '[:upper:]' '[:lower:]')"

SELECTED_ROWS=()
UNIQUE_HOSTS=""

while IFS=',' read -r case_id src_vlan src_host dst proto port expected _actual _evidence stage; do
  case_id="${case_id//$'\r'/}"
  [[ "${case_id}" == "case_id" || -z "${case_id}" ]] && continue

  src_vlan="${src_vlan//$'\r'/}"
  src_host="${src_host//$'\r'/}"
  dst="${dst//$'\r'/}"
  proto="$(printf '%s' "${proto//$'\r'/}" | tr '[:lower:]' '[:upper:]')"
  port="${port//$'\r'/}"
  expected="$(printf '%s' "${expected//$'\r'/}" | tr '[:lower:]' '[:upper:]')"
  stage="$(printf '%s' "${stage//$'\r'/}" | tr '[:lower:]' '[:upper:]')"
  [[ -z "${stage}" ]] && stage="M2_BASE"

  if [[ -n "${FILTER_VLAN}" ]]; then
    if [[ "$(printf '%s' "${src_vlan}" | tr '[:lower:]' '[:upper:]')" != "${VLAN_LABEL}" ]]; then
      continue
    fi
  fi

  if [[ "${FILTER_STAGE}" != "ALL" && "${stage}" != "${FILTER_STAGE}" ]]; then
    continue
  fi

  if [[ -n "${FILTER_HOST}" ]]; then
    if [[ "$(printf '%s' "${src_host}" | tr '[:upper:]' '[:lower:]')" != "${HOST_FILTER_LOWER}" ]]; then
      continue
    fi
  fi

  SELECTED_ROWS+=("${case_id},${src_vlan},${src_host},${dst},${proto},${port},${expected},${stage}")
  if ! printf '%s\n' "${UNIQUE_HOSTS}" | grep -Fxq "${src_host}"; then
    if [[ -z "${UNIQUE_HOSTS}" ]]; then
      UNIQUE_HOSTS="${src_host}"
    else
      UNIQUE_HOSTS="${UNIQUE_HOSTS}"$'\n'"${src_host}"
    fi
  fi
done < "${MATRIX_PATH}"

if [[ "${#SELECTED_ROWS[@]}" -eq 0 ]]; then
  echo "ERROR: No matching rows found for --vlan '${FILTER_VLAN}' --src-host '${FILTER_HOST}' --stage '${FILTER_STAGE}' in ${MATRIX_PATH}" >&2
  exit 1
fi

HOST_COUNT=$(printf '%s\n' "${UNIQUE_HOSTS}" | grep -cve '^\s*$')
if [[ "${HOST_COUNT}" -gt 1 ]]; then
  HOST_LIST=$(printf '%s\n' "${UNIQUE_HOSTS}" | paste -sd ', ' -)
  echo "ERROR: Multiple src_host entries matched (${HOST_LIST}). Specify --src-host to ensure probes originate from the matching host." >&2
  exit 1
fi

SELECTED_HOST="${UNIQUE_HOSTS}"
if [[ "${SKIP_HOST_CHECK}" -eq 0 && "${SELECTED_HOST}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
  LOCAL_IPS=""
  if command -v ip >/dev/null 2>&1; then
    LOCAL_IPS="$(ip -4 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || true)"
  elif command -v hostname >/dev/null 2>&1; then
    LOCAL_IPS="$(hostname -I 2>/dev/null | tr ' ' '\n' || true)"
  fi
  if [[ -z "${LOCAL_IPS}" ]] || ! printf '%s\n' "${LOCAL_IPS}" | grep -Fxq "${SELECTED_HOST}"; then
    ACTIVE_LIST="$(printf '%s\n' "${LOCAL_IPS}" | paste -sd ', ' -)"
    echo "ERROR: Source host mismatch: matrix src_host '${SELECTED_HOST}' is not assigned locally (${ACTIVE_LIST:-none}). Run on '${SELECTED_HOST}' or pass --skip-host-check." >&2
    exit 1
  fi
fi

mkdir -p "${EVIDENCE_DIR}"
TS="$(date +%Y%m%d-%H%M%S)"
if [[ -z "${OUT_CSV}" ]]; then
  OUT_CSV="${EVIDENCE_DIR}/fw_result_${VLAN_LABEL}_${FILTER_STAGE}_${TS}.csv"
fi
JSON_OUT="${EVIDENCE_DIR}/fw_result_${VLAN_LABEL}_${FILTER_STAGE}_${TS}.json"

probe_tcp() {
  local host="$1" port="$2"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$host" "$port" "$TIMEOUT_SEC" <<'PY'
import errno, socket, sys
host, port, timeout = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(timeout)
try:
    err = s.connect_ex((host, port))
    if err == 0:
        print("ALLOW")
    elif err == errno.ECONNREFUSED:
        print("REFUSED")
    else:
        print("DENY")
except socket.timeout:
    print("DENY")
except OSError:
    print("DENY")
finally:
    s.close()
PY
    return 0
  elif command -v nc >/dev/null 2>&1; then
    local nc_out rc=0
    nc_out="$(nc -zvw"${TIMEOUT_SEC}" "${host}" "${port}" 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
      echo "ALLOW"
    elif printf '%s' "${nc_out}" | grep -qi 'refused'; then
      echo "REFUSED"
    else
      echo "DENY"
    fi
    return 0
  else
    echo "ERROR: Missing TCP probe dependency (requires python3 or nc)." >&2
    return 3
  fi
}

probe_udp() {
  local host="$1" port="$2"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$host" "$port" "$TIMEOUT_SEC" <<'PY'
import socket, sys
host, port, timeout = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
if port == 53:
    pkt = (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x04corp\x08internal\x00\x00\x01\x00\x01"
    )
    min_len = 12
elif port == 123:
    pkt = b"\x1b" + (b"\x00" * 47)
    min_len = 48
else:
    sys.stderr.write(f"ERROR: Unsupported UDP probe port {port} (supported: 53, 123)\n")
    sys.exit(3)

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(timeout)
try:
    s.sendto(pkt, (host, port))
    data, _ = s.recvfrom(512)
    print("ALLOW" if len(data) >= min_len else "DENY")
except (socket.timeout, ConnectionRefusedError, OSError):
    print("DENY")
finally:
    s.close()
PY
    return $?
  elif [[ "${port}" == "53" ]] && command -v dig >/dev/null 2>&1; then
    local dig_out
    dig_out="$(dig @"${host}" +time="${TIMEOUT_SEC}" +tries=1 corp.internal 2>/dev/null || true)"
    if printf '%s' "${dig_out}" | grep -q ';; flags:'; then
      echo "ALLOW"
    else
      echo "DENY"
    fi
    return 0
  else
    echo "ERROR: Missing UDP probe dependency for port ${port} (requires python3, or dig for UDP/53; nc -z is intentionally rejected)." >&2
    return 3
  fi
}

probe_icmp() {
  local host="$1"
  if ! command -v ping >/dev/null 2>&1; then
    echo "ERROR: Missing ICMP probe dependency (ping)." >&2
    return 3
  fi
  if ping -c 2 -W "${TIMEOUT_SEC}" "${host}" >/dev/null 2>&1; then
    echo "ALLOW"
  else
    echo "DENY"
  fi
}

printf 'case_id,src_vlan,src_host,dst,proto,port,expected,actual,evidence,stage\n' > "${OUT_CSV}"

TOTAL=0
PASSED=0
FAILED=0
JSON_ITEMS=""

for row_line in "${SELECTED_ROWS[@]}"; do
  IFS=',' read -r case_id src_vlan src_host dst proto port expected stage <<< "${row_line}"
  TOTAL=$((TOTAL + 1))
  ACTUAL="DENY"
  DETAIL=""

  case "${proto}" in
    TCP)
      ACTUAL="$(probe_tcp "${dst}" "${port}")" || exit $?
      case "${ACTUAL}" in
        ALLOW)   DETAIL="TCP ${dst}:${port} connected" ;;
        REFUSED) DETAIL="TCP ${dst}:${port} actively refused (listener down; not dropped by firewall)" ;;
        *)       DETAIL="TCP ${dst}:${port} dropped or timed out" ;;
      esac
      ;;
    UDP)
      ACTUAL="$(probe_udp "${dst}" "${port}")" || exit $?
      if [[ "${ACTUAL}" == "ALLOW" ]]; then
        DETAIL="UDP ${dst}:${port} protocol reply received"
      else
        DETAIL="UDP ${dst}:${port} no reply / blocked"
      fi
      ;;
    ICMP)
      ACTUAL="$(probe_icmp "${dst}")" || exit $?
      if [[ "${ACTUAL}" == "ALLOW" ]]; then
        DETAIL="ICMP echo reply received from ${dst}"
      else
        DETAIL="ICMP echo timed out for ${dst}"
      fi
      ;;
    *)
      echo "ERROR: Unsupported proto '${proto}' on case ${case_id}" >&2
      exit 1
      ;;
  esac

  if [[ "${ACTUAL}" == "${expected}" ]]; then
    STATUS="PASS"
    PASSED=$((PASSED + 1))
  else
    STATUS="FAIL"
    FAILED=$((FAILED + 1))
  fi

  EVIDENCE="${STATUS}: ${DETAIL}"
  printf '[%s] %s (%s/%s -> %s:%s/%s) Expected=%s Actual=%s\n' \
    "${STATUS}" "${case_id}" "${src_vlan}" "${src_host}" "${dst}" "${proto}" "${port}" "${expected}" "${ACTUAL}"

  printf '%s,%s,%s,%s,%s,%s,%s,%s,"%s",%s\n' \
    "${case_id}" "${src_vlan}" "${src_host}" "${dst}" "${proto}" "${port}" "${expected}" "${ACTUAL}" "${EVIDENCE}" "${stage}" >> "${OUT_CSV}"

  ITEM_JSON=$(printf '{"case_id":"%s","src_vlan":"%s","src_host":"%s","dst":"%s","proto":"%s","port":"%s","expected":"%s","actual":"%s","status":"%s","stage":"%s","evidence":"%s"}' \
    "${case_id}" "${src_vlan}" "${src_host}" "${dst}" "${proto}" "${port}" "${expected}" "${ACTUAL}" "${STATUS}" "${stage}" "${EVIDENCE//\"/\'}")
  if [[ -z "${JSON_ITEMS}" ]]; then
    JSON_ITEMS="${ITEM_JSON}"
  else
    JSON_ITEMS="${JSON_ITEMS},${ITEM_JSON}"
  fi
done

HOST_NAME="$(hostname -s 2>/dev/null || echo unknown)"
RUN_TS="$(date -Iseconds)"
printf '{"timestamp":"%s","hostName":"%s","sourceVlan":"%s","sourceHost":"%s","stage":"%s","totalCases":%d,"passed":%d,"failed":%d,"csvPath":"%s","results":[%s]}\n' \
  "${RUN_TS}" "${HOST_NAME}" "${VLAN_LABEL}" "${SELECTED_HOST}" "${FILTER_STAGE}" "${TOTAL}" "${PASSED}" "${FAILED}" "${OUT_CSV}" "${JSON_ITEMS}" > "${JSON_OUT}"

echo "Summary: Total=${TOTAL}, Passed=${PASSED}, Failed=${FAILED}, CSV=${OUT_CSV}, JSON=${JSON_OUT}"

if [[ "${FAILED}" -gt 0 ]]; then
  exit 2
fi
exit 0
