#!/usr/bin/env bash
# Phase 2 VLAN firewall matrix connectivity verifier for Linux / macOS test VMs.
# Executes TCP, UDP (DNS 53 / NTP 123), and ICMP probes for a specified --vlan
# against phase2-full/tests/fw_test_matrix.csv and saves CSV + JSON evidence.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MATRIX_PATH="${SCRIPT_DIR}/fw_test_matrix.csv"
FILTER_VLAN=""
OUT_CSV=""
EVIDENCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/evidence/fw_matrix"
TIMEOUT_SEC=2

usage() {
  cat <<'EOF'
Usage: test_connectivity.sh [options]
  --matrix <path>        Path to fw_test_matrix.csv (default: ./fw_test_matrix.csv)
  --vlan <src_vlan>      Filter source VLAN (e.g., YARD_OT, WH_BONDED, GUEST_WIFI, MGMT, WG_VPN)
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

if [[ ! -f "${MATRIX_PATH}" ]]; then
  echo "ERROR: Matrix file not found: ${MATRIX_PATH}" >&2
  exit 1
fi

mkdir -p "${EVIDENCE_DIR}"
TS="$(date +%Y%m%d-%H%M%S)"
VLAN_LABEL="${FILTER_VLAN:-ALL}"
VLAN_LABEL="$(printf '%s' "${VLAN_LABEL}" | tr '[:lower:]' '[:upper:]')"

if [[ -z "${OUT_CSV}" ]]; then
  OUT_CSV="${EVIDENCE_DIR}/fw_result_${VLAN_LABEL}_${TS}.csv"
fi
JSON_OUT="${EVIDENCE_DIR}/fw_result_${VLAN_LABEL}_${TS}.json"

probe_tcp() {
  local host="$1" port="$2"
  if command -v nc >/dev/null 2>&1; then
    nc -zvw"${TIMEOUT_SEC}" "${host}" "${port}" >/dev/null 2>&1
  else
    timeout "${TIMEOUT_SEC}" bash -c "exec 3<>/dev/tcp/${host}/${port}" >/dev/null 2>&1
  fi
}

probe_udp() {
  local host="$1" port="$2"
  if [[ "${port}" == "53" ]] && command -v dig >/dev/null 2>&1; then
    dig @"${host}" +time="${TIMEOUT_SEC}" +tries=1 +short corp.internal >/dev/null 2>&1
  elif command -v nc >/dev/null 2>&1; then
    nc -zuw"${TIMEOUT_SEC}" "${host}" "${port}" >/dev/null 2>&1
  else
    echo "ERROR: Neither dig nor nc available for UDP test" >&2
    return 1
  fi
}

probe_icmp() {
  local host="$1"
  ping -c 2 -W "${TIMEOUT_SEC}" "${host}" >/dev/null 2>&1
}

printf 'case_id,src_vlan,src_host,dst,proto,port,expected,actual,evidence\n' > "${OUT_CSV}"

TOTAL=0
PASSED=0
FAILED=0
JSON_ITEMS=""

while IFS=',' read -r case_id src_vlan src_host dst proto port expected _actual _evidence; do
  case_id="${case_id//$'\r'/}"
  [[ "${case_id}" == "case_id" || -z "${case_id}" ]] && continue

  src_vlan="${src_vlan//$'\r'/}"
  src_host="${src_host//$'\r'/}"
  dst="${dst//$'\r'/}"
  proto="$(printf '%s' "${proto//$'\r'/}" | tr '[:lower:]' '[:upper:]')"
  port="${port//$'\r'/}"
  expected="$(printf '%s' "${expected//$'\r'/}" | tr '[:lower:]' '[:upper:]')"

  if [[ -n "${FILTER_VLAN}" ]]; then
    if [[ "$(printf '%s' "${src_vlan}" | tr '[:lower:]' '[:upper:]')" != "${VLAN_LABEL}" ]]; then
      continue
    fi
  fi

  TOTAL=$((TOTAL + 1))
  ACTUAL="DENY"
  DETAIL=""

  case "${proto}" in
    TCP)
      if probe_tcp "${dst}" "${port}"; then
        ACTUAL="ALLOW"
        DETAIL="TCP ${dst}:${port} connected"
      else
        ACTUAL="DENY"
        DETAIL="TCP ${dst}:${port} blocked or timed out"
      fi
      ;;
    UDP)
      if probe_udp "${dst}" "${port}"; then
        ACTUAL="ALLOW"
        DETAIL="UDP ${dst}:${port} responded"
      else
        ACTUAL="DENY"
        DETAIL="UDP ${dst}:${port} blocked or timed out"
      fi
      ;;
    ICMP)
      if probe_icmp "${dst}"; then
        ACTUAL="ALLOW"
        DETAIL="ICMP echo reply received from ${dst}"
      else
        ACTUAL="DENY"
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
  printf '[%s] %s (%s -> %s:%s/%s) Expected=%s Actual=%s\n' \
    "${STATUS}" "${case_id}" "${src_vlan}" "${dst}" "${proto}" "${port}" "${expected}" "${ACTUAL}"

  printf '%s,%s,%s,%s,%s,%s,%s,%s,"%s"\n' \
    "${case_id}" "${src_vlan}" "${src_host}" "${dst}" "${proto}" "${port}" "${expected}" "${ACTUAL}" "${EVIDENCE}" >> "${OUT_CSV}"

  ITEM_JSON=$(printf '{"case_id":"%s","src_vlan":"%s","dst":"%s","proto":"%s","port":"%s","expected":"%s","actual":"%s","status":"%s","evidence":"%s"}' \
    "${case_id}" "${src_vlan}" "${dst}" "${proto}" "${port}" "${expected}" "${ACTUAL}" "${STATUS}" "${EVIDENCE//\"/\'}")
  if [[ -z "${JSON_ITEMS}" ]]; then
    JSON_ITEMS="${ITEM_JSON}"
  else
    JSON_ITEMS="${JSON_ITEMS},${ITEM_JSON}"
  fi
done < "${MATRIX_PATH}"

if [[ "${TOTAL}" -eq 0 ]]; then
  echo "ERROR: No matching rows found for --vlan '${FILTER_VLAN}' in ${MATRIX_PATH}" >&2
  exit 1
fi

HOST_NAME="$(hostname -s 2>/dev/null || echo unknown)"
RUN_TS="$(date -Iseconds)"
printf '{"timestamp":"%s","hostName":"%s","sourceVlan":"%s","totalCases":%d,"passed":%d,"failed":%d,"csvPath":"%s","results":[%s]}\n' \
  "${RUN_TS}" "${HOST_NAME}" "${VLAN_LABEL}" "${TOTAL}" "${PASSED}" "${FAILED}" "${OUT_CSV}" "${JSON_ITEMS}" > "${JSON_OUT}"

echo "Summary: Total=${TOTAL}, Passed=${PASSED}, Failed=${FAILED}, CSV=${OUT_CSV}, JSON=${JSON_OUT}"

if [[ "${FAILED}" -gt 0 ]]; then
  exit 2
fi
exit 0
