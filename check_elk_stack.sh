#!/bin/bash
# ============================================================================
#   Visit more at https://github.com/MojSep
# ============================================================================
#  ELK Stack 8.19.0 — Deep Config-Aware Health & Security Audit
#  Tailored to: ES 8.19 + Kibana + Logstash + Nginx + Filebeat (Docker autodiscover)
# ============================================================================

set -u

# ---------- Colors ----------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; MAGENTA='\033[0;35m'; CYAN='\033[0;36m'
BOLD='\033[1m'; NC='\033[0m'

PASS=0; FAIL=0; WARN=0

print_status() {
    case "$1" in
        OK)      echo -e "[${GREEN}PASS${NC}] $2"; ((PASS++)) ;;
        FAIL)    echo -e "[${RED}FAIL${NC}] $2"; ((FAIL++)) ;;
        WARN)    echo -e "[${YELLOW}WARN${NC}] $2"; ((WARN++)) ;;
        INFO)    echo -e "[${BLUE}INFO${NC}] $2" ;;
        HINT)    echo -e "       ${YELLOW}↳ hint: $2${NC}" ;;
        SECTION) echo -e "\n${BOLD}${CYAN}── $1 ──${NC}" ;;
    esac
}

# ---------- Fixed names ----------
ES="es01"; KIB="kibana"; LS="logstash"; NGX="nginx"; FB="filebeat"
ALL=("$ES" "$KIB" "$LS" "$NGX" "$FB")
PROBE="$ES"   # curl inside ES is our HTTP probe box

declare -A EXPECTED_IMAGE=(
    [es01]="hub.hamdocker.ir/library/elasticsearch:8.19.0"
    [kibana]="hub.hamdocker.ir/library/kibana:8.19.0"
    [logstash]="hub.hamdocker.ir/library/logstash:8.19.0"
    [nginx]="hub.hamdocker.ir/library/nginx:latest"
    [filebeat]="hub.hamdocker.ir/elastic/filebeat:8.19.0"
)

# ============================================================================
#  PHASE 0 — Docker access
# ============================================================================
clear
echo -e "${BOLD}${MAGENTA}════════════════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}${MAGENTA}   ELK Stack 8.19.0 — Deep Config-Aware Health & Security Audit  ${NC}"
echo -e "${BOLD}${MAGENTA}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}Visit more at https://github.com/MojSep${NC}"
echo -e "Run time : $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo -e "Host     : $(hostname)  |  User: $(id -un)"

print_status SECTION "0. Docker Access & Project Detection"

if ! command -v docker >/dev/null 2>&1; then
    print_status FAIL "Docker CLI is not installed."; exit 1
fi
print_status OK "Docker CLI: $(command -v docker)"

if docker info >/dev/null 2>&1; then
    DOCKER="docker"; print_status OK "Docker daemon reachable without sudo."
elif sudo -n docker info >/dev/null 2>&1; then
    DOCKER="sudo docker"; print_status WARN "Docker requires sudo."
    print_status HINT "Permanent fix: sudo usermod -aG docker \$USER && newgrp docker"
else
    if sudo -v 2>/dev/null && sudo docker info >/dev/null 2>&1; then
        DOCKER="sudo docker"; print_status WARN "Authenticated via sudo."
    else
        print_status FAIL "Docker daemon unreachable."; exit 1
    fi
fi

PROJECT=$($DOCKER inspect "$ES" \
          --format='{{index .Config.Labels "com.docker.compose.project"}}' 2>/dev/null || true)
[[ -z "$PROJECT" || "$PROJECT" == "<no value>" ]] && PROJECT=$(basename "$PWD")
NETWORK="${PROJECT}_elk-net"
print_status INFO "Compose project : ${PROJECT}"
print_status INFO "Expected network: ${NETWORK}"

# ============================================================================
#  PHASE 1 — Compose file
# ============================================================================
print_status SECTION "1. Compose File Integrity"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
if [[ -f "$COMPOSE_FILE" ]]; then
    if $DOCKER compose -f "$COMPOSE_FILE" config --quiet >/dev/null 2>&1; then
        print_status OK "Compose file '${COMPOSE_FILE}' is valid."
    else
        print_status FAIL "Compose file failed validation."
    fi
else
    print_status WARN "Compose file not found in $(pwd)."
fi

# ============================================================================
#  PHASE 2 — Container state
# ============================================================================
print_status SECTION "2. Container State / Uptime / Restart Count"

for C in "${ALL[@]}"; do
    if ! $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$C"; then
        if $DOCKER ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$C"; then
            state=$($DOCKER inspect "$C" --format='{{.State.Status}}' 2>/dev/null)
            ec=$($DOCKER inspect "$C" --format='{{.State.ExitCode}}' 2>/dev/null)
            print_status FAIL "$C — NOT running (state='${state}', exitCode=${ec})."
            print_status HINT "Investigate: $DOCKER logs --tail 50 $C"
        else
            print_status FAIL "$C — container does not exist."
        fi
        continue
    fi
    started=$($DOCKER inspect "$C" --format='{{.State.StartedAt}}' 2>/dev/null)
    se=$(date -d "$started" +%s 2>/dev/null || echo 0)
    up=$(( $(date +%s) - se ))
    up_h=$(printf "%dh%02dm%02ds" $((up/3600)) $(( (up%3600)/60 )) $((up%60)))
    rc=$($DOCKER inspect "$C" --format='{{.RestartCount}}' 2>/dev/null || echo 0)
    print_status OK "$C — running (uptime ${up_h}, restarts ${rc})."
    [[ "$rc" -gt 5 ]] && print_status WARN "$C — high restart count (${rc})."
    [[ "$up" -lt 60 ]] && print_status WARN "$C — started <60s ago; checks may be flaky."
done

# ============================================================================
#  PHASE 3 — Healthchecks
# ============================================================================
print_status SECTION "3. Healthcheck Status"

for C in "${ALL[@]}"; do
    $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$C" || continue
    h=$($DOCKER inspect "$C" --format='{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' 2>/dev/null)
    case "$h" in
        healthy)   print_status OK   "$C — healthcheck: healthy." ;;
        unhealthy) print_status FAIL "$C — healthcheck: unhealthy." ;;
        starting)  print_status WARN "$C — healthcheck: starting." ;;
        none)
            # Only ES declares a healthcheck in your compose
            if [[ "$C" == "$ES" ]]; then
                print_status FAIL "$C — healthcheck declared in compose but missing at runtime."
            else
                print_status WARN "$C — no HEALTHCHECK defined (silent failure possible)."
                print_status HINT "Add healthcheck to $C in docker-compose.yml."
            fi
            ;;
    esac
done

# ============================================================================
#  PHASE 4 — Image versions
# ============================================================================
print_status SECTION "4. Image Version Verification"

for C in "${!EXPECTED_IMAGE[@]}"; do
    expected="${EXPECTED_IMAGE[$C]}"
    actual=$($DOCKER inspect "$C" --format='{{.Config.Image}}' 2>/dev/null || true)
    if [[ "$actual" == "$expected" ]]; then
        if [[ "$actual" == *":latest" ]]; then
            print_status WARN "$C — image is ':latest' (${actual}) — NOT pinned, drift risk."
            print_status HINT "Pin e.g. nginx:1.27-alpine."
        else
            print_status OK "$C — image matches: $actual"
        fi
    else
        print_status FAIL "$C — image drift! expected='$expected' actual='${actual:-<missing>}'"
    fi
done

extract_ver() { local t="${1##*:}"; echo "${t%%-*}"; }
ESV=$(extract_ver "$($DOCKER inspect "$ES"  --format='{{.Config.Image}}' 2>/dev/null)")
KBV=$(extract_ver "$($DOCKER inspect "$KIB" --format='{{.Config.Image}}' 2>/dev/null)")
LSV=$(extract_ver "$($DOCKER inspect "$LS"  --format='{{.Config.Image}}' 2>/dev/null)")
FBV=$(extract_ver "$($DOCKER inspect "$FB"  --format='{{.Config.Image}}' 2>/dev/null)")
if [[ -n "$ESV" && "$ESV" == "$KBV" && "$KBV" == "$LSV" && "$LSV" == "$FBV" ]]; then
    print_status OK "ELK version consistency: ES=${ESV} Kibana=${KBV} Logstash=${LSV} Filebeat=${FBV}"
else
    print_status FAIL "ELK version mismatch: ES=${ESV:-?} Kibana=${KBV:-?} Logstash=${LSV:-?} Filebeat=${FBV:-?}"
fi

# ============================================================================
#  PHASE 5 — Runtime config
# ============================================================================
print_status SECTION "5. Runtime Configuration (env vars)"

check_env() {
    local container=$1 var=$2 expected=$3 actual=""
    if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$container"; then
        actual=$($DOCKER exec "$container" printenv "$var" 2>/dev/null || true)
    else
        actual=$($DOCKER inspect "$container" \
                 --format='{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
                 | grep "^${var}=" | cut -d= -f2- | head -1 || true)
    fi
    if [[ "$actual" == "$expected" ]]; then
        print_status OK "$container — $var = '$actual'"
    else
        print_status FAIL "$container — $var expected '$expected', got '${actual:-<unset>}'"
    fi
}
check_env "$ES"  "node.name"           "es01"
check_env "$ES"  "cluster.name"        "elk-lab"
check_env "$ES"  "discovery.type"      "single-node"
check_env "$KIB" "ELASTICSEARCH_HOSTS" "http://elasticsearch:9200"
check_env "$KIB" "SERVER_NAME"         "kibana"

# ============================================================================
#  PHASE 6 — Network & Volume attachment
# ============================================================================
print_status SECTION "6. Network & Volume Attachment"

for C in "${ALL[@]}"; do
    if ! $DOCKER inspect "$C" >/dev/null 2>&1; then
        print_status FAIL "$C — container does not exist."; continue
    fi
    nets=$($DOCKER inspect "$C" \
           --format='{{range $n,$_ := .NetworkSettings.Networks}}{{$n}} {{end}}' 2>/dev/null | xargs)
    if [[ "$nets" == "$NETWORK" ]]; then
        print_status OK "$C — attached to '${NETWORK}' only."
    else
        print_status FAIL "$C — networks: '${nets:-<none>}' (expected only '${NETWORK}')."
    fi
done

is_internal=$($DOCKER network inspect "$NETWORK" --format='{{.Internal}}' 2>/dev/null || echo unknown)
if [[ "$is_internal" == "true" ]]; then
    print_status OK "Network '${NETWORK}' is internal (isolated)."
else
    print_status WARN "Network '${NETWORK}' is NOT internal — containers can egress to internet."
fi

es_vol=$($DOCKER inspect "$ES" \
        --format='{{range .Mounts}}{{if eq .Destination "/usr/share/elasticsearch/data"}}{{.Name}}{{end}}{{end}}' 2>/dev/null)
if [[ "$es_vol" == "${PROJECT}_esdata" ]]; then
    print_status OK "ES data volume '${es_vol}' mounted correctly."
elif [[ -z "$es_vol" ]]; then
    print_status FAIL "No volume for ES data — INDICES WILL BE LOST on recreate."
else
    print_status WARN "ES volume name mismatch: mounted='${es_vol}'."
fi

fb_vol=$($DOCKER inspect "$FB" \
        --format='{{range .Mounts}}{{if eq .Destination "/usr/share/filebeat/data"}}{{.Name}}{{end}}{{end}}' 2>/dev/null)
if [[ "$fb_vol" == "${PROJECT}_filebeat-data" ]]; then
    print_status OK "Filebeat registry volume '${fb_vol}' mounted."
else
    print_status WARN "Filebeat registry volume missing/wrong (re-reads all logs on restart)."
fi

# Orphan volume detection — 'nginx-logs' is declared but never mounted in your compose
print_status INFO "Checking for orphan volume declarations..."
mounted_names=$($DOCKER inspect "${ALL[@]}" \
                --format='{{range .Mounts}}{{if .Name}}{{.Name}}{{println}}{{end}}{{end}}' 2>/dev/null \
                | grep -v '^$' | sort -u)
for v in esdata nginx-logs filebeat-data; do
    full="${PROJECT}_${v}"
    if echo "$mounted_names" | grep -qx "$full"; then
        print_status OK "Volume '${v}' is mounted."
    else
        print_status WARN "Volume '${v}' (${full}) is DECLARED but NOT mounted anywhere."
        [[ "$v" == "nginx-logs" ]] && print_status HINT "Either mount 'nginx-logs:/var/log/nginx' in nginx or remove the declaration."
    fi
done

# ============================================================================
#  PHASE 7 — Inter-container connectivity
# ============================================================================
print_status SECTION "7. Inter-Container TCP Connectivity"

tcp_check() {
    local from=$1 to=$2 port=$3 label=$4 proto=${5:-tcp}
    if ! $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$from"; then
        print_status FAIL "$label — source '$from' not running."; return
    fi
    local a="-z -w 3"; [[ "$proto" == "udp" ]] && a="-z -w 3 -u"
    if $DOCKER exec "$from" sh -c "nc $a $to $port" >/dev/null 2>&1; then
        print_status OK "$label — $from → $to:$port/$proto reachable."
    else
        print_status FAIL "$label — $from → $to:$port/$proto NOT reachable."
    fi
}
tcp_check "$KIB" "$ES"      9200 "Kibana→ES"
tcp_check "$LS"  "$ES"      9200 "Logstash→ES"
tcp_check "$FB"  "$LS"      5044 "Filebeat→Logstash (beats)"
tcp_check "$ES"  "$KIB"     5601 "ES→Kibana (probe)"
tcp_check "$ES"  "$NGX"     80   "ES→Nginx (probe)"
tcp_check "$ES"  "$LS"      9600 "ES→Logstash (api)"

# ============================================================================
#  PHASE 8 — Elasticsearch cluster
# ============================================================================
print_status SECTION "8. Elasticsearch Cluster Health"

es_curl() { $DOCKER exec "$ES" curl -sf --max-time 5 "$@" 2>/dev/null; }

if ! $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$ES"; then
    print_status FAIL "Elasticsearch not running — cluster checks skipped."
else
    if es_curl "http://localhost:9200/" | grep -q '"version"'; then
        print_status OK "Elasticsearch HTTP API responds on :9200."
    else
        print_status FAIL "Elasticsearch HTTP API NOT responding."
    fi

    health=$(es_curl "http://localhost:9200/_cluster/health" \
             | grep -o '"status":"[a-z]*"' | head -1 | cut -d'"' -f4)
    case "$health" in
        green)  print_status OK   "Cluster health: green." ;;
        yellow) print_status WARN "Cluster health: yellow (normal for single-node)." ;;
        red)    print_status FAIL "Cluster health: RED (primary shards missing!)." ;;
        *)      print_status FAIL "Cluster health: UNKNOWN ('${health:-<empty>}')." ;;
    esac

    nodes=$(es_curl "http://localhost:9200/_cluster/health" \
            | grep -o '"number_of_nodes":[0-9]*' | head -1 | cut -d':' -f2)
    if [[ "${nodes:-0}" -ge 1 ]]; then
        print_status OK "Cluster nodes online: ${nodes}"
        [[ "${nodes:-0}" -eq 1 ]] && print_status WARN "Single-node cluster — no HA; any ES restart = full outage."
    else
        print_status FAIL "No cluster nodes online."
    fi

    mlock=$(es_curl "http://localhost:9200/_nodes/stats/process" \
            | grep -o '"mlockall":[a-z]*' | head -1 | cut -d':' -f2)
    [[ "$mlock" == "true" ]] \
        && print_status OK "bootstrap.memory_lock honored (mlockall=true)." \
        || print_status WARN "bootstrap.memory_lock NOT honored (mlockall=${mlock:-unknown})."

    hp=$(es_curl "http://localhost:9200/_nodes/stats/jvm" \
         | grep -o '"heap_used_percent":[0-9]*' | head -1 | cut -d':' -f2)
    if [[ -n "${hp:-}" ]]; then
        if   [[ "$hp" -ge 85 ]]; then print_status FAIL "JVM heap: ${hp}% (critical)."
        elif [[ "$hp" -ge 75 ]]; then print_status WARN "JVM heap: ${hp}% (elevated)."
        else                          print_status OK   "JVM heap: ${hp}% (healthy)."
        fi
    fi

    # Index existence — the killer check that proves logs flow
    idx_list=$(es_curl "http://localhost:9200/_cat/indices?h=index" || true)
    if [[ -z "$idx_list" ]]; then
        print_status WARN "No indices at all in cluster — no logs have been ingested yet."
    else
        n_idx=$(echo "$idx_list" | wc -l)
        print_status INFO "Indices present: ${n_idx}"
        if echo "$idx_list" | grep -q "^nginx-logs-"; then
            print_status OK "Found 'nginx-logs-*' index (logs have been ingested)."
            last_idx=$(echo "$idx_list" | grep "^nginx-logs-" | sort | tail -1)
            docs=$(es_curl "http://localhost:9200/${last_idx}/_count" \
                   | grep -o '"count":[0-9]*' | cut -d: -f2)
            size=$(es_curl "http://localhost:9200/_cat/indices/${last_idx}?h=store.size" | tr -d ' \r')
            print_status OK "Latest index: ${last_idx} (docs=${docs:-0}, size=${size:-?})."
        else
            print_status FAIL "No 'nginx-logs-*' index — Logstash has never successfully indexed a log!"
            print_status HINT "Check: docker logs logstash | grep -i elastic"
        fi
    fi
fi

# ============================================================================
#  PHASE 9 — Kibana functional
# ============================================================================
print_status SECTION "9. Kibana Functional Check"

if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$KIB"; then
    kb=$($DOCKER exec "$PROBE" curl -sf --max-time 5 http://kibana:5601/api/status 2>/dev/null \
         | grep -o '"level":"[a-z]*"' | head -1 | cut -d'"' -f4)
    if [[ "$kb" == "available" ]]; then
        print_status OK "Kibana — /api/status reports 'available'."
    else
        print_status FAIL "Kibana — /api/status reports '${kb:-<no response>}'."
    fi
else
    print_status FAIL "Kibana not running."
fi

# ============================================================================
#  PHASE 10 — Logstash functional
# ============================================================================
print_status SECTION "10. Logstash Functional Check"

if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$LS"; then
    if $DOCKER exec "$PROBE" curl -sf --max-time 5 http://logstash:9600/_node/stats >/dev/null 2>&1; then
        print_status OK "Logstash — monitoring API on :9600 responds."
        stats=$($DOCKER exec "$PROBE" curl -sf http://logstash:9600/_node/stats/pipelines 2>/dev/null)
        in_e=$(echo "$stats" | grep -o '"in":[0-9]*' | head -1 | cut -d: -f2)
        out_e=$(echo "$stats" | grep -o '"out":[0-9]*' | head -1 | cut -d: -f2)
        fil_e=$(echo "$stats" | grep -o '"filtered":[0-9]*' | head -1 | cut -d: -f2)
        print_status INFO "Logstash events: in=${in_e:-0} filtered=${fil_e:-0} out=${out_e:-0}"
        if [[ "${in_e:-0}" -eq 0 ]]; then
            print_status WARN "Logstash has received ZERO events — Filebeat is not shipping anything."
            print_status HINT "Check: docker logs filebeat | tail -50"
        fi
        if [[ "${out_e:-0}" -eq 0 && "${in_e:-0}" -gt 0 ]]; then
            print_status FAIL "Logstash received events but outputted ZERO — output is broken."
        fi
        if [[ "${fil_e:-0}" -eq "${in_e:-0}" && "${in_e:-0}" -gt 0 ]]; then
            print_status WARN "filtered == in — NO filter block is processing events (config confirms this)."
            print_status HINT "Add a grok/date filter to logstash.conf to make logs searchable."
        fi
    else
        print_status FAIL "Logstash — :9600 monitoring API not responding."
        print_status HINT "MONITORING_ENABLED=false may be blocking it; check LS_JAVA_OPTS too."
    fi
else
    print_status FAIL "Logstash not running."
fi

# ============================================================================
#  PHASE 11 — Nginx functional
# ============================================================================
print_status SECTION "11. Nginx Functional Check"

if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$NGX"; then
    code=$($DOCKER exec "$PROBE" curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://nginx/ 2>/dev/null)
    if [[ "$code" =~ ^(200|301|302|403|404)$ ]]; then
        print_status OK "Nginx — HTTP responds with code ${code}."
    else
        print_status FAIL "Nginx — HTTP NOT responding (code='${code:-none}')."
    fi
    # Default page check
    body=$($DOCKER exec "$PROBE" curl -sf --max-time 5 http://nginx/ 2>/dev/null)
    if echo "$body" | grep -qi "Welcome to nginx"; then
        print_status WARN "Nginx serves DEFAULT page — no custom config mounted."
        print_status HINT "The container still logs access to stdout (official image symlinks access.log → stdout), so Filebeat still collects logs."
    fi
else
    print_status FAIL "Nginx not running."
fi

# ============================================================================
#  PHASE 12 — Filebeat functional
# ============================================================================
print_status SECTION "12. Filebeat Functional Check"

if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$FB"; then
    if $DOCKER exec "$FB" filebeat test config -c /usr/share/filebeat/filebeat.yml >/dev/null 2>&1; then
        print_status OK "Filebeat — 'filebeat test config' passed."
    else
        print_status FAIL "Filebeat — 'filebeat test config' FAILED."
        print_status HINT "Run: $DOCKER exec $FB filebeat test config -e"
    fi
    if timeout 15 $DOCKER exec "$FB" filebeat test output -c /usr/share/filebeat/filebeat.yml >/dev/null 2>&1; then
        print_status OK "Filebeat — 'filebeat test output' passed (Logstash:5044 reachable)."
    else
        print_status WARN "Filebeat — 'filebeat test output' failed or timed out."
        print_status HINT "Verify output.logstash.hosts in filebeat.yml and Logstash:5044."
    fi

    # Registry: proof that harvesters are actually persisting state
    if $DOCKER exec "$FB" sh -c "test -s /usr/share/filebeat/data/registry/filebeat/log.json" 2>/dev/null; then
        print_status OK "Filebeat registry file exists and is non-empty (harvesters persisting state)."
    else
        print_status WARN "Filebeat registry empty/missing — no harvester has read anything yet."
    fi

    # Container-level reading check
    if $DOCKER exec "$FB" sh -c 'ls /var/lib/docker/containers/*/*.log >/dev/null 2>&1'; then
        n_logs=$($DOCKER exec "$FB" sh -c 'ls /var/lib/docker/containers/*/*.log 2>/dev/null | wc -l')
        print_status OK "Filebeat can see ${n_logs} container log file(s) under /var/lib/docker/containers."
    else
        print_status FAIL "Filebeat CANNOT access container log files (check bind mounts)."
    fi
else
    print_status FAIL "Filebeat not running."
fi

# ============================================================================
#  PHASE 13 — Config file deep inspection (THE NEW CRITICAL PART)
# ============================================================================
print_status SECTION "13. Config File Deep Inspection"

# ---------- Filebeat ----------
print_status INFO "Inspecting Filebeat config inside container..."
if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$FB"; then
    fb_conf=$($DOCKER exec "$FB" cat /usr/share/filebeat/filebeat.yml 2>/dev/null || true)
    if [[ -z "$fb_conf" ]]; then
        print_status FAIL "Cannot read /usr/share/filebeat/filebeat.yml inside container."
    else
        # Check 1: image condition vs actual nginx image  ← THE KILLER BUG
        fb_img=$(echo "$fb_conf" | grep 'docker.container.image' | sed 's/.*"\(.*\)".*/\1/' | head -1)
        nginx_actual=$($DOCKER inspect "$NGX" --format '{{.Config.Image}}' 2>/dev/null)
        if [[ -n "$fb_img" && -n "$nginx_actual" ]]; then
            if [[ "$fb_img" == "$nginx_actual" ]]; then
                print_status OK "Filebeat condition image matches nginx: '${fb_img}'"
            else
                print_status FAIL "Filebeat watches image '${fb_img}' but nginx runs '${nginx_actual}' — ZERO logs collected, silently!"
                print_status HINT "Update filebeat.yml OR use a wildcard: docker.container.image: '*nginx*'"
            fi
        elif [[ -z "$fb_img" ]]; then
            print_status WARN "No 'docker.container.image' condition in filebeat.yml."
        fi

        # Check 2: only one image watched (nginx)
        other_imgs=$(echo "$fb_conf" | grep -c 'docker.container.image')
        if [[ "$other_imgs" -eq 1 ]]; then
            print_status INFO "Filebeat watches exactly ONE image — only that container's logs are collected."
            print_status HINT "Other containers (es01, kibana, logstash) are NOT shipped to Logstash."
        fi

        # Check 3: fields / tags / processors
        echo "$fb_conf" | grep -q '^fields:' \
            && print_status OK "Filebeat has 'fields' block (source identification)." \
            || print_status WARN "No 'fields' block — logs have no source tag, hard to organize."
        echo "$fb_conf" | grep -q 'processors:' \
            && print_status OK "Filebeat has 'processors' block (enrichment)." \
            || print_status WARN "No 'processors' — no 'add_host_metadata' enrichment."
        echo "$fb_conf" | grep -q 'add_host_metadata' \
            && print_status OK "Filebeat enriches with host metadata." \
            || print_status WARN "No 'add_host_metadata' — events lack host info."

        # Check 4: output target
        if echo "$fb_conf" | grep -q 'output.logstash'; then
            ls_hosts=$(echo "$fb_conf" | grep -A2 'output.logstash' | grep 'hosts:' | sed 's/.*"\(.*\)".*/\1/')
            print_status OK "Filebeat output.target = logstash (hosts: ${ls_hosts:-<unset>})"
        elif echo "$fb_conf" | grep -q 'output.elasticsearch'; then
            print_status WARN "Filebeat sends directly to Elasticsearch (bypasses Logstash)."
        else
            print_status FAIL "Filebeat has NO output configured."
        fi
    fi
fi

# ---------- Logstash pipeline ----------
print_status INFO "Inspecting Logstash pipeline config..."
if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$LS"; then
    ls_pipeline=$($DOCKER exec "$LS" sh -c 'cat /usr/share/logstash/pipeline/*.conf 2>/dev/null' || true)
    if [[ -z "$ls_pipeline" ]]; then
        print_status FAIL "No *.conf files in /usr/share/logstash/pipeline/."
    else
        # Check 1: filter block  ← CRITICAL
        if echo "$ls_pipeline" | grep -qE '^filter[[:space:]]*\{'; then
            print_status OK "Logstash has a 'filter' block."
        else
            print_status FAIL "Logstash has NO 'filter' block — raw nginx lines stored as single strings."
            print_status HINT "You cannot filter by status / URI / client IP. Add grok { match => { 'message' => '%{COMBINEDAPACHELOG}' } }"
        fi

        # Check 2: date filter
        if echo "$ls_pipeline" | grep -qE 'date[[:space:]]*\{'; then
            print_status OK "Logstash has a 'date' filter (@timestamp reflects log time)."
        else
            print_status WARN "No 'date' filter — @timestamp = INGESTION time, not event time."
            print_status HINT "Add: date { match => ['timestamp', 'dd/MMM/yyyy:HH:mm:ss Z'] }"
        fi

        # Check 3: grok filter
        echo "$ls_pipeline" | grep -q 'grok' \
            && print_status OK "Logstash uses 'grok' (structured parsing)." \
            || print_status WARN "No 'grok' filter — unstructured log lines, poor search."

        # Check 4: stdout output (performance killer)
        if echo "$ls_pipeline" | grep -qE 'stdout[[:space:]]*\{'; then
            print_status WARN "Logstash has 'stdout' output — every event is serialized + printed."
            print_status HINT "Remove for production, or set codec => json_lines (not rubydebug)."
            echo "$ls_pipeline" | grep -q 'rubydebug' \
                && print_status WARN "  ↳ codec is 'rubydebug' — extremely slow under load, DEBUG ONLY."
        fi

        # Check 5: ILM
        echo "$ls_pipeline" | grep -qi 'ilm_enabled\|ilm =>\|ilm_policy' \
            && print_status OK "Logstash output has ILM configuration." \
            || print_status WARN "No ILM — indices pile up forever with no rollover/retention."
        print_status HINT "Consider: ilm_enabled => true, ilm_rollover_alias => 'nginx-logs'"

        # Check 6: output destination
        if echo "$ls_pipeline" | grep -q 'elasticsearch[[:space:]]*\{'; then
            es_host=$(echo "$ls_pipeline" | grep -A2 'elasticsearch' | grep 'hosts' | head -1 | sed 's/.*"\(.*\)".*/\1/')
            print_status OK "Logstash output → Elasticsearch (hosts: ${es_host:-<unset>})"
        else
            print_status FAIL "Logstash has NO Elasticsearch output."
        fi

        # Check 7: pipeline workers / batch
        print_status INFO "Logstash pipeline tuning is set in logstash.yml, not the .conf."
    fi
fi

# ---------- Logstash YAML ----------
print_status INFO "Inspecting logstash.yml..."
if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$LS"; then
    ls_yaml=$($DOCKER exec "$LS" cat /usr/share/logstash/config/logstash.yml 2>/dev/null || true)
    if [[ -z "$ls_yaml" ]]; then
        print_status WARN "logstash.yml not readable (using defaults)."
    else
        # http.host security
        if echo "$ls_yaml" | grep -qE 'http\.host:[[:space:]]*"?0\.0\.0\.0"?'; then
            print_status FAIL "logstash.yml: 'http.host: 0.0.0.0' — monitoring API exposed on ALL interfaces."
            print_status HINT "Set 'http.host: 127.0.0.1' or drop port 9600 mapping in compose."
        elif echo "$ls_yaml" | grep -qE 'http\.host:[[:space:]]*"?127\.0\.0\.1"?'; then
            print_status OK "logstash.yml: http.host bound to 127.0.0.1 (secure)."
        fi

        # monitoring
        if echo "$ls_yaml" | grep -qE 'xpack\.monitoring\.enabled:[[:space:]]*false'; then
            print_status WARN "logstash.yml: xpack.monitoring disabled (no pipeline visibility in Kibana)."
        fi

        # pipeline.workers hardcoded
        if echo "$ls_yaml" | grep -qE 'pipeline\.workers:[[:space:]]*[0-9]+'; then
            pw=$(echo "$ls_yaml" | grep 'pipeline.workers' | sed 's/.*:[[:space:]]*//')
            cores=$(nproc 2>/dev/null || echo 1)
            if [[ "$pw" -lt "$cores" ]]; then
                print_status WARN "pipeline.workers=${pw} but host has ${cores} cores — underutilized."
                print_status HINT "Recommended: ${cores} workers (or remove line to auto-detect)."
            elif [[ "$pw" -gt "$((cores * 2))" ]]; then
                print_status WARN "pipeline.workers=${pw} on ${cores} cores — oversubscribed."
            else
                print_status OK "pipeline.workers=${pw} (host cores: ${cores})."
            fi
        fi

        # path.config
        if echo "$ls_yaml" | grep -qE 'path\.config:[[:space:]]*/usr/share/logstash/pipeline'; then
            print_status OK "logstash.yml: path.config points to correct pipeline dir."
        fi
    fi
fi

# ============================================================================
#  PHASE 14 — End-to-end log flow (GOLD-STANDARD TEST)
# ============================================================================
print_status SECTION "14. End-to-End Log Flow Test (nginx → filebeat → logstash → ES)"

if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$ES" \
   && $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -qx "$NGX"; then
    MARKER="e2e-$RANDOM-$(date +%s)"
    print_status INFO "Generating request marker: ${MARKER}"

    # Send a request to nginx with a unique marker in the query string
    $DOCKER exec "$PROBE" curl -s "http://nginx/?${MARKER}=1" >/dev/null 2>&1
    sleep 8  # Filebeat 1s scan + Logstash pipeline + ES indexing

    # Search ES for the marker
    hits=$($DOCKER exec "$ES" curl -sf \
           "http://localhost:9200/nginx-logs-*/_search?q=%22${MARKER}%22&size=1" 2>/dev/null \
           | grep -o '"total":{"value":[0-9]*' | head -1 | grep -o '[0-9]*$' || echo 0)

    if [[ "${hits:-0}" -ge 1 ]]; then
        print_status OK "END-TO-END PROOF: marker '${MARKER}' found in ES (${hits} hit). Logs ARE flowing."
    else
        print_status FAIL "END-TO-END BROKEN: marker '${MARKER}' NOT found in ES after 8s."
        print_status HINT "Isolate the stage:"
        print_status HINT "  1) Nginx generates log?    $DOCKER logs --tail 5 $NGX"
        print_status HINT "  2) Filebeat reads it?      $DOCKER logs --tail 20 $FB | grep -i harvester"
        print_status HINT "  3) Logstash ingests?       $DOCKER exec $PROBE curl -s http://logstash:9600/_node/stats/pipelines | grep -o '\"in\":[0-9]*' | head -1"
        print_status HINT "  4) ES indexes?             $DOCKER exec $ES curl -s http://localhost:9200/_cat/indices/nginx-logs-*"
    fi
else
    print_status FAIL "E2E test skipped — ES or nginx not running."
fi

# ============================================================================
#  PHASE 15 — Security audit
# ============================================================================
print_status SECTION "15. Security Audit"

# Elasticsearch xpack
xpack=$($DOCKER exec "$ES" printenv xpack.security.enabled 2>/dev/null || true)
[[ -z "$xpack" ]] && xpack=$($DOCKER inspect "$ES" \
    --format='{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | grep '^xpack.security.enabled=' | cut -d= -f2- | head -1)

es_ports=$($DOCKER port "$ES" 9200 2>/dev/null || true)
es_public=false; [[ "$es_ports" == *"0.0.0.0"* ]] && es_public=true

if [[ "$xpack" == "false" ]]; then
    if [[ "$es_public" == "true" ]]; then
        print_status FAIL "ES security DISABLED and port 9200 on 0.0.0.0 — LAN can read/delete everything."
        print_status HINT "Fix: enable xpack.security OR bind 127.0.0.1:9200:9200."
    else
        print_status WARN "ES security DISABLED (lab only — loopback binding)."
    fi
fi

# Anonymous unauthenticated access test
if [[ "$es_public" == "true" ]] && curl -sf --max-time 3 http://localhost:9200/ >/dev/null 2>&1; then
    print_status FAIL "Anonymous unauthenticated access to Elasticsearch confirmed via host curl."
fi

# Kibana
kib_ports=$($DOCKER port "$KIB" 5601 2>/dev/null || true)
if [[ "$kib_ports" == *"0.0.0.0"* && "$xpack" == "false" ]]; then
    print_status FAIL "Kibana 5601 on 0.0.0.0 WITHOUT auth — LAN can browse all logs."
    print_status HINT "Bind 127.0.0.1:5601:5601 or enable xpack."
fi

# Logstash 9600
ls9600=$($DOCKER port "$LS" 9600 2>/dev/null || true)
if [[ "$ls9600" == *"0.0.0.0"* ]]; then
    print_status WARN "Logstash port 9600 on 0.0.0.0 — monitoring API leaks pipeline internals."
    print_status HINT "Bind 127.0.0.1:9600:9600 or drop the mapping."
fi

# Logstash 5000 / 5044
for p in 5000 5044; do
    pp=$($DOCKER port "$LS" "$p" 2>/dev/null || true)
    if [[ "$pp" == *"0.0.0.0"* ]]; then
        print_status INFO "Logstash port ${p} on 0.0.0.0 — required if remote beats ship logs."
    fi
done

# Filebeat docker.sock RW vs RO
sock_rw=$($DOCKER inspect "$FB" \
          --format='{{range .Mounts}}{{if eq .Source "/var/run/docker.sock"}}{{.RW}}{{end}}{{end}}' 2>/dev/null)
if [[ "$sock_rw" == "false" ]]; then
    print_status OK "Filebeat — docker.sock mounted READ-ONLY (good)."
elif [[ "$sock_rw" == "true" ]]; then
    print_status FAIL "Filebeat — docker.sock mounted READ-WRITE (RCE risk!)."
    print_status HINT "Add ':ro' to the docker.sock mount."
fi

# Filebeat user
fb_user=$($DOCKER inspect "$FB" --format='{{.Config.User}}' 2>/dev/null)
if [[ "$fb_user" == "root" || "$fb_user" == "0" ]]; then
    print_status WARN "Filebeat runs as 'root' — broadens blast radius if container is compromised."
fi

# Nginx config mount
ngx_mounts=$($DOCKER inspect "$NGX" --format='{{range .Mounts}}{{.Destination}} {{end}}' 2>/dev/null)
[[ "$ngx_mounts" != *"/etc/nginx"* ]] \
    && print_status WARN "Nginx has NO custom config mounted (serves default page)."

# TLS check
print_status INFO "No TLS anywhere — all traffic (ES API, Logstash beats, Kibana) is plaintext."

# ============================================================================
#  PHASE 16 — Log error scan
# ============================================================================
print_status SECTION "16. Log Error Scan (last 200 lines)"

log_scan() {
    local c=$1 pattern=$2
    $DOCKER ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$c" || return
    local n
    n=$($DOCKER logs --tail 200 "$c" 2>&1 | grep -ci "$pattern" || true)
    n="${n:-0}"; [[ "$n" =~ ^[0-9]+$ ]] || n=0
    if [[ "$n" -eq 0 ]]; then
        print_status OK "$c — no '${pattern}' matches."
    else
        print_status WARN "$c — ${n} match(es) for '${pattern}'."
    fi
}
log_scan "$ES"  "\[ERROR\]"
log_scan "$ES"  "out of memory"
log_scan "$KIB" "FATAL"
log_scan "$KIB" "unable to connect"
log_scan "$LS"  "\[ERROR\]"
log_scan "$LS"  "failed"
log_scan "$NGX" "\[emerg\]"
log_scan "$FB"  "error"
log_scan "$FB"  "failed to connect"

# ============================================================================
#  PHASE 17 — Summary
# ============================================================================
echo -e "\n${BOLD}${MAGENTA}════════════════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}${MAGENTA}                        SUMMARY                                  ${NC}"
echo -e "${BOLD}${MAGENTA}════════════════════════════════════════════════════════════════${NC}"
printf "  ${GREEN}PASS${NC} : %d\n" "$PASS"
printf "  ${RED}FAIL${NC} : %d\n" "$FAIL"
printf "  ${YELLOW}WARN${NC} : %d\n" "$WARN"
echo -e "${BOLD}${MAGENTA}════════════════════════════════════════════════════════════════${NC}"

if   [[ $FAIL -eq 0 && $WARN -eq 0 ]]; then
    echo -e "\n${GREEN}${BOLD}🎉 OVERALL: HEALTHY${NC} — no failures or warnings."
elif [[ $FAIL -eq 0 ]]; then
    echo -e "\n${YELLOW}${BOLD}⚠️  OVERALL: WARNING${NC} — $WARN warning(s)."
else
    echo -e "\n${RED}${BOLD}❌ OVERALL: UNHEALTHY${NC} — $FAIL critical failure(s)."
fi

echo -e "\n${CYAN}Visit more at https://github.com/MojSep${NC}\n"

# ============================================================================
#   Visit more at https://github.com/MojSep
# ============================================================================

[[ $FAIL -eq 0 ]] && exit 0 || exit 1

