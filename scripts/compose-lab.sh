#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# The Compose lab's gate (TD-3): start a profile, let the lab's authority attest it and its
# administrator give the permissions, the catalog and the grants, run what the profile must prove, tear
# it down. The same script, the same assertions, on Linux and on macOS.
#
#   scripts/compose-lab.sh [profile ...]
#
# With no profile, every one of them, in turn: all-in-one, split-plane, multi-data-plane,
# multi-group, temporal-replicas. Each runs as its own Compose project, `permguard-lab-<profile>`,
# with fresh volumes, so two profiles share nothing. Every profile proves the end to end
# (`permguard-lab assert <profile> e2e`): each Plane proved by its identifier (`inspect`), who the
# administrator and the applications are (`whoami`), the grants and the joins, decisions answered by
# the Authority Plane's tokens and read back at the Control Plane, every Host heard live by the
# Audit Plane with nothing quarantined (`audit hosts`) and seen by the Inventory Plane (`inventory
# show`); then what the profile proves of its own.
#
# It needs docker with Compose v2.24 or later. The lab image is built first (cached; NO_BUILD=1
# skips it, PERMGUARD_LAB_IMAGE names another). KEEP=1 leaves the last profile running; the logs
# of a failed profile, and what each run proved, are written under ARTIFACTS (default
# `target/compose-lab`). ROTATION=1 runs the all-in-one with keys replaced every two minutes
# (`docker-compose.lab.rotation.yml`) and proves its decisions keep reaching its Control Plane
# across the rotations (BUG-0195). Every all-in-one run also proves the Authority Plane: a workload
# with its certificate and its permissions, a token revoked and the tokens key set rotated. SPIFFE=1 runs
# the split-plane profile with its Data Plane's Host proved by X.509-SVIDs from a SPIRE agent
# (`docker-compose.lab.spiffe.yml`). EGRESS=1 runs the split-plane profile with its Authority Plane
# reaching an outside issuer through a forward proxy alone and an inside one directly through
# `bypass`, and exporting its spans to a collector over TLS (`docker-compose.lab.egress.yml`,
# `req4-egress-proxy-otlp-tls.md`): it proves which way each fetch went, that the next fetch through
# the proxy fails once it is stopped while the bypass is still read, then `resolve: proxy`.
# BACKEND=postgresql-s3 runs the split-plane profile with its
# Control Plane and its Authority Plane on PostgreSQL and S3 (`docker-compose.lab.postgresql-s3.yml`,
# iteration 03, WP-28.1): two Control Plane instances serve it behind one address
# (`docker-compose.lab.replicas.yml`, WP-28.6), and the profile is proved again with each of them
# stopped in turn; DRILLS=1 then runs the resilience drills on them (WP-29.1). BACKEND=import runs
# it with its Control Plane on files first (`docker-compose.lab.import.yml`), stops it, imports its
# volume into PostgreSQL and S3 with `permguard migrate import`, serves it from there and proves the
# profile again. The all-in-one and the multi-data-plane prove the evidence freshness
# (iteration 04): LAB_FRESHNESS_SAMPLES samples, six by default, the worst held to bench/slo.json's
# `freshness_ms`; LAB_FRESHNESS_P99_MS=0 only measures. LAB_TIMING=measured measures the timing
# objectives, the latency and the freshness, without failing on them, and says each one passed: the
# macOS runner's, whose engine runs nested in a virtual machine; binding, the default, is Linux's.
# SHIP_DRILLS=1 runs the shipping drills on the multi-data-plane (iteration 04, WP-35.1).
set -euo pipefail

LAB_TIMING="${LAB_TIMING:-binding}"
case "${LAB_TIMING}" in
binding | measured) ;;
*)
    echo "LAB_TIMING is binding or measured, not ${LAB_TIMING}" >&2
    exit 2
    ;;
esac

# Written for the bash macOS ships, 3.2: no negative indexes, no empty array expanded under `-u`.
all=(all-in-one split-plane multi-data-plane multi-group temporal-replicas)
if [ "$#" -gt 0 ]; then profiles=("$@"); else profiles=("${all[@]}"); fi
last="${profiles[$((${#profiles[@]} - 1))]}"
for profile in "${profiles[@]}"; do
    case " ${all[*]} " in
    *" ${profile} "*) ;;
    *)
        echo "compose-lab: no profile ${profile}; one of: ${all[*]}" >&2
        exit 64
        ;;
    esac
done

command -v docker >/dev/null || {
    echo "compose-lab: docker is required" >&2
    exit 2
}
cd "$(git rev-parse --show-toplevel)"
export PERMGUARD_LAB_IMAGE="${PERMGUARD_LAB_IMAGE:-permguard/lab:local}"
artifacts="${ARTIFACTS:-target/compose-lab}"
mkdir -p "${artifacts}"

step() { printf '\n== %s\n' "$*"; }

if [ "${NO_BUILD:-0}" != 1 ]; then
    step "the lab image, ${PERMGUARD_LAB_IMAGE}"
    docker build -f lab/compose/Dockerfile -t "${PERMGUARD_LAB_IMAGE}" .
fi

run_profile() {
    local profile="$1" project="permguard-lab-$1"
    local files=(-f docker-compose.lab.yml)
    case "${BACKEND:-files}" in
    files) ;;
    postgresql-s3 | import)
        [ "${profile}" = split-plane ] || {
            echo "compose-lab: BACKEND=${BACKEND} runs the split-plane profile alone" >&2
            exit 64
        }
        files+=(-f docker-compose.lab.postgresql-s3.yml)
        [ "${BACKEND}" != postgresql-s3 ] || files+=(-f docker-compose.lab.replicas.yml)
        ;;
    *)
        echo "compose-lab: no backend ${BACKEND}; one of files, postgresql-s3, import" >&2
        exit 64
        ;;
    esac
    # What serves after an import: the backend, without the phase on files before it.
    local served=("${files[@]}")
    [ "${BACKEND:-files}" != import ] || files+=(-f docker-compose.lab.import.yml)
    if [ "${ROTATION:-0}" = 1 ] && [ "${profile}" = all-in-one ]; then
        files+=(-f docker-compose.lab.rotation.yml)
    fi
    if [ "${SPIFFE:-0}" = 1 ]; then
        [ "${profile}" = split-plane ] || {
            echo "compose-lab: SPIFFE=1 runs the split-plane profile alone" >&2
            exit 64
        }
        files+=(-f docker-compose.lab.spiffe.yml)
    fi
    if [ "${EGRESS:-0}" = 1 ]; then
        [ "${profile}" = split-plane ] || {
            echo "compose-lab: EGRESS=1 runs the split-plane profile alone" >&2
            exit 64
        }
        files+=(-f docker-compose.lab.egress.yml)
    fi
    dc() { COMPOSE_PROFILES="${profile}" docker compose "${files[@]}" -p "${project}" "$@"; }
    dc_served() { COMPOSE_PROFILES="${profile}" docker compose "${served[@]}" -p "${project}" "$@"; }
    failed() {
        dc ps -a >"${artifacts}/${profile}.ps" 2>&1 || true
        dc logs --no-color --timestamps >"${artifacts}/${profile}.log" 2>&1 || true
        echo "FAIL: ${profile}: $* (logs in ${artifacts}/${profile}.log)" >&2
        # The lab's administrator first, then whatever a Host refused: the lines that say why.
        dc logs --no-color lab-permissions lab-catalog lab-enroll 2>/dev/null | tail -n 20 >&2 || true
        grep -v -e '"level":"INFO"' -e '^lab-' "${artifacts}/${profile}.log" | tail -n 20 >&2 || true
        [ "${KEEP:-0}" = 1 ] || dc down -v --remove-orphans >/dev/null 2>&1 || true
        exit 1
    }

    # Whether one-shot `job` exited 0, waiting for it to exit: read from the engine rather than
    # `docker compose wait`, whose answer for a container that already exited differs by version.
    finished() {
        local container state code deadline=$((SECONDS + 900))
        container="$(dc ps -a -q "$1")"
        [ -n "${container}" ] || return 1
        while :; do
            state="$(docker inspect -f '{{.State.Status}}' "${container}")"
            [ "${state}" = exited ] && break
            [ "${SECONDS}" -lt "${deadline}" ] || return 1
            sleep 2
        done
        code="$(docker inspect -f '{{.State.ExitCode}}' "${container}")"
        [ "${code}" = 0 ]
    }

    # Evidence freshness (iteration 04, WP-32.2): the worst sample held to the product's target
    # (bench/slo.json), `local_p99` for a Host to itself and `member_p99` for a member to its
    # coordinator, binding or measured as LAB_TIMING says. LAB_FRESHNESS_P99_MS overrides it; `0`
    # measures without an objective.
    freshness() {
        local key objective
        key=member_p99
        [ "$1" != all-in-one ] || key=local_p99
        objective="${LAB_FRESHNESS_P99_MS:-$(jq -r --arg key "${key}" '.freshness_ms[$key] | floor' bench/slo.json)}"
        [ "${objective}" != 0 ] || objective=""
        dc run --rm -e "LAB_TIMING=${LAB_TIMING}" -e "GITHUB_ACTIONS=${GITHUB_ACTIONS:-}" \
            -e "LAB_FRESHNESS_P99_MS=${objective}" \
            -e "LAB_FRESHNESS_SAMPLES=${LAB_FRESHNESS_SAMPLES:-6}" \
            -e "LAB_FRESHNESS_TIMEOUT=${LAB_FRESHNESS_TIMEOUT:-120}" lab assert "$1" freshness
    }

    # The resilience drills (WP-29.1): the servers stopped, paused and killed from here, what each
    # drill proves asserted from the lab's tools, its log under ARTIFACTS.
    run_drills() {
        drill() { dc run --rm lab assert "${profile}" "drill-$1" || failed "the drill $1 failed"; }
        postgres() { dc ps -q lab-postgres; }
        step "${profile}: resilience drills"
        drill before
        dc stop lab-postgres >/dev/null 2>&1 || failed "the database did not stop"
        drill database-down
        dc up -d --no-deps --wait lab-postgres >/dev/null 2>&1 || failed "the database did not start"
        drill database-back
        # Frozen: the process paused, its connections open and silent.
        docker pause "$(postgres)" >/dev/null || failed "the database was not paused"
        drill database-unanswering
        docker unpause "$(postgres)" >/dev/null || failed "the database was not unpaused"
        drill database-back
        # Cut: the database gone from the network the instances reach it on.
        docker network disconnect "${project}_default" "$(postgres)" >/dev/null ||
            failed "the database was not cut from the network"
        drill database-unanswering
        docker network connect --alias lab-postgres "${project}_default" "$(postgres)" >/dev/null ||
            failed "the database was not put back on the network"
        drill database-back
        dc restart lab-postgres >/dev/null 2>&1 || failed "the database did not restart"
        dc up -d --no-deps --wait lab-postgres >/dev/null 2>&1 || failed "the database did not answer again"
        drill database-back
        dc stop lab-s3 >/dev/null 2>&1 || failed "S3 did not stop"
        drill s3-down
        dc up -d --no-deps lab-s3 >/dev/null 2>&1 || failed "S3 did not start"
        drill s3-back
        # control-plane-2 killed while the churn rotates and revokes through it.
        dc run --rm lab assert "${profile}" drill-churn >"${artifacts}/drill-churn.log" 2>&1 &
        local churn=$!
        sleep 12
        docker kill "$(dc ps -q control-plane-2)" >/dev/null || failed "control-plane-2 was not killed"
        wait "${churn}" || failed "the churn failed (${artifacts}/drill-churn.log)"
        sed -n 's/^[^|]*| //p' "${artifacts}/drill-churn.log" | grep -v '^$' | tail -n 3 || true
        dc up -d --no-deps --wait control-plane-2 >/dev/null 2>&1 || failed "control-plane-2 did not serve again"
        drill churn-check
        drill concurrent
        drill load
        step "${profile}: what it must prove, after the drills"
        dc run --rm lab assert "${profile}" e2e || failed "an assertion failed after the drills"
    }

    # The shipping drills (iteration 04, WP-35.1) on the multi-data-plane: what each fault does is
    # done from here, the decisions and the proof that every one answered is held by the
    # coordinator from the lab's tools; the time each took is reported at the end.
    run_ship_drills() {
        local container volume snapshot burst ended
        ship() {
            local phase="$1"
            shift
            dc run --rm "$@" lab assert "${profile}" "ship-${phase}" || failed "the shipping drill ${phase} failed"
        }
        decide() { ship decide -e "SHIP_HOSTS=$1" -e "SHIP_COUNT=$2" -e "SHIP_WORKERS=${3:-1}" -e "SHIP_CUT=${4:-0}"; }
        # The fault lifted, on the host's clock, which the engine's virtual machine keeps in step:
        # a drill's recovery is measured from here, the restart included.
        lifted() { ended="$(python3 -c 'import time; print(int(time.time() * 1000))')"; }
        drained() { ship drained -e "SHIP_LABEL=$1" -e "SHIP_BOUND=${2:-120}" -e "SHIP_SINCE_MS=${ended}"; }
        coordinator_up() { dc up -d --no-deps --wait control-plane 2>/dev/null || failed "the coordinator did not serve again"; }
        container="$(dc ps -q control-plane)"
        volume="${project}_control-plane-state"
        snapshot="${project}_ship-snapshot"

        step "${profile}: shipping drills"
        ship before

        step "${profile}: drill: the coordinator stopped, the members decide"
        dc stop control-plane >/dev/null 2>&1 || failed "the coordinator did not stop"
        decide "data-plane-a data-plane-b" 20
        lifted
        coordinator_up
        drained "coordinator stopped, then started"

        step "${profile}: drill: the coordinator cut from the network"
        docker network disconnect "${project}_default" "${container}" || failed "the coordinator was not cut"
        decide "data-plane-a data-plane-b" 20
        sleep 20
        lifted
        docker network connect --alias control-plane "${project}_default" "${container}" ||
            failed "the coordinator was not reconnected"
        drained "coordinator cut from the network for 20 s"

        # A disk that answers nothing at all, the worst of a slow one: the coordinator's process
        # and its disk stop together, every connection held open.
        step "${profile}: drill: the coordinator frozen"
        docker pause "${container}" >/dev/null || failed "the coordinator was not frozen"
        decide "data-plane-a data-plane-b" 20
        sleep 20
        lifted
        docker unpause "${container}" >/dev/null || failed "the coordinator was not thawed"
        drained "coordinator frozen for 20 s"

        step "${profile}: drill: a member killed in the middle of a burst"
        # Several seconds of decisions, the member killed a second and a half in: the phase fails
        # unless the kill cut the burst short, so the drill is the one it says.
        decide data-plane-a 4000 4 1 &
        burst=$!
        sleep 1.5
        docker kill -s KILL "$(dc ps -q data-plane-a)" >/dev/null || failed "data-plane-a was not killed"
        wait "${burst}" || failed "the burst on data-plane-a failed"
        lifted
        dc up -d --no-deps --wait data-plane-a 2>/dev/null || failed "data-plane-a did not serve again"
        drained "member killed in the middle of a burst, then started"

        step "${profile}: drill: the coordinator killed in the middle of a burst"
        # The members go on deciding: the kill falls while their batches are being ingested.
        decide "data-plane-a data-plane-b" 3000 4 &
        burst=$!
        sleep 1.5
        docker kill -s KILL "${container}" >/dev/null || failed "the coordinator was not killed"
        wait "${burst}" || failed "the burst failed"
        lifted
        coordinator_up
        drained "coordinator killed in the middle of a burst, then started"

        step "${profile}: drill: a burst from both members at once"
        decide "data-plane-a data-plane-b" 600 8
        lifted
        drained "burst of 1200 decisions from two members, 16 at once" 300

        step "${profile}: drill: the coordinator restored from a snapshot"
        dc stop control-plane >/dev/null 2>&1 || failed "the coordinator did not stop"
        docker volume create "${snapshot}" >/dev/null
        # As root: the server's own user cannot write a volume the engine just made.
        docker run --rm --user 0 --entrypoint sh -v "${volume}:/from:ro" -v "${snapshot}:/to" \
            "${PERMGUARD_LAB_IMAGE}" -c 'cp -a /from/. /to/' || failed "no snapshot of the coordinator"
        coordinator_up
        decide "data-plane-a data-plane-b" 20
        lifted
        drained "decisions after the snapshot"
        dc stop control-plane >/dev/null 2>&1 || failed "the coordinator did not stop"
        docker run --rm --user 0 --entrypoint sh -v "${snapshot}:/from:ro" -v "${volume}:/to" \
            "${PERMGUARD_LAB_IMAGE}" -c 'find /to -mindepth 1 -delete && cp -a /from/. /to/' ||
            failed "the coordinator was not restored"
        docker volume rm "${snapshot}" >/dev/null || true
        lifted
        coordinator_up
        decide "data-plane-a data-plane-b" 10
        drained "coordinator restored from a snapshot behind its members" 180

        ship report
    }

    # The egress path (`docker-compose.lab.egress.yml`, `req4-egress-proxy-otlp-tls.md`): the trust
    # fetcher reaches the outside issuer through the proxy alone and the inside one directly, and the
    # Authority Plane's spans reach the collector over TLS; the proxy stopped, the next read through
    # it fails while the bypass is still read; then `resolve: proxy` hands the proxy the name. The
    # logs each proof reads are kept under ARTIFACTS.
    run_egress() {
        local log="${artifacts}/${profile}-egress" code=0 stopped deadline line
        step "${profile}: egress: each oidc source holds its issuer's key"
        dc run --rm lab assert "${profile}" egress || failed "an oidc source does not hold its issuer's key"

        step "${profile}: egress: the proxy is the Authority Plane's only way to the outside issuer"
        dc exec -T authority-plane curl -fsS -o /dev/null --max-time 10 --cacert /lab/egress/idp-ca.crt \
            https://idp.inside.test/.well-known/openid-configuration ||
            failed "the Authority Plane's Host does not reach the inside issuer"
        dc exec -T authority-plane curl -sS -o /dev/null --connect-timeout 5 --max-time 10 \
            --cacert /lab/egress/idp-ca.crt https://idp.outside.test/.well-known/openid-configuration \
            2>/dev/null || code=$?
        # 7, no connection, or 28, none within the bound: anything else reached the issuer.
        case "${code}" in
        7 | 28) echo "the Authority Plane's Host has no route to idp.outside.test (curl ${code})" ;;
        *) failed "the Authority Plane's Host reaches the outside issuer without the proxy (curl ${code})" ;;
        esac
        dc logs --no-color egress-proxy >"${log}.proxy.log" 2>&1 || true
        grep -Eq 'TCP_TUNNEL/200 [0-9]+ CONNECT 10\.231\.79\.10:443 permguard ' "${log}.proxy.log" ||
            failed "the proxy tunnelled no CONNECT for permguard to the outside issuer's checked address"
        ! grep -Eq 'CONNECT (idp\.inside\.test|10\.231\.78\.)' "${log}.proxy.log" ||
            failed "the inside issuer was reached through the proxy, past its bypass"
        grep -E ' CONNECT ' "${log}.proxy.log" | sed 's/^[^|]*| //' || true

        step "${profile}: egress: the Authority Plane's spans reach the collector over TLS"
        deadline=$((SECONDS + 120))
        until dc logs --no-color otel-collector >"${log}.collector.log" 2>&1 &&
            grep -q 'service.name: Str(permguard)' "${log}.collector.log"; do
            [ "${SECONDS}" -lt "${deadline}" ] || failed "the collector received no span of the Authority Plane"
            sleep 5
        done
        echo "the collector received $(grep -c 'Span #' "${log}.collector.log") spans of service.name permguard"

        step "${profile}: egress: the proxy stopped, the next read through it fails, kept on its source, the bypass is still read"
        stopped="$(dc exec -T authority-plane date +%s)" || failed "the Authority Plane's clock was not read"
        dc stop egress-proxy >/dev/null 2>&1 || failed "the proxy did not stop"
        dc run --rm -e "LAB_EGRESS_STOPPED_AT=${stopped}" lab assert "${profile}" egress-proxy-stopped ||
            failed "the sources did not hold, or the failed read was not kept on its source, with the proxy stopped"
        deadline=$((SECONDS + 120))
        until dc logs --no-color --since "${stopped}" authority-plane >"${log}.authority.log" 2>&1 &&
            line="$(grep -m1 -E '"authority\.fetch_failed".*idp\.outside\.test|idp\.outside\.test.*"authority\.fetch_failed"' \
                "${log}.authority.log")"; do
            [ "${SECONDS}" -lt "${deadline}" ] || failed "no failed read of the outside issuer with the proxy stopped"
            sleep 5
        done
        # SEC-072: the operator reads the proxy in the warning, which the tenant's reason never names.
        grep -qF 'egress-proxy:3128' <<<"${line}" || failed "the warning does not name the proxy: ${line}"
        echo "${line#*| }"
        dc up -d --no-deps --wait egress-proxy >/dev/null 2>&1 || failed "the proxy did not serve again"

        step "${profile}: egress: resolve: proxy, the proxy resolves the outside issuer's name"
        LAB_EGRESS_RESOLVE=proxy COMPOSE_PROFILES="${profile}" docker compose "${files[@]}" -p "${project}" \
            up -d --no-deps --wait authority-plane >/dev/null 2>&1 ||
            failed "the Authority Plane did not serve again with resolve: proxy"
        dc logs --no-color authority-plane >"${log}.authority-resolve.log" 2>&1 || true
        grep -q '"authority.egress_proxy_resolves"' "${log}.authority-resolve.log" ||
            failed "the Authority Plane did not say at start that the proxy resolves its names"
        dc run --rm lab assert "${profile}" egress-resolve-proxy ||
            failed "the source of the outside issuer's name was not read through the proxy"
        dc logs --no-color egress-proxy >"${log}.proxy.log" 2>&1 || true
        grep -Eq 'TCP_TUNNEL/200 [0-9]+ CONNECT idp\.outside\.test:443 permguard ' "${log}.proxy.log" ||
            failed "the proxy tunnelled no CONNECT by the outside issuer's name"
        grep -E ' CONNECT idp\.outside\.test' "${log}.proxy.log" | sed 's/^[^|]*| //' || true
    }

    step "${profile}: a fresh project, ${project}"
    dc down -v --remove-orphans >/dev/null 2>&1 || true
    dc up -d 2>/dev/null || failed "the profile did not start"
    # The one-shot services are the lab's administrator: each must have finished, and cleanly.
    local jobs=(lab-permissions lab-catalog)
    [ "${profile}" = all-in-one ] || jobs+=(lab-enroll)
    for job in "${jobs[@]}"; do
        finished "${job}" || failed "${job} did not finish cleanly"
    done
    dc logs --no-color lab-permissions lab-catalog lab-enroll 2>/dev/null | sed -n 's/^[^|]*| //p' || true

    step "${profile}: the end to end"
    dc run --rm lab assert "${profile}" e2e 2>&1 |
        tee "${artifacts}/${profile}${SPIFFE:+-spiffe}${EGRESS:+-egress}-${BACKEND:-files}.e2e" ||
        failed "an assertion failed"
    if [ "${SPIFFE:-0}" = 1 ]; then
        step "${profile}: the Host and its Data Plane proved by their SVIDs"
        dc run --rm lab assert "${profile}" spiffe || failed "the SPIFFE path failed"
    fi
    if [ "${EGRESS:-0}" = 1 ]; then
        run_egress
    fi
    if [ "${BACKEND:-files}" = postgresql-s3 ]; then
        step "${profile}: two Control Plane instances behind one address"
        dc run --rm lab assert "${profile}" replicas || failed "the instances are not one Control Plane"
        local instance
        for instance in control-plane control-plane-2; do
            step "${profile}: ${instance} stopped, the other instance serves"
            dc stop "${instance}" >/dev/null 2>&1 || failed "${instance} did not stop"
            dc run --rm lab assert "${profile}" e2e || failed "an assertion failed with ${instance} stopped"
            dc up -d --no-deps --wait "${instance}" 2>/dev/null || failed "${instance} did not serve again"
        done
        if [ "${DRILLS:-0}" = 1 ]; then
            run_drills
        fi
    fi
    if [ "${BACKEND:-files}" = import ]; then
        step "${profile}: the Control Plane's volume imported into postgresql-s3"
        dc run --rm lab assert "${profile}" before-import || failed "the identity on files was not read"
        dc stop control-plane >/dev/null 2>&1 || failed "the Control Plane did not stop"
        dc_served run --rm --no-deps control-plane import permguard-control-plane \
            /opt/permguard/lab/control-plane.yml || failed "the import of the volume failed"
        dc_served up -d --no-deps --wait control-plane 2>/dev/null ||
            failed "the Control Plane did not serve from postgresql-s3"
        # Read whole first: `grep -q` stopping the pipe early would fail it under `pipefail`.
        local served_log
        served_log="$(dc_served logs --no-color control-plane 2>/dev/null)" || true
        grep -q '"storage.database_ready"' <<<"${served_log}" ||
            failed "the Control Plane did not open the database"
        step "${profile}: what it must prove, served from postgresql-s3"
        dc_served run --rm lab assert "${profile}" imported || failed "the imported identity differs"
        dc_served run --rm lab assert "${profile}" e2e || failed "an assertion failed after the import"
        step "${profile}: the offline commands on postgresql-s3, the Control Plane stopped"
        dc_served stop control-plane >/dev/null 2>&1 || failed "the Control Plane did not stop"
        dc_served run --rm --no-deps control-plane offline permguard-control-plane \
            /opt/permguard/lab/control-plane.yml || failed "an offline command failed"
        dc_served up -d --no-deps --wait control-plane 2>/dev/null ||
            failed "the Control Plane did not serve again after the offline commands"
        dc_served run --rm lab assert "${profile}" imported || failed "the identity differs after a restart"
    fi
    if [ "${ROTATION:-0}" = 1 ] && [ "${profile}" = all-in-one ]; then
        step "${profile}: decisions across key rotations"
        dc run --rm lab assert "${profile}" rotation || failed "an assertion failed across rotations"
    fi
    if [ "${profile}" = all-in-one ]; then
        step "${profile}: identities, certificates and tokens of the Authority Plane"
        dc run --rm lab assert "${profile}" authority || failed "an Authority Plane assertion failed"
        step "${profile}: evidence freshness to its own Control Plane (iteration 04)"
        freshness "${profile}" || failed "the evidence freshness passed its objective"
        step "${profile}: a tail waiting on the Control Plane answers with the next decision (iteration 04)"
        dc run --rm lab assert "${profile}" tail-wait || failed "the waiting read was not woken"
    fi
    if [ "${profile}" = multi-data-plane ]; then
        step "${profile}: decisions by the Authority Plane's tokens"
        dc run --rm lab assert "${profile}" tokens || failed "a token assertion failed"
        step "${profile}: evaluation latency with token verification on (WP-14.1)"
        # The objective is the product's (bench/slo.json), as stated on a Linux host, binding there;
        # a job on an engine nested in a virtual machine measures it, LAB_TIMING=measured.
        objective="$(jq -r '.p99_ms.required' bench/slo.json)"
        dc run --rm -e "LAB_TIMING=${LAB_TIMING}" -e "GITHUB_ACTIONS=${GITHUB_ACTIONS:-}" \
            -e "LAB_P99_OBJECTIVE_MS=${objective}" lab assert "${profile}" latency ||
            failed "the evaluation latency passed its objective"
        step "${profile}: evidence freshness from a member to its coordinator (iteration 04)"
        freshness "${profile}" || failed "the evidence freshness passed its objective"
        step "${profile}: the Authority Plane rotates its token key, the members follow (WP-12.6)"
        dc run --rm lab assert "${profile}" rotation || failed "a member did not follow the token key's rotation"
        if [ "${SHIP_DRILLS:-0}" = 1 ]; then
            run_ship_drills
        fi
        step "${profile}: the Control Plane stopped, the members decide on what they hold"
        dc stop control-plane >/dev/null 2>&1 || failed "the Control Plane did not stop"
        dc run --rm lab assert "${profile}" offline || failed "a member stopped deciding without its Control Plane"
    fi
    if [ "${profile}" = multi-group ]; then
        step "${profile}: each group serves its zone, and only it"
        dc run --rm lab assert "${profile}" groups || failed "a group reaches beyond its zone"
    fi
    if [ "${profile}" = temporal-replicas ]; then
        step "${profile}: failover, the first replica stopped"
        dc stop temporal-a >/dev/null 2>&1
        dc run --rm lab assert "${profile}" failover || failed "an assertion failed after failover"
    fi

    if [ "${KEEP:-0}" = 1 ] && [ "${profile}" = "${last}" ]; then
        echo "kept: COMPOSE_PROFILES=${profile} docker compose -f docker-compose.lab.yml -p ${project} …"
    else
        dc down -v --remove-orphans >/dev/null 2>&1
    fi
    echo "ok: ${profile}"
}

for profile in "${profiles[@]}"; do
    run_profile "${profile}"
done
printf '\nok: compose-lab (%s)\n' "${profiles[*]}"
