#!/usr/bin/env bash
# Four application replicas on an isolated bridge, one disposable primary.
set -euo pipefail
cd "$(dirname "$0")/.."
group="nomos-ci-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
stage=$(mktemp -d)
cleanup() {
    docker rm -f -v "$group"-{seed,verify,0,1,2,3,postgres} >/dev/null 2>&1 || true
    docker network rm "$group" >/dev/null 2>&1 || true
    docker image rm "$group" >/dev/null 2>&1 || true
    rm -rf "$stage"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
cp -r nomos_v2 requirements-pg.txt requirements-v2.txt benchmarks/pg_cluster.py benchmarks/pg_latency.py "$stage/"
docker build -q -t "$group" -f - "$stage" <<'DOCKER'
FROM python:3.12-slim
WORKDIR /app
COPY requirements*.txt ./
RUN python -m pip install -q --no-cache-dir -r requirements-pg.txt
COPY --chown=65534:65534 nomos_v2 ./nomos_v2
COPY --chown=65534:65534 pg_cluster.py pg_latency.py ./
USER 65534
ENTRYPOINT ["python","-B","pg_cluster.py"]
DOCKER
docker network create --internal "$group" >/dev/null
random_key() { python3 -c 'import secrets; print(secrets.token_hex(32))'; }
POSTGRES_PASSWORD=$(random_key)
TEST_ISSUER=$(random_key)
TEST_PROVIDER=$(random_key)
export POSTGRES_PASSWORD TEST_ISSUER TEST_PROVIDER
export PGPASSWORD="$POSTGRES_PASSWORD"
export NOMOS_CLUSTER_DSN="host=postgres dbname=postgres user=postgres connect_timeout=5"
docker run -d --network "$group" --network-alias postgres --name "$group-postgres" \
    -e POSTGRES_PASSWORD postgres:16 >/dev/null
wait_ready() {
for i in {1..60}; do
    if docker exec "$group-postgres" pg_isready -q -h 127.0.0.1 -U postgres; then break; fi
    if [[ $i == 60 ]]; then docker logs "$group-postgres"; exit 1; fi
    sleep 1
done
}
wait_ready
common=(--network "$group" -e TEST_ISSUER -e TEST_PROVIDER -e PGPASSWORD -e NOMOS_CLUSTER_DSN)
timeout 60 docker run --rm "${common[@]}" --name "$group-seed" "$group" seed
nodes=()
for i in {0..3}; do
    nodes+=("$group-$i")
    docker run -d "${common[@]}" --name "$group-$i" "$group" "$i" >/dev/null
done
failed=0
timeout 140 docker wait "${nodes[@]}" >/dev/null || failed=1
for node in "${nodes[@]}"; do
    docker logs "$node"
    [[ $(docker inspect -f '{{.State.ExitCode}}' "$node") == 0 ]] || failed=1
done
[[ $failed == 0 ]] || exit 1
# Stop only our throwaway PostgreSQL container after all writers exit.
# Acknowledged work must survive WAL recovery, including an unsettled receipt.
timeout 60 docker run --rm "${common[@]}" --name "$group-seed" "$group" prepare-restart
docker kill --signal KILL "$group-postgres" >/dev/null
docker start "$group-postgres" >/dev/null
wait_ready
timeout 60 docker run --rm "${common[@]}" --name "$group-verify" "$group" verify
