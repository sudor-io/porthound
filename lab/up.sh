#!/bin/bash
# Starts the lab on its own private network. No port is published to your machine's network.
set -e; cd "$(dirname "$0")"
docker build -q -t porthound-lab . >/dev/null
for b in debian:12.0-slim rockylinux:9.0 alpine:3.18.0; do docker build -q -t "porthound-old-${b%%:*}" --build-arg BASE=$b -f Dockerfile.old . >/dev/null & done; wait
docker network inspect porthound-lab >/dev/null 2>&1 || docker network create --internal porthound-lab >/dev/null
run() { docker rm -f "ph-$1" >/dev/null 2>&1 || true; docker run -d --ulimit nofile=65536 --name "ph-$1" --hostname "$1" --network porthound-lab "${@:3}" porthound-lab $2 >/dev/null; }
run weak /lab/weak.sh; run strict /lab/strict.sh; run dc /lab/dc.sh --hostname dc1.corp.lab
run mock-weak "python3 /lab/mocks.py weak"; run mock-strict "python3 /lab/mocks.py strict"
for b in debian rockylinux alpine; do docker rm -f ph-old-$b >/dev/null 2>&1 || true; docker run -d --name ph-old-$b --hostname old-$b --network porthound-lab porthound-old-$b >/dev/null; done
for c in weak strict dc mock-weak mock-strict old-debian old-rockylinux old-alpine; do
  for i in $(seq 60); do docker logs "ph-$c" 2>&1 | grep -q ready && break; sleep 1; done
  echo "$c $(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "ph-$c")"
done
