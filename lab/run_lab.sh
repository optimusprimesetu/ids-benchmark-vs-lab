#!/usr/bin/env bash
# Builds an isolated lab, records one capture per traffic type and turns
# each capture into flow features.  Usage: lab/run_lab.sh OUTPUT_FOLDER
set -euo pipefail
LAB=$(cd "$(dirname "$0")" && pwd)
OUT=$(realpath -m "${1:?usage: run_lab.sh OUTPUT_FOLDER}")
mkdir -p "$OUT/pcap" "$OUT/flows"
NET=idslab
PASSWORD=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')

cleanup() {
    docker rm -f victim client attacker capture >/dev/null 2>&1 || true
    docker network rm $NET >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker build -q -t idslab-victim "$LAB/victim"
docker build -q -t idslab-attacker "$LAB/attacker"
CTX=$(mktemp -d)
cp "$LAB"/extractor/{Dockerfile,ExtractFlows.java} "$CTX"
git clone -q https://github.com/ahlashkari/CICFlowMeter.git "$CTX/cicflowmeter"
git -C "$CTX/cicflowmeter" checkout -q 98a5ebad0df579cc8b43eedd3421b3ae87699901
docker build -q -t idslab-extractor "$CTX"
rm -rf "$CTX"

# --internal: no route to the internet or to the local network.
docker network create --internal $NET >/dev/null
docker run -d --name victim --network $NET --cap-add NET_ADMIN \
    -e LAB_PASSWORD="$PASSWORD" idslab-victim >/dev/null
for name in client attacker; do
    docker run -d --name $name --network $NET --cap-add NET_ADMIN \
        -e LAB_PASSWORD="$PASSWORD" idslab-attacker >/dev/null
    docker exec $name ethtool -K eth0 tso off gso off gro off tx off >/dev/null 2>&1 || true
done
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
printf 'victim,%s\nclient,%s\nattacker,%s\n' \
    "$(address victim)" "$(address client)" "$(address attacker)" > "$OUT/hosts.csv"
docker exec -d client sh /normal.sh
echo "capture,start_utc,end_utc,command" > "$OUT/attack_log.csv"

record() {  # record NAME COMMAND
    local name=$1 command=$2 start
    echo "== $name"
    docker run -d --name capture --network container:victim --cap-add NET_ADMIN \
        --cap-add NET_RAW -v "$OUT/pcap:/pcap" idslab-attacker \
        tcpdump -i eth0 -s 0 -U -Z root -w "/pcap/$name.pcap" ip >/dev/null
    sleep 3
    start=$(date -u +%FT%TZ)
    docker exec attacker sh -c "$command" > "$OUT/$name.log" 2>&1 || true
    echo "$name,$start,$(date -u +%FT%TZ),\"$command\"" >> "$OUT/attack_log.csv"
    sleep 5
    docker stop -t 2 capture >/dev/null && docker rm capture >/dev/null
}

record normal "sleep 180"
record portscan "nmap -sS -p 1-5000 victim; nmap -sV -p 22,80 victim"
record dos "timeout 120 slowloris -s 300 victim"
# 200 wrong guesses, then the real password.
docker exec attacker sh -c "(seq -f 'wrong%g' 90; echo $PASSWORD) > /words.txt"
record bruteforce "timeout 360 hydra -l labuser -P /words.txt -t 4 ssh://victim"

for capture in "$OUT"/pcap/*.pcap; do
    name=$(basename "$capture" .pcap)
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$OUT:/data" idslab-extractor \
        "/data/pcap/$name.pcap" "/data/flows/$name.csv"
    echo "$name: $(($(wc -l < "$OUT/flows/$name.csv") - 1)) flows"
done
