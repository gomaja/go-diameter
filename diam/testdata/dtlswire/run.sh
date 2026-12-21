#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
image=${DTLS_WIRE_IMAGE:-gd-dtls-sctp-test:rocky9}
run=dtlswire-$(date +%s)-$$-$RANDOM
out=${1:-${TMPDIR:-/tmp}/$run}
mkdir -p "$out"
printf 'Evidence in %s\n' "$out"
labels=(--label "harness=$run" --label project=go-diameter-dtls-work)
builder=$run-builder
server=$run-server
client=$run-client
a=$run-net-a
b=$run-net-b
case_dir=

cleanup() {
    local rc=$? peer net
    trap - EXIT INT TERM
    set +e
    for peer in "$client" "$server" "$builder"; do
        [[ $(docker inspect -f '{{index .Config.Labels "harness"}}' "$peer" 2>/dev/null) == "$run" ]] || continue
        if [[ $rc != 0 && -n $case_dir && $peer != "$builder" ]]; then
            docker exec "$peer" sh -c 'test -f /tmp/capture.exit || kill -INT "$(cat /tmp/capture.pid)"' 2>/dev/null
            docker cp "$peer:/tmp/wire.pcapng" "$case_dir/${peer##*-}.pcapng" 2>/dev/null
            docker cp "$peer:/tmp/capture.log" "$case_dir/${peer##*-}-capture.log" 2>/dev/null
            docker cp "$peer:/tmp/server.log" "$case_dir/server.log" 2>/dev/null
            docker cp "$peer:/tmp/initial.log" "$case_dir/initial.log" 2>/dev/null
        fi
        docker rm -fv "$peer" >/dev/null || rc=1
    done
    for net in "$b" "$a"; do
        [[ $(docker network inspect -f '{{index .Labels "harness"}}' "$net" 2>/dev/null) == "$run" ]] || continue
        docker network rm "$net" >/dev/null || rc=1
    done
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

image_id=$(docker image inspect -f '{{.Id}}' "$image")
printf '%s %s\n' "$image" "$image_id" > "$out/image.txt"
modcache=${GOMODCACHE:-$(go env GOMODCACHE)}
mounts=(--mount "type=bind,src=$root,dst=/src,readonly")
if [[ -d $modcache/github.com/gomaja ]]; then
    mounts+=(--mount "type=bind,src=$modcache,dst=/modules,readonly" -e GOMODCACHE=/modules -e GOPROXY=off --network none)
fi
docker run -d --name "$builder" "${labels[@]}" "${mounts[@]}" -w /src \
    -e GOCACHE=/tmp/go-build "$image_id" sleep infinity >/dev/null
docker exec "$builder" bash -euc '
    mkdir -p /wire
    go version
    openssl version -a
    pkg-config --exact-version=3.5.10 openssl
    gcc --version
    CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -tags=dtlswire -o /wire/go-peer ./diam/testdata/dtlswire
    go version -m /wire/go-peer
    gcc -std=c11 -O2 -Wall -Wextra -Werror $(pkg-config --cflags openssl) \
        diam/testdata/dtlswire/openssl_diam_peer.c -o /wire/openssl-peer $(pkg-config --libs openssl)
    ldd /wire/openssl-peer
    sha256sum /wire/* diam/testdata/dtlswire/*.{go,c,py,sh}
' 2>&1 | tee "$out/build.log"

for net in "$a" "$b"; do
    docker network create --driver bridge "${labels[@]}" "$net" >/dev/null
done
for peer in "$server" "$client"; do
    docker run -d --privileged --name "$peer" "${labels[@]}" --network "$a" \
        -w /wire "$image_id" sleep infinity >/dev/null
    docker network connect "$b" "$peer"
    docker exec "$peer" sh -ec 'echo 1 > /proc/sys/net/sctp/auth_enable
        test "$(cat /proc/sys/net/sctp/auth_enable)" = 1'
done
address() {
    docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"
}
sip=$(address "$server" "$a")
cip=$(address "$client" "$a")
sips=$sip,$(address "$server" "$b")
cips=$cip,$(address "$client" "$b")
printf 'server=%s\nclient=%s\n' "$sips" "$cips" > "$out/addresses.txt"
docker exec "$server" uname -a > "$out/kernel.txt"
docker exec "$server" tshark --version > "$out/tshark.txt"
docker exec "$builder" /wire/go-peer -mode gen-certs -out /wire -server-ips "$sips" -client-ips "$cips"
for peer in "$server" "$client"; do
    role=${peer##*-}
    files=(go-peer openssl-peer ca.pem "$role.key" "$role.pem")
    if [[ $peer == "$client" ]]; then files+=(rogue-client.pem rogue-client.key); fi
    docker exec "$builder" tar -C /wire -cf - "${files[@]}" | docker exec -i "$peer" tar -xf -
done
docker rm -fv "$builder" >/dev/null

# Record child exit status even for SIGKILL. A shell remains to reap it.
start() {
    local peer=$1 child=$2
    shift 2
    docker exec "$peer" sh -c 'rm -f "/tmp/$1.exit" "/tmp/$1.pid" "/tmp/$1.log"' sh "$child"
    docker exec -d "$peer" sh -c '
        child=$1; shift
        "$@" >"/tmp/$child.log" 2>&1 &
        pid=$!
        echo "$pid" >"/tmp/$child.pid"
        wait "$pid"
        echo "$?" >"/tmp/$child.exit"
    ' sh "$child" "$@"
}
wait_for() {
    local peer=$1
    shift
    docker exec "$peer" timeout 20 sh -c 'until "$@"; do sleep .05; done' sh "$@"
}
stop() {
    docker exec "$1" sh -ec 'kill -"$2" "$(cat "/tmp/$1.pid")"' sh "$2" "$3"
    wait_for "$1" test -s "/tmp/$2.exit"
}
listener() {
    # shellcheck disable=SC2016
    wait_for "$server" awk -v port="$1" 'NR>1 && $6==port {seen=1} END{exit !seen}' /proc/net/sctp/eps
}
go_client() {
    docker exec "$client" timeout 40 ./go-peer -mode go-client -addr "$sip" -local-addrs "$cip" "$@" \
        2>&1 | tee -a "$case_dir/client.log"
}
restart() {
    local rule=(-p sctp -s "$cip" --sport 45868 --dport 5868 -m sctp --chunk-types any ABORT -j DROP)
    docker exec "$server" iptables -I INPUT "${rule[@]}"
    start "$client" initial ./go-peer -mode go-client -scenario restart-initial \
        -addr "$sip" -local-addrs "$cip" -local-port 45868
    wait_for "$client" test -s /tmp/restart-ready
    stop "$client" initial KILL
    docker exec "$client" grep -qx 137 /tmp/initial.exit
    docker cp "$client:/tmp/initial.log" "$case_dir/initial.log"
    docker exec "$server" iptables -nvxL INPUT > "$case_dir/iptables.txt"
    awk '$1+0>0 && $3=="DROP" {seen=1} END{exit !seen}' "$case_dir/iptables.txt"
    docker exec "$server" iptables -D INPUT "${rule[@]}"
    go_client -scenario restart-trigger -local-port 45868
    wait_for "$server" grep -q '"msg":"security_generation_retired"' /tmp/server.log
    go_client -scenario restart-fresh
}

scenario() {
    local name=$1 peer role
    case_dir=$out/$name
    mkdir "$case_dir"
    printf '\nRunning %s\n' "$name"
    for peer in "$server" "$client"; do
        docker exec "$peer" rm -f /tmp/wire.pcapng
        start "$peer" capture tshark -i any -f sctp -w /tmp/wire.pcapng
        wait_for "$peer" sh -c 'grep -Eq "Capturing on |Capture started" /tmp/capture.log'
    done
    sleep 0.2
    case $name in
        go-client-openssl-server)
            start "$server" server ./openssl-peer --role server --host "$sip" ;;
        go-full)
            start "$server" server ./go-peer -mode go-server -local-addrs "$sips" -plain-port 3868
            listener 3868 ;;
        *) start "$server" server ./go-peer -mode go-server -addr "$sip" ;;
    esac
    listener 5868
    case $name in
        go-full) go_client -scenario full -local-addrs "$cips" -remote-addrs "$sips" -plain-port 3868 ;;
        go-auth-fail)
            go_client -scenario auth-fail
            wait_for "$server" grep -q '"msg":"handshake_failed".*"reason":"certificate_untrusted"' /tmp/server.log
            if docker exec "$server" grep -q '"msg":"connected"' /tmp/server.log; then return 1; fi ;;
        go-restart) restart ;;
        go-client-openssl-server)
            go_client -scenario openssl-client
            wait_for "$server" test -s /tmp/server.exit
            docker exec "$server" grep -qx 0 /tmp/server.exit ;;
        openssl-client-go-server)
            docker exec "$client" ./openssl-peer --role client --host "$sip" 2>&1 | tee "$case_dir/client.log" ;;
    esac
    if [[ $name != go-client-openssl-server ]]; then
        stop "$server" server TERM
        docker exec "$server" grep -qx 143 /tmp/server.exit
    fi
    docker cp "$server:/tmp/server.log" "$case_dir/server.log"
    if [[ $name == go-restart ]]; then
        [[ $(grep -c '"msg":"connected"' "$case_dir/server.log") == 2 ]]
        [[ $(grep -c '"msg":"security_generation_retired"' "$case_dir/server.log") == 1 ]]
    fi
    # Allow dumpcap to drain the final AF_PACKET ring block before SIGINT.
    sleep 0.2
    for peer in "$server" "$client"; do
        role=${peer##*-}
        stop "$peer" capture INT
        docker exec "$peer" grep -qx 0 /tmp/capture.exit
        docker cp "$peer:/tmp/capture.log" "$case_dir/$role-capture.log"
        docker cp "$peer:/tmp/wire.pcapng" "$case_dir/$role.pcapng"
    done
    for peer in "$server" "$client"; do
        docker exec "$peer" tshark -n -r /tmp/wire.pcapng -T json -x -j frame |
            python3 -B "$here/analyze.py" "$name" - | tee "$case_dir/${peer##*-}-analysis.txt"
    done
    case_dir=
}

for name in go-full go-auth-fail go-restart go-client-openssl-server openssl-client-go-server; do
    scenario "$name"
done
