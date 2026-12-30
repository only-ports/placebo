#!/bin/bash
# Compare Placebo with VLESS + REALITY over an emulated line of 60 ms, with and without lost packets.
# Needs Docker and a Linux binary of Xray 26.12 or newer for the same architecture: speed.sh path/to/xray
set -e
if [ "$1" = inside ]; then
	apk add -q iproute2-tc iproute2-minimal ethtool
	ip addr add 203.0.113.10/32 dev lo
	ip addr add 203.0.113.11/32 dev lo
	if [ "$LOSS" != none ]; then
		ip link set lo mtu 1500
		ethtool -K lo tso off gso off gro off
		tc qdisc add dev lo root handle 1: prio
		tc qdisc add dev lo parent 1:3 handle 30: netem delay 30ms loss "$LOSS" rate 100mbit limit 1000
		for direction in dport sport; do
			tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip $direction 8443 0xffff flowid 1:3
		done
		tc filter add dev lo parent 1: protocol ip prio 2 u32 match u32 0 0 flowid 1:1
	fi
	exec /bench/speed.test -test.run TestSpeed
fi
xray=${1:?path to a Linux binary of Xray}
here=$(cd "$(dirname "$0")" && pwd)
work=$here/build # Docker on a Mac does not see the usual place for temporary files
mkdir -p "$work"
cp "$xray" "$work/xray"
cd "$here"
export CGO_ENABLED=0 GOOS=linux
go build -trimpath -ldflags "-s -w" -o "$work/placebo" ../cmd/placebo
go test -c -o "$work/speed.test" .
cp speed.sh "$work/"
run() {
	docker run --rm --cap-add NET_ADMIN -e LOSS="$1" -e TUNNEL="$2" -v "$work:/bench:ro" alpine:3.23 \
		sh /bench/speed.sh inside 2>&1 | grep -v PASS
}
for loss in ${LOSSES:-0% 1%}; do
	run "$loss" placebo &
	run "$loss" reality &
done
wait
# Without a line only the processor matters, so one at a time.
run none placebo
run none reality
