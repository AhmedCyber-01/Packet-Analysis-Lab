#!/usr/bin/env bash
# Builds a tiny two-machine network, makes 3 healthy and 5 broken connections,
# and saves the packets from each one in captures/.
# Run with: sudo ./lab.sh
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "This needs root: sudo ./lab.sh"; exit 1; }
for tool in ip iptables tcpdump dnsmasq openssl curl dig; do
  command -v "$tool" >/dev/null || { echo "Missing tool: $tool"; exit 1; }
done

cd "$(dirname "$(readlink -f "$0")")"
OUT=$PWD/captures
TMP=$(mktemp -d)
CLIENT=pal-client SERVER=pal-server
CLIENT_IP=10.10.10.2 SERVER_IP=10.10.10.1
PIDS=()
mkdir -p "$OUT"

if ip netns list | grep -qE "^($CLIENT|$SERVER)( |$)" || [[ -e /etc/netns/$CLIENT ]]; then
  echo "Leftovers from an earlier run. Remove them with:"
  echo "  sudo ip netns del $CLIENT; sudo ip netns del $SERVER; sudo rm -r /etc/netns/$CLIENT"
  rm -rf "$TMP"
  exit 1
fi

cleanup() {
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  ip netns del "$CLIENT" 2>/dev/null || true
  ip netns del "$SERVER" 2>/dev/null || true
  rm -rf "/etc/netns/$CLIENT" "$TMP"
}
trap cleanup EXIT

in_server() { ip netns exec "$SERVER" "$@"; }
in_client() { ip netns exec "$CLIENT" "$@"; }

# --- network: client <-> server, cut off from the real network -------------
ip netns add "$CLIENT"
ip netns add "$SERVER"
ip link add eth0 netns "$CLIENT" type veth peer name eth0 netns "$SERVER"
in_client ip addr add "$CLIENT_IP/24" dev eth0
in_server ip addr add "$SERVER_IP/24" dev eth0
for ns in "$CLIENT" "$SERVER"; do
  ip -n "$ns" link set lo up
  ip -n "$ns" link set eth0 up
done
mkdir -p "/etc/netns/$CLIENT"
echo "nameserver $SERVER_IP" > "/etc/netns/$CLIENT/resolv.conf"

# --- certificates: one valid, one that expired in 2024 ---------------------
(
  cd "$TMP"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 \
    -subj "/CN=Packet Lab CA"
  touch index.txt
  printf '%s\n' '[ca]' 'default_ca=lab' '[lab]' 'database=index.txt' \
    'new_certs_dir=.' 'default_md=sha256' 'policy=any' 'rand_serial=yes' \
    'copy_extensions=copy' '[any]' 'commonName=supplied' > ca.cnf
  issue() { # name, start, end
    openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" \
      -subj "/CN=$1.lab.test" -addext "subjectAltName=DNS:$1.lab.test"
    openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key \
      -in "$1.csr" -out "$1.pem" -startdate "$2" -enddate "$3" -notext
  }
  issue shop "$(date -u -d yesterday +%Y%m%d%H%M%SZ)" "$(date -u -d '+30 days' +%Y%m%d%H%M%SZ)"
  issue expired 20230101000000Z 20240101000000Z
) >"$TMP/openssl.log" 2>&1 || { cat "$TMP/openssl.log"; exit 1; }

# --- servers ----------------------------------------------------------------
in_server dnsmasq --keep-in-foreground --conf-file=/dev/null --no-resolv --no-hosts \
  --listen-address="$SERVER_IP" --bind-interfaces --user=root --pid-file= \
  --local=/lab.test/ --host-record="shop.lab.test,$SERVER_IP" \
  --host-record="expired.lab.test,$SERVER_IP" >"$TMP/dns.log" 2>&1 & PIDS+=($!)
web() { # port, certificate name, extra options
  in_server openssl s_server -accept "$SERVER_IP:$1" -cert "$TMP/$2.pem" \
    -key "$TMP/$2.key" -www "${@:3}" >"$TMP/web-$1.log" 2>&1 & PIDS+=($!)
}
web 443 shop              # normal site
web 8443 expired          # expired certificate
web 9443 shop -tls1_3     # refuses anything older than TLS 1.3
in_server iptables -A INPUT -p tcp --dport 8080 -j DROP   # silent firewall
sleep 1

# --- captures ---------------------------------------------------------------
capture() { # file name, command...
  local file=$1 pid; shift
  echo; echo "== $file"
  in_client tcpdump -i eth0 --immediate-mode -U -w "$TMP/$file.pcap" 'port not 5353 and not icmp6' \
    2>"$TMP/tcpdump.log" & pid=$!
  until grep -q 'listening on' "$TMP/tcpdump.log" 2>/dev/null; do sleep 0.1; done
  "$@" || true     # the broken cases are meant to fail
  sleep 0.5
  kill "$pid"; wait "$pid" 2>/dev/null || true
  rm -f "$TMP/tcpdump.log"
  cp "$TMP/$file.pcap" "$OUT/"
}
get() { # curl from the client, without any proxy or personal settings
  in_client env -u SSLKEYLOGFILE ${KEYLOG:+SSLKEYLOGFILE="$KEYLOG"} \
    curl -q --noproxy '*' -4 -sS --cacert "$TMP/ca.pem" -o /dev/null \
    -w 'HTTP %{http_code}\n' "$@"
}

capture 01-dns-lookup       in_client dig +noall +answer shop.lab.test A
capture 02-tcp-and-tls12    get --tlsv1.2 --tls-max 1.2 https://shop.lab.test/
rm -f "$OUT/03-tls13.keys"
KEYLOG=$OUT/03-tls13.keys
capture 03-tls13            get --tlsv1.3 https://shop.lab.test/
KEYLOG=
capture 04-dns-nxdomain     get https://shpo.lab.test/
capture 05-refused          get https://shop.lab.test:81/
capture 06-timeout          get --connect-timeout 5 http://shop.lab.test:8080/
capture 07-expired-cert     get --tls-max 1.2 https://expired.lab.test:8443/
capture 08-tls-version      get --tls-max 1.2 https://shop.lab.test:9443/

# give the files back to whoever ran sudo
[[ -z ${SUDO_UID:-} ]] || chown -R "$SUDO_UID:" "$OUT"
echo; echo "Done. Now run ./check.sh, or open captures/ in Wireshark."
