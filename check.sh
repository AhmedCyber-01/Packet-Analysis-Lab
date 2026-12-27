#!/usr/bin/env bash
# Reads each capture with tshark and checks that it shows what the README says.
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/captures" || exit 1
command -v tshark >/dev/null || { echo "Missing tool: tshark"; exit 1; }
failed=0

expect() { # description, file, operator, number of packets, display filter
  local n total
  total=$(tshark -r "$2.pcap" 2>/dev/null | wc -l)   # an empty capture proves nothing
  n=$(tshark -r "$2.pcap" "${@:6}" -Y "$5" 2>/dev/null | wc -l)
  if (( total > 0 )) && test "$n" "$3" "$4"; then
    echo "PASS  $1"
  else
    echo "FAIL  $1 ($2: found $n packets)"; failed=1
  fi
}

expect "DNS: name resolves to 10.10.10.1"   01-dns-lookup    -eq 1 'dns.a == 10.10.10.1'
expect "TCP: SYN"                           02-tcp-and-tls12 -eq 1 'tcp.flags.syn == 1 && tcp.flags.ack == 0'
expect "TCP: SYN-ACK"                       02-tcp-and-tls12 -eq 1 'tcp.flags.syn == 1 && tcp.flags.ack == 1'
expect "TLS 1.2: certificate is readable"   02-tcp-and-tls12 -eq 1 'tls.handshake.type == 11'
expect "TLS 1.3: server name is readable"   03-tls13         -eq 1 'tls.handshake.extensions_server_name == "shop.lab.test"'
expect "TLS 1.3: certificate is hidden"     03-tls13         -eq 0 'tls.handshake.type == 11'
expect "TLS 1.3: visible with the keys"     03-tls13         -eq 1 'tls.handshake.type == 11' -o tls.keylog_file:03-tls13.keys
expect "TLS 1.3: HTTP visible with keys"    03-tls13         -ge 1 'http.request' -o tls.keylog_file:03-tls13.keys
expect "NXDOMAIN: DNS says no such name"    04-dns-nxdomain  -ge 1 'dns.flags.rcode == 3'
expect "NXDOMAIN: no TCP at all"            04-dns-nxdomain  -eq 0 'tcp'
expect "Refused: server sends RST"          05-refused       -eq 1 'tcp.flags.reset == 1 && ip.src == 10.10.10.1'
expect "Timeout: SYN is sent again"         06-timeout       -ge 1 'tcp.analysis.retransmission && tcp.flags.syn == 1'
expect "Timeout: server never answers"      06-timeout       -eq 0 'tcp && ip.src == 10.10.10.1'
expect "Expired: client sends the alert"    07-expired-cert  -eq 1 'tls.alert_message.desc == 45 && ip.src == 10.10.10.2'
expect "Version: server sends the alert"    08-tls-version   -eq 1 'tls.alert_message.desc == 70 && ip.src == 10.10.10.1'
exit $failed
