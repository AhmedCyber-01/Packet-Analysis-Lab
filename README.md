# Packet Analysis Lab: DNS, TCP and TLS in Wireshark

![Wireshark](https://img.shields.io/badge/Wireshark-packet_analysis-1679A7?logo=wireshark&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-lab_script-4EAA25?logo=gnubash&logoColor=white)
![TLS](https://img.shields.io/badge/TLS-1.2_and_1.3-C0392B)

"The website isn't working" can mean a lot of things. In this lab I look at a healthy HTTPS connection packet by packet, then break it in five ways and find the cause of each one from the packets.

Everything runs on one Linux machine. A script builds a small private network, makes the connections and saves the captures, so nothing here touches a real website.

## The five faults at a glance

| What `curl` says | What the packets show | Cause | Where I'd look next |
|---|---|---|---|
| Could not resolve host | DNS answers `No such name`, then nothing | Wrong name, or missing DNS record | Spelling, DNS records |
| Couldn't connect to server | SYN, then an instant **RST** | The server is up, but nothing listens on that port | Is the service running? Right port? |
| Timeout was reached | The same **SYN** again and again, no reply | Something drops the packets silently | Firewall rules, routing |
| Certificate has expired | TCP is fine, then the **client** sends a TLS alert | Expired certificate | Renew the certificate |
| Alert protocol version | TCP is fine, then the **server** sends a TLS alert | Client and server share no TLS version | TLS settings on both sides |

I read them in order: did DNS answer, did TCP connect, did TLS finish? The first "no" is where the problem is.

## Setup

```mermaid
flowchart LR
    C["Client · 10.10.10.2<br/>curl, dig, tcpdump"] -- "DNS, TCP, TLS" --> S
    subgraph S["Server · 10.10.10.1"]
        D["53 · DNS (dnsmasq)"]
        W["443 · normal site"]
        E["8443 · expired certificate"]
        N["9443 · TLS 1.3 only"]
        F["8080 · dropped by firewall"]
    end
```

The two "machines" are Linux network namespaces, which are separate network stacks on the same computer.

## A healthy connection

Capture: [`02-tcp-and-tls12.pcap`](captures/02-tcp-and-tls12.pcap)

![A full HTTPS connection over TLS 1.2](screenshots/tls12.png)

| Packets | What happens |
|---|---|
| 1-2 | **DNS.** The client asks for `shop.lab.test` and gets `10.10.10.1` |
| 3-5 | **TCP handshake.** SYN, SYN-ACK, ACK |
| 6 | **Client Hello.** The site name (SNI) is readable by anyone on the path |
| 8 | **Server Hello and Certificate.** In TLS 1.2 the certificate is readable too |
| 10-11 | Both sides finish the key exchange and switch to encryption |
| 12-13 | **Application Data.** The web request and reply, encrypted |
| 15-20 | Both sides close the connection |

## TLS 1.2 vs TLS 1.3

Capture: [`03-tls13.pcap`](captures/03-tls13.pcap)

With TLS 1.3 the site name is still readable in packet 6, but the certificate is gone. Packet 8 only says `Application Data`, because the server starts encrypting right after its Hello:

![TLS 1.3 without the keys](screenshots/tls13-no-keys.png)

I also had `curl` save its session keys. With that file loaded, Wireshark opens the same capture up. Packet 8 now shows the certificate, and packet 13 is a plain `GET / HTTP/1.1`:

![TLS 1.3 with the keys](screenshots/tls13-with-keys.png)

The key file is [`03-tls13.keys`](captures/03-tls13.keys), loaded under **Preferences > Protocols > TLS > (Pre)-Master-Secret log filename**. I only publish it because it unlocks this one lab connection. On real traffic, that file is as sensitive as the data itself.

## Breaking it

### Refused or timed out?

Both look like "can't connect" to a user, but they point to different problems.

**Refused:** the server answers the SYN with a RST in under a millisecond. The machine is reachable, but nothing is listening on port 81.

![Connection refused](screenshots/refused.png)

**Timed out:** the client sends the same SYN five times, about a second apart, and never hears back. A firewall rule is dropping it.

![Connection timed out](screenshots/timeout.png)

### Expired certificate

DNS and TCP both work. The client reads the certificate in packet 8, then sends `Certificate Expired` in packet 10 and hangs up. Opening packet 8 shows why: it was valid from 1 January 2023 to 1 January 2024.

![Expired certificate](screenshots/expired-cert.png)

### TLS version mismatch

Here the alert comes from the other side. The client offers TLS 1.2 at most, the server on port 9443 accepts only TLS 1.3, and the **server** replies `Protocol Version`. Who sent the alert shows which side to ask about it. Capture: [`08-tls-version.pcap`](captures/08-tls-version.pcap)

### Name that doesn't exist

I asked for `shpo.lab.test` instead of `shop.lab.test`. The capture is two packets long: the question, and `No such name`. There is no TCP at all, so the web server was never involved. Capture: [`04-dns-nxdomain.pcap`](captures/04-dns-nxdomain.pcap)

## Filters I use

| Filter | Finds |
|---|---|
| `dns.flags.rcode != 0` | DNS lookups that failed |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Every connection attempt |
| `tcp.flags.reset == 1` | Refused or cut connections |
| `tcp.analysis.retransmission` | Packets sent again because nobody answered |
| `tls.handshake.extensions_server_name` | Which sites were requested |
| `tls.handshake.type == 11` | Certificates |
| `tls.alert_message` | TLS errors |

## How I run it

It needs Linux and root, because it creates network namespaces. On Kali or Ubuntu:

```bash
sudo apt install wireshark tshark tcpdump dnsmasq-base openssl curl dnsutils iproute2 iptables
sudo ./lab.sh
./check.sh
```

`lab.sh` takes about 15 seconds, replaces the files in `captures/` and removes its network when it finishes. `check.sh` reads the captures with `tshark` and runs 15 checks on what this page says. Ports, times and sometimes packet numbers change on each run.

## Limits

- The network is perfect: no delay, no packet loss, one hop. Real captures are much noisier.
- The server is OpenSSL's test server, not a real web server or load balancer.
- It covers IPv4 and TCP only, so no HTTP/3 or QUIC.
