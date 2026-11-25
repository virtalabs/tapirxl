"""Build tests/fixtures/mdns_txt_before_a.pcap: an mDNS service announcement, then the A record.

Two frames from one printer to 224.0.0.251:5353:

  1. PTR _services._dns-sd._udp.local, PTR _ipp._tcp.local, TXT  (no A record)
  2. A NPI300050.local -> 192.168.1.50

Responders often split service records and address records across packets.
The device hostname is the A record's owner (NPI300050.local); the TXT frame
carries only service names. All identities are synthetic.

    uv run python tests/fixtures/build_mdns_txt_before_a.py   # rewrites the pcap
"""

from __future__ import annotations

from pathlib import Path

PCAP = Path(__file__).with_name("mdns_txt_before_a.pcap")
BASE_TS = 1793293454.0  # 2026-10-29T17:04:14Z, fixed so the pcap is byte-stable
MAC = "9c:b6:d0:33:00:50"
IP_ADDR = "192.168.1.50"


def build() -> None:
    from scapy.all import DNS, DNSRR, IP, UDP, Ether, wrpcap

    def frame(ts: float, *answers):
        pkt = (
            Ether(src=MAC, dst="01:00:5e:00:00:fb")
            / IP(src=IP_ADDR, dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / DNS(qr=1, aa=1, an=list(answers))
        )
        pkt.time = ts
        return pkt

    services = frame(
        BASE_TS,
        DNSRR(rrname="_services._dns-sd._udp.local", type="PTR", rdata="_ipp._tcp.local"),
        DNSRR(rrname="_ipp._tcp.local", type="PTR", rdata="NPI300050._ipp._tcp.local"),
        DNSRR(
            rrname="NPI300050._ipp._tcp.local",
            type="TXT",
            rdata=[b"txtvers=1", b"ty=HP LaserJet M507"],
        ),
    )
    address = frame(BASE_TS + 1, DNSRR(rrname="NPI300050.local", type="A", rdata=IP_ADDR))
    wrpcap(str(PCAP), [services, address])


if __name__ == "__main__":
    build()
