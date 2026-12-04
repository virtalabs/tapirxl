"""Reproducer for docs/issues/mdns-hostname-from-txt-resp-name.md.

A TXT-only mDNS frame that arrives before the A record must not decide the
host's mdns_hostname: the first answer's name in that frame is a DNS-SD
service name, not a hostname.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tapirxl.cli import app

PCAP = Path(__file__).resolve().parents[1] / "fixtures" / "mdns_txt_before_a.pcap"
PRINTER_MAC = "9c:b6:d0:33:00:50"


def _parse(*args: str) -> list[dict]:
    result = CliRunner().invoke(app, ["parse", str(PCAP), *args])
    assert result.exit_code == 0, result.output
    return [json.loads(line) for line in result.output.splitlines() if line.startswith("{")]


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="TXT resp_name wins first-write; see docs/issues"
)
def test_envelope_mdns_hostname_is_the_a_record_owner() -> None:
    env = next(e for e in _parse() if e["host_id"] == PRINTER_MAC)
    assert env["pipeline_1"]["mdns"]["hostname"] == "NPI300050.local"


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="TXT resp_name wins first-write; see docs/issues"
)
def test_inventory_hostname_is_the_a_record_owner() -> None:
    rec = next(r for r in _parse("--json") if r["mac_address"].lower() == PRINTER_MAC)
    assert rec["hostname"] == "NPI300050.local"
