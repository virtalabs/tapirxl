# mDNS hostname taken from a TXT frame's first answer name

**Status:** open; reproducer committed as strict xfail.
**Labels:** bug, parser · **Affects:** `main` (10f5ffc, after #40 made mDNS reachable)
**Related:** #39 / #40, which made the mDNS extractors fire on real captures.

## Summary

When a host sends its service records (PTR, TXT) in one mDNS frame and its A
record in a later frame, TapirXL reports the DNS-SD enumeration name as the
host's hostname:

```
pipeline_1.mdns.hostname = "_services._dns-sd._udp.local"
InventoryRecord.hostname = "_services._dns-sd._udp.local"   # sent to BlueFlow
```

The correct value, `NPI300050.local`, arrives one frame later and is dropped.

## Cause

Two pieces combine:

1. `extractors/mdns.handle_txt()` sets `raw_fields["resp_name"]` to
   `resp_names[0]`, the **first answer's name in the frame**. In a DNS-SD
   announcement that is `_services._dns-sd._udp.local`, not the TXT record's
   owner and not a hostname.
2. `envelope_builder.merge_record_into_envelope()` is first-write-wins for
   `mdns_hostname`, and the `MDNS_TXT` branch writes `resp_name` into it:

   ```python
   if rf.get("resp_name") and not env["mdns_hostname"]:
       env["mdns_hostname"] = rf["resp_name"]
   ```

   The later `MDNS_A` record is then ignored by the same guard.

#40 reordered `pipeline.py` to run `handle_a` before `handle_txt`, which fixes
the case where A and TXT are in the **same** frame. It cannot help when they
are in different frames, because records are merged in timestamp order.

The behaviour predates #40 (`_safe(packet.dns, "resp_name")` was also the
first answer name), but before #40 mDNS never fired on real captures.

## Impact

- `mdns_hostname` is the last fallback in `core/inventory_record._derive_hostname`.
  For mDNS-only hosts (printers, Chromecasts, many embedded devices) it **is**
  the hostname delivered to BlueFlow.
- The wrong value is the first answer name in the host's first TXT frame.
  Hosts whose service frames open with the DNS-SD enumeration PTR (the usual
  DNS-SD announcement layout) all get `_services._dns-sd._udp.local`, so they
  collide on hostname downstream; hosts whose frames open with a service PTR
  get that service type (e.g. `_ipp._tcp.local`) instead, still not a hostname.
- `triage.py` C4 (`DOMAIN_HOSTNAME_MISMATCH`) compares the first label of
  `mdns_hostname` with `llmnr_hostname`. `_services` never matches, so a host
  that also speaks LLMNR gets a spurious C4 and routes to `AMBIGUOUS`.
  (Derived from the code; not covered by the reproducer.)

## Reproduce

```bash
uv run pytest tests/unit/test_mdns_txt_before_a.py -rxX
```

Fixture: `tests/fixtures/mdns_txt_before_a.pcap`, built by
`tests/fixtures/build_mdns_txt_before_a.py`. Frame 1 carries the two PTRs and
the TXT; frame 2 carries `A NPI300050.local`.

## Proposed fix

- **Only an A (or AAAA) record sets `mdns_hostname`.** Drop the `resp_name`
  fallback from the `MDNS_TXT` merge branch. A TXT owner is a service
  instance name (`NPI300050._ipp._tcp.local`), not a hostname.
- If a TXT-only host still needs a name, add a separate field (for example
  the service instance label) rather than overloading `mdns_hostname`.
  Adding a field is non-breaking (N9).
- In `handle_txt`, if `resp_name` is kept in `raw_fields`, take the TXT
  record's own owner (the `dns_resp_name` occurrence paired with the
  `dns_txt` field, as `_a_record_owner` does for A), not `resp_names[0]`.

## Acceptance

- Both tests in `tests/unit/test_mdns_txt_before_a.py` XPASS (strict) and
  their markers are removed in the fix PR.
- `tests/unit/test_mdns_extractor.py` (same-frame case) still passes.
- Golden regressions unchanged: `synthetic_philips_demo.pcap` has no UDP 5353.
