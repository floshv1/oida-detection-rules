# SNMP — community brute-force reconnaissance

Detection content for an **SNMPv1/v2c community brute-force**: a stream of
`get-request` PDUs that differ only by the community string, probing for a
valid one. The rules match this **behaviour**, not a specific tool — any
scanner that walks a community wordlist against sysDescr (OIDA, `onesixtyone`,
`nmap --script snmp-brute`, Metasploit `snmp_login`, a custom script) produces
the same pattern and fires them.

The reference capture was generated with OIDA, the tool studied in this project:

```bash
oida snmp <IP> -V 2c -C <wordlist> --confirm
```

Reference tool version: OIDA 1.0.6, SNMP engine (pysnmp).
Test capture: `oida_snmp_brute.pcapng` (112 packets,
`oida snmp 127.0.0.1 -p 10161 -V 2c -C communities.txt --confirm` against a
local Net-SNMP mock accepting `public`, `private`, `SCADA`, `monitor`).

For the full `oida snmp` command surface, see the protocol capability map in
[`../README.md`](../README.md). This page covers only the community
brute-force fingerprint and its Suricata rules.

## How the brute-force works

A community string is the only credential in SNMPv1/v2c and it is sent in
cleartext in every packet. A brute-force sends a `get-request` for **sysDescr**
(`.1.3.6.1.2.1.1.1.0`) with each candidate community and watches for a response:
no response means the community is wrong, a response means it is valid. This is
the invariant any SNMP community brute-force exhibits, whatever the tool.

### OIDA-specific details (the sample capture)

Two behaviours observed in OIDA's code (`src/oida/protocols/snmp/`) and
confirmed in the capture — useful to read the sample, but **not** required by
the rules:

- **Version auto-detection blocks the brute.** With no `-V`, OIDA probes the
  agent and, if it answers SNMPv3, **refuses** the community brute-force
  (communities do not exist in v3). `-V 2c` forces the v1/v2c path. On the first
  attempt the mock answered v3 and OIDA aborted with
  `SNMPv3 detected but no credentials provided`.
- **`-C <file>` tests the whole list; `--default-creds` stops at the first hit.**
  A wordlist file calls `_test_communities()` (no `break`), so every candidate
  is sent even after a valid one is found. `--default-creds` calls
  `_brute_communities()` which stops at the first valid community.

This attack matters in OT because old SNMP (v1/v2c) is still used on many
switches, PLCs and RTUs, and the community string (its only password) is often
left as the default. If an attacker finds a read community like "public", they
can read everything the device exposes: model, firmware, network interfaces and
more. This helps them map the network and pick their next target. If they find
a write community like "private", it is worse: they can change settings on the
device, which can disturb the real process.

## Observed packet sequence

Measured from `oida_snmp_brute.pcapng`:

| Observation | Value |
| --- | --- |
| Total SNMP packets | 112 |
| `get-request` / `response` | 96 / 16 |
| Failed communities (no response) | 40 candidates, 80 requests |
| Packets per failed candidate | **2** (pysnmp `retries=1`: original + 1 retry) |
| Source port | **new UDP source port per candidate** (44 distinct) |
| Spacing between candidates | **~5 s** (two 2 s timeouts + `--brute-rate` 0.2 s) |
| OID during brute | always sysDescr `.1.3.6.1.2.1.1.1.0` |
| On success | agent responds, then a rapid multi-OID enumeration burst (sysObjectID, sysUpTime, sysContact, sysName, sysLocation, …), each pair < 2 ms |

```mermaid
sequenceDiagram
    autonumber
    participant O as OIDA
    participant A as SNMP agent

    Note over O,A: Brute phase — one new UDP source port per candidate
    O->>A: get-request sysDescr, community="123456"
    O->>A: get-request sysDescr, community="123456"  (retry, ~2.1s)
    Note over O,A: no response → next candidate (~5s later)
    O->>A: get-request sysDescr, community="12345"
    O->>A: get-request sysDescr, community="12345"   (retry)

    Note over O,A: Valid community found
    O->>A: get-request sysDescr, community="SCADA"
    A-->>O: response sysDescr (value)
    Note over O,A: Enumeration burst (same community, < 2 ms apart)
    O->>A: get sysObjectID / sysUpTime / sysContact / sysName / ...
    A-->>O: responses
```

## Rules

Three layers, mirroring the repository's atomic + correlation design.

| SID | Match | Fingerprint value | Priority |
| --- | --- | --- | --- |
| `9999960` | SNMPv2c `get-request` on sysDescr (OID + NULL value) | single recon read | 3 |
| `9999961` | ≥ 5 sysDescr `get-request` from one source in 60 s | repeated gets = brute-force | 2 |
| `9999962` | agent `response` on sysDescr while `snmp_brute` xbit is set | brute-force succeeded | 1 |

### Match anatomy

The rules anchor on the BER of the SNMP PDU, not on the UDP port alone, so they
work regardless of the detection port:

```text
30 28                              SEQUENCE
   02 01 01                        version = 1 (SNMPv2c)          ← offset 2, fixed
   04 06 31 32 33 34 35 36         OCTET STRING community         ← variable length
   a0 1b                           PDU get-request (0xa0)         ← position shifts
      ...
      06 08 2b 06 01 02 01 01 01 00   OID sysDescr .1.3.6.1.2.1.1.1.0  ← invariant
      05 00                        NULL value → this is a REQUEST
```

- The community string has a variable length, so the `get-request` tag `0xa0`
  cannot be anchored at a fixed offset. The rules instead match the **invariant
  sysDescr OID**.
- The trailing `05 00` (NULL) distinguishes a **request** (`9999960`/`9999961`)
  from a **response** (`9999962`), which carries an actual value instead.
- `9999961` sets an `xbits` flag `snmp_brute` on the IP pair; `9999962` fires
  only when that flag is set, so a lone legitimate SNMP response does not alert.

### Correlation note

The brute lasts ~200 s (2 s timeouts), far longer than the 60 s xbit expiry.
`9999962` still fires because `9999961` re-triggers on **every** sysDescr
request past the threshold — including the winning `SCADA`/`public` requests at
~201 s — which refreshes the flag just before the valid response arrives.

## Validation

Run from the repository root:

```bash
rm -rf /tmp/oida-snmp && mkdir -p /tmp/oida-snmp
suricata -r "snmp/community-brute-force/oida_snmp_brute.pcapng" \
  -S "snmp/community-brute-force/oida_snmp_community_brute.rules" \
  -l /tmp/oida-snmp --runmode single -k none
grep -o '\[1:[0-9]*' /tmp/oida-snmp/fast.log | sed 's/\[1://' | sort | uniq -c
```

Result on the reference capture (Suricata 8.0.6):

| SID | Alerts | Notes |
| --- | --- | --- |
| `9999960` | 84 | every sysDescr get (80 brute + 4 at success) |
| `9999961` | 64 | brute-force, from the 5th request on |
| `9999962` | 3 | valid response while `snmp_brute` set |

## Limitations and false positives

- **Scope:** only the v1/v2c community brute-force on sysDescr. `--default-creds`
  (stops at first hit), SNMPv3 brute (`-E`), walks and SET writes are not covered.
- **SNMPv3 agents:** auto-detection aborts the community brute. These rules see
  nothing unless the attacker forces `-V 2c` against a v2c-capable agent.
- **Early valid community:** if the correct community is reached before the
  `count 5` threshold, `9999961` has not fired yet and `9999962` cannot
  correlate the success. To catch a brute that wins early, lower `count`
  (for example to 2 or 3): you accept a little more noise from `9999960`, but
  you flag the brute sooner. The atomic rule `9999960` also still fires on every
  attempt, so even a short brute remains visible in the logs.
- **60 s window:** a gap > 60 s between attempts expires the xbit. The observed
  ~5 s spacing is safe, but a slow `--brute-rate`, long timeouts or a very large
  wordlist can space the attempts out. If the gap between two attempts can exceed
  the window, raise **both** the xbit `expire` and the `detection_filter`
  `seconds` together (for example to 300 s) so the flag is still alive when a
  valid response arrives. Never set them below the real brute's run time.
- **Detection port:** the mock is on UDP/10161; change the rules (and this
  capture) to `161` for production, or keep the BER content match as-is.
- **False positives:** monitoring tools (PRTG, Zabbix, LibreNMS,
  Nagios/Centreon, SolarWinds) also read sysDescr, so `9999960` alone is noisy
  and low-confidence. But a monitor reads sysDescr about once per cycle, with a
  single valid community, and gets a response every time. `9999961` needs 5+
  reads from one source in 60 s, and `9999962` needs the brute-then-response
  chain — conditions a normal monitor does not meet, so rules 2 and 3 have few
  false positives. To remove the remaining noise, allow-list the known
  monitoring server IPs (e.g. a `$SNMP_MONITORS` variable excluded from the
  source), or raise `count` if your monitoring polls sysDescr aggressively.

## References

- OIDA documentation: <https://getoida.dev/protocols/snmp/>
- OIDA source: `src/oida/protocols/snmp/mixins/brute_force.py`,
  `scanner.py`, `proto_args.py`
- SNMP: RFC 1157 (v1), RFC 3416 (v2c PDUs), RFC 3414 (v3 USM)
