# SNMP — OIDA capability map

OIDA's SNMP engine (pysnmp) against UDP/161 (v1/v2c/v3). This page maps the
`oida snmp` command surface; the per-command detection notes live in the
fingerprint subfolders.

Reference version: OIDA 1.0.6.

## Protocol in one minute

SNMP (Simple Network Management Protocol) lets a manager read and write
management variables (OIDs) on an agent — switches, PLCs, RTUs, servers,
printers. It runs on **UDP/161** (queries) and **UDP/162** (traps).

| Version | Authentication | Confidentiality | Notes |
| --- | --- | --- | --- |
| v1 | community string, cleartext | none | legacy, still common in OT |
| v2c | community string, cleartext | none | most widespread |
| v3 | user + auth (MD5/SHA) | optional priv (DES/AES) | USM security model |

In v1/v2c the **community string** is the only credential and it travels in
cleartext in every packet. Two defaults dominate the field: `public`
(read-only) and `private` (read-write). This is what the community brute-force
abuses.

PDU types relevant here: `get-request` (0xA0), `get-next-request` (0xA1),
`response` (0xA2), `set-request` (0xA3), `get-bulk-request` (0xA5). A brute-force
is a stream of `get-request` PDUs that differ only by the community string.

> These rules are for defensive monitoring of authorised assessments. OIDA can
> brute-force credentials and write OID values. Test only against systems you
> own or have written authorisation to assess.

## Contents

| Path | Content |
| --- | --- |
| [`community-brute-force/`](community-brute-force/) | fingerprint for `oida snmp <IP> -V 2c -C <wordlist> --confirm` |
| [`community-brute-force/README.md`](community-brute-force/README.md) | packet sequence, rule table, validation |
| [`community-brute-force/oida_snmp_community_brute.rules`](community-brute-force/oida_snmp_community_brute.rules) | Suricata rules |
| [`community-brute-force/oida_snmp_brute.pcapng`](community-brute-force/oida_snmp_brute.pcapng) | reference capture |

## Command surface

### Connection

| Option | Meaning | Default |
| --- | --- | --- |
| `-p/--port` | UDP port | `161` |
| `--timeout` | per-request timeout (s) | — |
| `-V/--snmp-version` | `auto`, `1`, `2c`, `3` | `auto` (probes v1/v2c/v3) |

`auto` probes the agent and selects the highest supported version. An agent
that answers SNMPv3 makes OIDA **refuse** a v1/v2c community brute-force
(communities do not exist in v3); force `-V 2c` to drive the community path.

### Authentication (`-C`, version-aware)

| Form | Meaning |
| --- | --- |
| `-C public` | v1/v2c community (default `public`) |
| `-C public,private,SCADA` | test a small inline list of communities |
| `-C communities.txt` | community **wordlist file** — active brute-force, needs `--confirm` |
| `-C user:authpass` | SNMPv3 authNoPriv |
| `-C user:authpass:privpass` | SNMPv3 authPriv |

Algorithm overrides match Net-SNMP: `-a MD5|SHA|SHA256|SHA384|SHA512`,
`-x DES|3DES|AES128|AES192|AES256`, plus `-u/-A/-X/-l`.

### Discovery and raw queries

| Option | Capability | Writes |
| --- | --- | --- |
| *(default scan)* | system info, vendor, host enumeration | no |
| `-g/--get OID[,...]` | GET one or more OIDs | no |
| `-w/--walk [OID]` | walk a subtree or `list:<name>` (default MIB-2) | no |
| `-W/--walk-all` | walk all known vendor enterprise subtrees | no |
| `-B/--bulk` | use GETBULK instead of GETNEXT for walks (v2c/v3) | no |
| `-e/--enumerate` | enumerate host tables | no |
| `-m/--mib-dir PATH` | load ASN.1 `.mib` files (repeatable) | no |

### Community brute-force

| Option | Capability | Gate |
| --- | --- | --- |
| `--default-creds` | test ~30 built-in ICS community strings | `--confirm` |
| `-C <file>` | test every community in a wordlist file | `--confirm` |
| `--brute-rate SECS` | delay between attempts | default `0.2` |
| `--confirm` | required before any active/brute/write operation | — |

`--default-creds` stops at the **first** valid community (`break`). A `-C`
wordlist file tests the **whole** list without stopping. Both send a
`get-request` for sysDescr (`.1.3.6.1.2.1.1.1.0`) per candidate.

### Writes (all require `--confirm`)

| Option | Capability |
| --- | --- |
| `--set OID TYPE VALUE` | SET a single OID |
| `--walk-write [OID]` | walk a subtree then idempotent SET on each OID |
| `--test-write` | VACM check + idempotent SET probe for write access |

### SNMPv3 enumeration and brute-force (all require `--confirm`)

| Option | Capability |
| --- | --- |
| `--enum-users` | discover valid v3 usernames (noAuthNoPriv probes) |
| `-E/--enum-v3 [USER\|FILE]` | discover users, then brute auth and priv passphrases |
| `-E USER -A pass` | test a single known credential (no `--confirm`) |

## Fingerprints

| Command | Subfolder | Detection |
| --- | --- | --- |
| `oida snmp <IP> -V 2c -C <wordlist> --confirm` | [`community-brute-force/`](community-brute-force/) | repeated sysDescr `get-request` with changing community strings |

See the subfolder README for the exact packet sequence, retry behaviour, cadence
and SIDs.
