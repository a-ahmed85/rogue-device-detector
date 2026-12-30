# Rogue Device Detector reference

[Windows quick start](README.md)

### Manual demo on any supported platform

Set a random ASCII password of at least 20 characters in RDD_TOKEN. Keep it out of source control and shell transcripts.

```powershell
$env:RDD_TOKEN = python -c "import secrets; print(secrets.token_hex(24))"
$env:RDD_TOKEN
python -m rdd -c data/demo/config.yaml demo
python -m rdd -c data/demo/config.yaml dashboard --simulate
```

On POSIX shells set the variable with `export RDD_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(24))')"` and use the same Python commands. Run `demo` only on an empty database with an empty trust list and the default demo subnet. A missing config uses defaults relative to its parent directory. Use `--simulate --start-paused` to wait for Resume before generating events. Omit `--simulate` for a static snapshot. Native and launcher passwords are configured separately.

## Reviewing alerts

Open **Alerts → IP context & review**. Severity is the rule's review priority. Consider the affected service, actual disruption and scope before escalating. Preserve the timestamps, relevant logs and observations before changing settings. See [NIST SP 800-61r3](https://doi.org/10.6028/NIST.SP.800-61r3).

For DNS, compare both replies with the client's configured resolvers, VPN settings and resolver logs at that time. The resolver list reflects the dashboard configuration at startup. A routed frame may show a gateway MAC. Different resolvers can receive legitimate [CDN answers](https://developers.google.com/speed/public-dns/faq). Check the original query and source where logs permit, as described in [RFC 5452](https://www.rfc-editor.org/rfc/rfc5452#section-9.1). RDD sees responses and cannot determine which answer the client accepted. Escalate unexpected responders or corroborated redirection to the network owner.

The IP panel groups retained source events within five minutes before and after the alert. DNS alerts use the client IP for this lookup. DNS event rows record the responder, so a client lookup can be empty. Compare MACs with [DHCP lease records](https://learn.microsoft.com/en-us/windows-server/troubleshoot/dynamic-host-configuration-protocol-basics) at the time. A recent alert may still be accumulating observations. Reopen the panel to refresh.

### Recording findings

- **Confirmed issue** means independent evidence supports a problem requiring action, such as an unauthorized device or configuration error.
- **False positive** means you verified a benign explanation. Document the evidence.
- **Uncertain** means evidence is incomplete. Keep the issue under review.

The dashboard divides false positives by confirmed issues plus false positives for the same signal and severity in this database. It counts the latest review per alert across all available history. Edits remain in Audit. Closing or acknowledging alone contributes nothing. Keep replay data separate from live monitoring.

The 20-decision threshold is a display choice. For example, 5 false positives among 20 decided alerts gives 25% with an approximate [95% Wilson interval](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm) of 11.2% to 46.9%. Repeated alerts, selective review and configuration changes can bias this estimate. It describes reviewed alerts only. RDD lacks the verified benign traffic denominator needed for a network-wide false-positive rate.

## Investigate a device

1. **Check the source.** Verify the mode, collector status and last event time. The visible dashboard refreshes two seconds after a successful response. Failed requests increase the delay up to 32 seconds. Returning to the tab triggers an immediate refresh. The sync time describes the API connection. A heartbeat older than 15 seconds is stale.
2. **Find a device.** Inventory accepts any one IP, MAC, hostname, vendor, trust state, label or category. Select **Investigate** on an observed device. A preapproved device needs a recorded sighting first.
3. **Review identity.** Overview shows the observed address, vendor hint, hostname, expected IP, trust, first and last sightings, and 24 hourly activity buckets. Compare with owner records or the router’s device list. Private MAC addresses, shared interfaces and stale DNS can make associations uncertain.
4. **Label without granting access.** Save a label and optional category such as “Living room display” and “TV”. Labels describe the analyst’s interpretation. Enroll, Edit and Revoke separately change the trusted YAML list. A label takes display precedence over a trust name.
5. **Read the timeline.** Device records are newest first, 50 per page. Review observations, scan membership, alerts, trust changes, alert dispositions and investigation actions. Browser times use the timezone in the header. SQLite timestamps are UTC. Use Refresh for a new snapshot. Save drafts before navigating or refreshing.
6. **Document the case.** Under Cases, open a titled case, add notes, and close or reopen with a reason. The main Cases tab lists cases across devices. Multiple cases can reference one MAC. Notes are append-only through the application. Avoid unnecessary personal data.
7. **Preserve evidence.** Select Export evidence. The browser checks the ZIP digest against the response header before initiating download. Under Custody, copy the ZIP digest and latest record digest to a separate trusted location. Record actual handoffs with recipient, purpose and method. A handoff entry documents a declaration and does not send files.

### How review priority works

The highest unresolved direct alert determines the priority, with a floor of medium outside the trust list and low for trusted devices. Acknowledgment keeps an alert unresolved. Resolution removes it from the calculation. The explanation lists unresolved counts and trust status. This is a triage rule, not an estimated probability of compromise. A MAC identifies the observed interface and may change or be reused.

| Signal | Interpretation |
|---|---|
| Unknown device | First unapproved sighting is high, repeat notifications are medium |
| New-device burst | Several previously unseen identities inside a configured time window |
| ARP and IP | Gateway change, competing claims, header mismatch, multiple addresses or unexpected IP |
| DHCP | Unexpected server or multiple servers when no approved list is set |
| DNS | Conflicting responses or an unapproved resolver if policy is configured |

Expand the reason and mitigation under Alerts. Check legitimate changes before acting. Acknowledging or resolving an alert preserves evidence and does not alter trust. Alerts shows 100 rows per page, with unresolved alerts first. Select Open, Acknowledged or Resolved to filter the entire queue before paging. Text search applies to the current page. If another browser changes an alert before your update reaches the server, review the refreshed status before retrying. Audit shows 25 recent operational actions. History shows 50 records per page. Inventory searches the full registry.

## Evidence and integrity

Each ZIP covers a device across all its cases. It contains retained records keyed directly by the selected MAC, including alert source MAC and linked decisions. It excludes associations inferred solely from reused IP addresses or mentions in other devices’ alert details. It cannot recover deleted history, raw frames or a complete DNS query log.

| File | Contents |
|---|---|
| evidence.json | Profile, trust snapshot, priority, cases, custody history, observations, direct alerts, scans and decisions |
| timeline.csv | Oldest-first UTC timeline. Spreadsheet-sensitive strings may have a leading apostrophe. Use JSON for original text. |
| report.pdf | Summary, review reasons, cases, notes and up to 20 latest entries. Unsupported characters may display as question marks. |
| manifest.sha256 | SHA-256 digests of the other three files |

Verify a downloaded copy against the ZIP hash saved from Custody. Use an empty directory for extraction after the archive hash matches. Example in PowerShell:

```powershell
$zip = Read-Host "Path to downloaded ZIP"
$expected = Read-Host "Previously recorded ZIP SHA-256"
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) { throw "ZIP mismatch" }
$out = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
Expand-Archive -LiteralPath $zip -DestinationPath $out
Get-Content (Join-Path $out manifest.sha256) | ForEach-Object {
    $hash, $name = $_ -split '  ', 2
    if ((Get-FileHash -LiteralPath (Join-Path $out $name) -Algorithm SHA256).Hash -ne $hash) {
        throw "Mismatch in $name"
    }
}
```

The export receipt is appended after the snapshot, so it appears in subsequent packages. It proves generation was logged, not receipt. The SHA-256 chain links device investigation entries in insertion order. A failed link check blocks new exports and edits for that device. Preserve the database and compare with independent records. This local chain cannot detect every deletion, a rewritten chain or tampering with all source tables. There is no external timestamp, signature or individually authenticated chain of custody. Protect evidence separately and follow the applicable evidence-handling procedure.

## Configuration, storage and retention

Use `python -m rdd -c PATH COMMAND` or RDD_CONFIG. The default is config.yaml. Database and allowlist paths resolve relative to the configuration. The checked-in configuration is an example lab profile. The local trust list is ignored by Git. Run `python -m rdd init` to initialize it or copy `allowlist.example.yaml` to `allowlist.yaml` if the file is absent. Its DHCP setting is specific to that lab.

| Setting | Purpose |
|---|---|
| network.subnet, network.interface | IPv4 inventory scope and adapter |
| paths.database, paths.allowlist | SQLite WAL database and YAML trust list |
| detection.gateway_ip | Gateway monitoring. A matching trusted expected IP can pin the MAC |
| detection.approved_dhcp_servers, approved_dns_servers | Confirmed DHCP IPs or MACs and DNS server IPs |
| detection.alert_cooldown | General suppression interval. Unknown devices use an hourly override |
| detection.ip_conflict_window, mac_multi_ip_threshold, mac_multi_ip_window | Address anomaly thresholds |
| detection.new_device_burst_count, new_device_burst_window, dns_conflict_window | Burst and response windows |
| retention_days | Integer 0–36500. Zero disables the configured retention command |

To keep 30 days of event metadata, set top-level `retention_days: 30` in the selected configuration. Replace the example path below with the exact config printed by your launcher.

```powershell
$cfg = "data/demo/config.yaml"
python -m rdd -c $cfg retention
# Only after reviewing the count and making a backup
python -m rdd -c $cfg retention --apply
```

The first command previews eligible rows. There is no background deletion job. Both the policy command and the separate confirmed `prune-events --days 30` skip event rows directly matching a MAC with any open case. Closing the last case makes older records eligible again. Reopening cannot recover deleted data. Holds do not cover indirect references, exports, backups or administrator changes outside RDD. Alerts, inventory, scans, labels, cases, notes, actions and custody records persist. Deleted SQLite rows do not guarantee immediate disk reclamation or secure erasure.

Before upgrading, stop writers and dashboards and back up the database with any WAL and SHM companions, YAML files and configuration together. Restore a matched copy in an isolated directory and verify the dashboard before switching over. Protect backups, reports, browser downloads and local files. Keep credentials separate. The single operator account uses Basic authentication over loopback HTTP. Do not expose this service directly to other machines.

## CLI reference

Run `python -m rdd COMMAND --help` for flags. Keep replay in a separate database because historical observations may change current inventory.

| Command | Function |
|---|---|
| init, interfaces | Initialize storage or show local adapters |
| scan, scans | Authorized active IPv4 discovery and scan history |
| monitor | Passive collection, or offline replay using --pcap FILE |
| devices, approve, revoke | Inspect inventory and change trust |
| alerts | Filter by type or minimum severity, optionally output JSON |
| demo, dashboard | Seed an empty installation and serve the local UI |
| retention, prune-events | Policy preview or enforcement and manual cleanup |

## Docker Compose

Set RDD_TOKEN in the shell first. Free port 8080 or change its host mapping before starting this separate installation.

```powershell
docker compose -p rdd-demo up --build --wait
docker compose -p rdd-demo exec dashboard rdd demo
# After reviewing the demo
docker compose -p rdd-demo down
```

Seed only once. The named volume persists at /state. The image uses deploy.yaml, UID 10001, a read-only root and dropped capabilities. The default container hosts the dashboard without a packet collector and does not automatically share host CLI data.

## Tests and troubleshooting

```powershell
python -m pytest -q
# Optional Chrome workflow with Chrome installed
python -m pip install playwright
$env:RDD_BROWSER = "chrome"
python -m pytest -q
```

Tests use temporary files, synthetic events, generated packets and offline replay. The browser test covers filtering, labels, notes, archive download and handoff. The [CI workflow](.github/workflows/tests.yml) defines Linux Python 3.10, 3.12 and 3.13 runs, a Chrome workflow and a Compose smoke test. See PLAN.md for actual verification status.

- **No page** — Check the port, process and terminal errors. Confirm the selected config. An HTTP 401 before sign-in is expected.
- **No Investigate button** — Restart the dashboard after upgrading, hard-refresh the browser and select a device with recorded sightings.
- **Idle or stale** — Confirm a collector is running against the same database. Check adapter selection, Npcap permissions, disk space and the collector log. After an abrupt stop allow the 15-second lease to expire.
- **No observations** — Passive visibility is limited. Test the isolated demo to distinguish a UI issue from a quiet interface.
- **Export fails** — Check custody validation, free temporary disk space and dependencies. Use localhost or 127.0.0.1 for browser cryptography. Large exports require browser memory proportional to ZIP size.
- **Trust mismatch** — YAML replacement and SQLite changes are separate operations. Compare the trust file, inventory and audit history before reapplying a verified decision.

## Code map

| Area | Files |
|---|---|
| CLI and settings | rdd/cli.py, rdd/config.py |
| Collection and parsing | rdd/scanner/, rdd/monitor/, rdd/events.py, rdd/core.py |
| Rule processing | rdd/detectors/ |
| Inventory and trust | rdd/inventory/ |
| Persistence and investigations | rdd/db/store.py, history.py, investigation.py |
| API and reports | rdd/web.py, rdd/investigate_api.py, rdd/evidence.py |
| Dashboard | rdd/templates/, rdd/static/ |
| Regression tests | tests/ |
