# Rogue Device Detector roadmap

## Review and baseline · 2026-12-17
The Click CLI orchestrates two paths. core.run_scan persists enriched results before CLI analysis. monitor.parse converts packets into events for the same engine. Rules are isolated from Scapy. Keep those boundaries and the YAML format.
- cli.py duplicates trust mutations across YAML and SQLite. allowlist.save truncates in place and monitor holds a stale snapshot. Centralize writes and refresh running readers.
- store.py keeps scan results but passive sightings overwrite device state. Add indexed event metadata and retention. Avoid copying DNS payloads.
- engine.py drops suppressed matches. Alerts have no operator workflow. Preserve rule keys, expose suppression and track disposition separately.
- rules.py DNS cache can exceed MAX_TRACKED and compares negative time deltas. Bound it and test delayed events.
- README promises a dashboard. Packaging has no web assets, deployment or CI. The initial folder had no Git metadata. Docker was unavailable locally.

## Ordered milestones
- [x] P0 Baseline python -m pytest -q (29 passed)
- [x] P1 Shared audited inventory and monitor refresh
- [x] P1 History, analytics, retention, alert triage and noise controls
- [x] P2 Authenticated live dashboard with synthetic integration tests
- [x] P3 Compose and CI definitions, installation guide and architecture diagrams

Inventory suite passed 30 tests. History suite passed 32 tests. Dashboard API passed 33 tests. Fixed demo clock import and passed two isolated Chrome/demo tests. Use only synthetic traffic.

## Final local verification
- Python 3.11 on Windows with RDD_BROWSER=chrome, python -m pytest -q passed 37 tests. Chrome exercised triage, enrollment, pagination and mobile width. No live capture or scanning.
- node --check rdd/static/app.js passed. Built an isolated wheel, checked its assets and installed it into a temporary directory. Started Waitress on loopback and verified authenticated demo state.
- README.md covers native and Compose demos. ARCHITECTURE.md covers state, trust decisions, diagrams, backup and limitations.

## Streaming milestone
- [x] Producer health and passive event ingestion
- [x] Isolated synthetic activity and operator controls
- [x] Arrival feed, browser tests and launch verification

41 tests passed with Chrome and a synthetic passive callback. Added transaction rollback checks.\n\n## Console refinement
- [x] Interruptible controls, local time, inventory filter, alert guidance and responsive layout

## Device investigations
- [x] P0 Identity, evidence timeline and hashed exports
- [x] P1 Cases, notes, priority, activity and PDF
- [x] P2 Retention holds, custody records and documentation

## Resume here
- [ ] Run the Compose job on a Docker host. Docker is absent locally. Verify startup, demo seed and volume persistence across recreation.
- [ ] Verify the GitHub Actions matrix after publication. This workspace has no Git metadata. Local YAML parsing does not establish a passing hosted build.
- [ ] Before broader deployment, test recovery from interrupted YAML and SQLite writes, scope operator identities and transport protection, and evaluate event retention and write volume with representative synthetic data. No throughput or false-positive rate was measured.

## Streaming verification
- 42 passed with RDD_BROWSER=chrome, including passive callback using injected Scapy packets and event transaction rollback.
- Restarted the existing 8080 demo with simulation. Chrome verified moving feed and pause/resume. SQLite quick_check returned ok. Confirmed ARP, DHCP and DNS simulation rows plus unknown_device, rogue_dhcp, ip_conflict and dns_spoof.
- Both launchers passed PowerShell syntax checks. Npcap service was running. No actual adapter capture was performed. Validate Start-Live.ps1 in an authorized lab with an explicit adapter. Docker and hosted CI remain pending.
Console verification: 42 tests passed including local UTC conversion, one-field inventory queries, expanded alert guidance and worker acknowledgement. Restarted the demo on port 8080 and verified both control transitions in Chrome.
2026-12-17: Authorized passive Wi-Fi capture verified on port 8081. Real ARP and DNS events reached SQLite, authenticated API and Chrome. Inventory included a non-host MAC. SQLite quick_check passed. Live DHCP and sustained performance remain unverified.

## Investigation delivery
- 46 tests passed on Windows with RDD_BROWSER=chrome. Includes UI case workflow and download, PDF parsing, manifest and archive verification, transfer logging, custody tamper detection, isolated case IDs, retention preview/apply and open-case holds.
- Wheel build and asset listing verified. Updated README, ARCHITECTURE and CI. Checked the investigation overview and timeline in Chrome on both running dashboards. Demo remained paused and the live collector continued. All case edits and export tests used synthetic records.
- Retention defaults to disabled. No real evidence deleted or exported. Future work includes individual operator authentication, externally anchored receipts, large-volume export validation, Docker and hosted CI checks.
