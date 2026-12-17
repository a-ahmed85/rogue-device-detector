# Architecture and operations

RDD is a single-host application. The CLI owns collection. Waitress hosts a Flask console that reads the same local files. The browser never needs access to packet capture or database files.

```mermaid
flowchart LR
    S[Active scan] --> C[core.run_scan]
    C -->|devices and scan results| DB[(SQLite WAL)]
    C -->|ARP observations| E[DetectionEngine]
    P[Passive capture or pcap] --> M[monitor.parse]
    M --> E
    D[Synthetic demo] --> E
    E --> R[Stateful rules]
    R -->|candidates| E
    E -->|events, sightings and alerts| DB
    Y[YAML trust list] --> E
    B[Operator browser] <-->|HTTP on loopback| W[Waitress and Flask]
    W --> DB
    W --> T[Inventory service]
    CLI[approve and revoke] --> T
    T --> Y
    T --> DB
```

## Observation lifecycle

```mermaid
sequenceDiagram
    participant Input
    participant Engine
    participant Rules
    participant SQLite
    participant Console
    Input->>Engine: Typed ARP, DHCP or DNS event
    opt Passive ARP
        Engine->>SQLite: Check trust revision and update eligible sightings
    end
    Engine->>Rules: Evaluate event with context
    Rules-->>Engine: Candidate alerts and deduplication keys
    loop Each candidate outside cooldown
        Engine->>SQLite: Write alert with evidence
    end
    Engine->>SQLite: Record metadata and raised and suppressed counts
    Console->>SQLite: Read snapshot every two seconds while visible
    Console->>SQLite: Update alert status and append audit action
```

The active path writes scan membership before analysis. Passive ARP updates the inventory at most once per 30 seconds for a stable address unless trust changes. Event history still records each processed event, including observations that rules ignore. Scan counts and packet counts therefore have different meanings. DNS history stores resolver metadata. Alert evidence may include query names and answers.

The engine compares DNS responses by client, port, transaction ID, question name and type. Reordered or repeated records alone do not trigger a conflict. A source MAC change can still trigger review. Delayed responses do not overwrite newer DNS state. Replay skips the persistent cooldown lookup. Use a separate database for replay because historical input can change current inventory.

## Collector lifecycle

The collector table holds a single renewable ownership token per database. A background connection renews the heartbeat every three seconds. A new producer may replace an owner after 15 seconds without a heartbeat. The engine checks ownership inside the event transaction. This measures process liveness, not packet delivery. Malformed packets increment the error counter. Processing failures terminate the collector to avoid silent loss.

The dashboard reads the latest six events, five most recently discovered devices and a trailing minute count independently of the History page. Arrival timestamps represent first observation. Displayed IP addresses reflect current inventory. Synthetic data is generated in-process and marked simulation. Simulation requires a seeded demo database. The Windows live launcher uses independent paths and credentials.

## Operator decisions

The YAML list defines trust. Device rows cache the last observed state. CLI and browser edits acquire the SQLite writer lock, reread YAML, replace the file, and update the device and audit records. Running monitors reload on the next ARP after an audited trust action. Restart after manual edits or gateway configuration changes. A previously learned gateway pin can persist until restart when no replacement is specified.

Acknowledge an alert when investigation starts. Resolve it after verifying the cause, or reopen it for follow-up. These actions preserve evidence and do not change trust or bypass the configured cooldown. An unknown MAC alone does not establish malicious activity. Check ownership, address assignment and private address rotation before enrollment.

## Operations and recovery

- Keep the service on loopback. HTTP Basic uses a single operator password. Use TLS and an authenticated access layer before any remote deployment. Rotate the token by changing the environment and restarting the process. Audit rows record decisions without individual operator identities.
- Keep both data paths on the same local host. Protect the database, WAL, YAML and backups as sensitive network records. The dashboard sync indicator describes API connectivity. Check the latest event timestamp and collector output separately.
- Before upgrades stop writers and the dashboard, then copy the SQLite database with any WAL and SHM companions, configuration and trust file together. Restarting initializes missing tables and alert columns. Restore a matched backup into an empty location with the prior application version for rollback.
- YAML replacement and SQLite commit cannot form a single transaction. After a failed edit, compare the YAML entry, inventory and audit log. Reapply the decision and restart collection. The engine commits passive inventory changes, alerts and event metadata together before notifications. Failed transactions invalidate the engine. Active scan inventory is still committed separately before analysis.
- Review disk growth. Run `python -m rdd prune-events --days 30` to confirm manual removal of older event rows. This retains alerts, actions, scans and device records. Configured retention is opt-in via the retention command. Both cleanup paths exclude direct event matches for devices with open cases.
- Current limits include per-event writes, process-local rule state, full inventory snapshots and a 100-alert console window. Use `python -m rdd alerts --limit 500 --json` for a wider review. Validate capacity and storage requirements with representative synthetic data before deployment.


## Device investigations and evidence

profiles stores labels separately from trust. cases links device MACs to review status. custody records hash-linked actions, analyst notes and declared transfers for each device. The authenticated device endpoint reads a SQLite snapshot. Dashboard polling is independent of the investigation dialog. Device activity counts represent retained event metadata.

An export streams direct MAC matches to a ZIP backed by a spooled temporary file. The snapshot includes the prior custody chain. After closing the read transaction the service appends the ZIP digest under the SQLite writer lock before returning the file. The browser checks that digest before offering the download. Custody checks do not authenticate the shared operator or prove source data has never changed. Anchor hashes separately.

Retention decisions use an immediate transaction for deletion and exclude event MACs attached to open cases. A preview is a separate read snapshot. Alert evidence and notes can outlive event retention.
