# Week 1 Lab: Finding Rogue VMs on an Isolated Network

**Goal:** build a baseline of authorized VMs, add unauthorized VMs, and confirm that `rdd scan`
flags every one of them.

## 1. Network
Use a **VirtualBox Host-Only network** (default `192.168.56.0/24`, host at `192.168.56.1`).
It has no route to your real LAN or the internet, so all scanning stays inside the lab.

- VirtualBox -> File -> Tools -> Network Manager -> Host-only Networks -> confirm DHCP is enabled.
- On every VM: Settings -> Network -> Adapter 1 -> **Host-only Adapter**.

The detector can run on the Windows host (Npcap + Administrator terminal) or on an Ubuntu VM
attached to the same host-only network (`sudo rdd scan`).

## 2. VMs
| Role | Count | Suggested image |
|---|---|---|
| "Corporate" baseline (authorized) | 3–4 | Ubuntu Server / Alpine |
| Rogue devices (unauthorized) | 10+ | Alpine **linked clones** (~200 MB RAM each) |

Linked clones are cheap, and VirtualBox gives each one a new MAC when you choose
"Generate new MAC addresses" during cloning.

## 3. Procedure
1. Boot only the baseline VMs. Run `rdd init`, then `rdd scan`.
2. Approve each baseline device: `rdd approve <MAC> --name corp-ws-01`.
3. `rdd scan` should now report **All devices authorized**. Take a **snapshot** of each baseline VM.
4. Boot rogue clones a few at a time and run `rdd scan` after each batch.
   Each one should appear as **UNKNOWN** with the note `first seen`.
5. `rdd devices --unknown` should list every rogue clone. `rdd scans` shows the counts going up.
6. Optional: change a baseline VM's MAC (Settings -> Network -> Advanced -> refresh MAC).
   It drops off the allowlist and comes back UNKNOWN, which is how an unmanaged replacement device looks.

## 4. Evidence for the resume and portfolio
- Screenshot of the `rdd scan` table showing 10+ UNKNOWN rows.
- Output of `rdd scans` showing the history.
- `rdd scan --json > evidence/scan.json`

## Troubleshooting
| Symptom | Fix |
|---|---|
| "No devices answered" | Wrong subnet/interface. Run `rdd interfaces`, then pass `-i`. |
| Permission error | Administrator terminal (Windows) / `sudo` (Linux) |
| Npcap/pcap error | Install Npcap with WinPcap-compatible mode, then reboot |
| VM missing | Its adapter isn't on Host-only, or it hasn't picked up a DHCP lease yet |
