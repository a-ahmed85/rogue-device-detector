# Week 2 Lab: Real-Time Spoofing and Rogue Infrastructure Detection

**Goal:** run `rdd monitor` passively on the host-only network and trigger each detector with
ordinary **misconfigurations**: a duplicate IP, a second DHCP server, an unapproved DNS server,
a swapped gateway NIC. These produce the same network signals that attacks do, without using
any attack tooling.

> Isolated host-only network only. Take a snapshot of each VM before every scenario and
> restore it afterward.

## 0. Setup
1. Finish the Week 1 lab: baseline VMs approved, `rdd scan` all green.
2. Pick a VM to act as the **lab gateway**, e.g. `192.168.56.2`. Approve it with its IP so its
   MAC is pinned:
   `rdd approve <gw-mac> --name lab-gateway --ip 192.168.56.2`
3. Edit `config.yaml`:
   ```yaml
   detection:
     gateway_ip: 192.168.56.2
     approved_dhcp_servers: ["192.168.56.100"]   # VirtualBox's built-in DHCP
     approved_dns_servers: ["192.168.56.2"]      # if the gateway VM runs DNS; else leave []
   ```
4. In an Administrator terminal: `python -m rdd monitor`. Leave it running.

## 1. Scenarios
| # | Do this (on a VM) | Expected alert(s) | Severity |
|---|---|---|---|
| 1 | Boot an unapproved clone | `unknown_device` (NEW) | high |
| 2 | Boot 5+ new clones within a minute | `new_device_burst` | high |
| 3 | Give a clone a **static IP already used** by a baseline VM, then ping something | `ip_conflict` | high |
| 4 | Add 3 extra IP aliases to one clone (`sudo ip addr add 192.168.56.31/24 dev eth0`, ...), then ping from each | `mac_multi_ip` | high |
| 5 | Power off the gateway VM, change its NIC MAC (Settings -> Network -> Advanced -> refresh), boot it | `gateway_mac_change` | **critical** |
| 6 | Move an approved VM to a different IP than its allowlist entry | `ip_mismatch` | low |
| 7 | On a clone, install `dnsmasq` with DHCP enabled for the subnet, then renew a client's lease (`sudo dhclient -r && sudo dhclient`) | `rogue_dhcp` | **critical** |
| 8 | Run `dnsmasq` as a DNS server on a clone, point a client at it (`dig @<clone-ip> example.lab`) | `dns_unapproved_resolver` | medium |

**Why these count as real tests:** the detector sees exactly what it would see in an attack.
Scenario 5 looks the same on the wire as an ARP-poisoned gateway (same IP, new MAC). Scenario 7
looks the same as a rogue DHCP server set up to hand out a malicious gateway or DNS server.

`dns_spoof` (two different answers racing for the same query) can't be produced by a simple
misconfiguration. It's covered by the unit tests and the pcap replay in `tests/test_week2.py`.

## 2. Review
```bash
rdd alerts                         # newest first
rdd alerts --min-severity high
rdd alerts --type rogue_dhcp --json
rdd devices --unknown              # passively discovered devices are in here too
```

## 3. Capture and replay (good for demos)
Record the lab traffic in Wireshark on the VirtualBox host-only adapter while running the
scenarios, save it as `evidence/lab.pcap`, then replay it at any time with no VMs running:
```bash
rdd -c demo-config.yaml monitor --pcap evidence/lab.pcap
```
Use a separate config/DB for demos so replays don't mix with live data.

## 4. Evidence
- Screenshot of `rdd monitor` printing alerts as each scenario fires.
- `rdd alerts` table showing every type above.
- The pcap plus the replay output.

## Troubleshooting
| Symptom | Fix |
|---|---|
| Monitor shows 0 events | Wrong adapter: pass `-i "Ethernet 2"` (see `rdd interfaces`). VMs must be on Host-only. |
| Alert fired once, then silent | Expected. Duplicates are suppressed for `alert_cooldown` (300s; unknown devices 1h). |
| `gateway_mac_change` on first run | The gateway's allowlisted MAC is wrong, or `gateway_ip` doesn't match. |
| No DHCP events | DHCP is broadcast; renew a lease on a VM while the monitor is running. |
