# Rogue Device Detector

Monitor devices on a local IPv4 network, review alerts and export device history.

| Mode | Open in your browser | Data source |
| --- | --- | --- |
| **Live** | [localhost:8081](http://127.0.0.1:8081/) | Traffic visible to your selected adapter |
| **Demo** | [localhost:8080](http://127.0.0.1:8080/) | Simulated devices and events |

The launcher selects the mode before sign-in. Each mode has its own password and database.

## Start live monitoring on Windows

Use a network you own or have permission to monitor. Run all commands in PowerShell from the project folder. New install? [Set up Python and Npcap first](#first-time-setup).

### 1. Find your adapter

```powershell
Get-NetAdapter | Where-Object Status -eq Up | Select-Object Name
```

Replace "Wi-Fi" in both commands below with the exact name of your connected adapter.

### 2. Start the dashboard in terminal 1

```powershell
powershell -NoProfile -File .\Start-Live.ps1 -Role Dashboard -Adapter "Wi-Fi"
```

Open **[http://127.0.0.1:8081/](http://127.0.0.1:8081/)**. Sign in as **operator** with the password printed in terminal 1.

### 3. Start collection in terminal 2

```powershell
powershell -NoProfile -File .\Start-Live.ps1 -Role Monitor -Adapter "Wi-Fi"
```

Keep both terminals open. Check that they print the same network and config path. The dashboard alone only shows stored data. Press **Ctrl+C** in each terminal to stop.

The monitor listens for ARP, DHCP and DNS traffic. Devices appear as the adapter observes local ARP activity. Idle devices and traffic between other clients may be invisible.

## Review an alert

In **Alerts**, select **IP context & review**. Check the evidence and record a finding with a reason. Findings appear in Audit and leave device trust and alert status unchanged.

After 20 decided reviews for the same signal and severity, the dashboard shows the percentage marked false positive. [How to interpret the numbers and investigate DNS conflicts](REFERENCE.md#reviewing-alerts).

## Start the offline demo

```powershell
powershell -NoProfile -File .\Start-Demo.ps1
```

Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/) and sign in as **operator** with the printed demo password. The simulator runs in the same terminal.

## First-time setup

Install Python 3.10 or newer. Live monitoring also requires [Npcap](https://npcap.com/).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m rdd --help
```

If you use this virtual environment, run `.\.venv\Scripts\Activate.ps1` in each new terminal before launching either mode.

## Troubleshooting

- **Forgot the live password?** Run the following command under the same Windows account with the same adapter and subnet.

  ```powershell
  powershell -NoProfile -File .\Start-Live.ps1 -Role Login -Adapter "Wi-Fi"
  ```

- **Adapter error?** The launcher requires one connected adapter with the specified name and one preferred IPv4 address.
- **Collector stale?** Check terminal 2 for errors and verify Npcap capture permissions. If required, run only terminal 2 as administrator.
- **Unexpected alerts?** Check the config path printed at startup under `data/live/`. Gateway and approved DHCP and DNS servers start unset. Verify their addresses before editing the config, then restart the monitor.

## More documentation

[CLI, investigations, evidence, backups and Docker](REFERENCE.md) | [Architecture and recovery](ARCHITECTURE.md) | [Discovery lab](lab/WEEK1_LAB.md) | [Monitoring lab](lab/WEEK2_LAB.md)
