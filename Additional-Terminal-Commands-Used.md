# Daily Terminal Commands

Quick reference for routine system checks and light maintenance on Ubuntu (desktop/laptop) and Kali Linux laptops.  
Labserver-specific items are clearly marked.

---

## 1. Daily / Weekly Maintenance

Preview available updates first (safe on both Ubuntu and Kali):

```bash
sudo apt update && apt list --upgradable
```

Full maintenance (uncomment and run when ready).  
On Kali this is the normal path; on Ubuntu it is also fine when you are reasonably current.

```bash
# sudo apt update && sudo apt full-upgrade -y && sudo apt autoremove -y
# sudo apt autoclean && sudo snap refresh && flatpak uninstall --unused
# sudo journalctl --vacuum-size=300M && rm -rf ~/.cache/thumbnails/*
# sudo apt clean
```

Notes:
- `snap` and `flatpak` lines are optional. Kali rarely uses either by default — comment them out on the Kali laptop if they are not installed.
- The journal vacuum and thumbnail cache cleanup are safe and useful on both systems.
- After a large upgrade you can optionally run `sudo apt install -f` to fix any broken packages.

**Verify that the automated maintenance service ran** (if you have `system-maintenance.service` set up):

```bash
journalctl -u system-maintenance.service -n 20 --no-pager
journalctl -u system-maintenance.service -n 50 --no-pager
```

---

## 2. Quick System Overview

These work on both Ubuntu and Kali.

```bash
# Hostname and basic system identity
hostnamectl

# Full hardware + OS summary (requires inxi package)
inxi -Fxz

# Operating system version
cat /etc/os-release

# Kernel and architecture
uname -a
uname -r

# Uptime
uptime -p

# CPU details
lscpu

# RAM, swap, and disk space
free -h
df -h
lsblk

# Complete hardware list (heavier — use when needed)
sudo lshw -short
lspci
lsusb

# Visual quick summary (requires fastfetch package)
fastfetch

# Sensor readings (requires lm-sensors + one-time sensors-detect)
sensors
```

Install the optional tools once if missing:

```bash
sudo apt install inxi fastfetch lm-sensors
sudo sensors-detect   # answer the prompts, then reboot or modprobe the modules
```

---

## 3. Extra Health & Security Checks

Useful daily or weekly on both laptops.

```bash
# Any failed systemd units?
systemctl --failed

# What is actually listening?
ss -tulpn

# Clean network summary
ip -brief addr

# Recent error-level messages since boot
journalctl -p err -b -n 30 --no-pager

# Optional: quick Lynis hardening snapshot (if Lynis is installed)
sudo lynis audit system --quick

# Wazuh agent status (if the agent is installed on this laptop)
sudo systemctl status wazuh-agent
```

---

## 4. Periodic Service & Security Checks

Useful from time to time on both Ubuntu and Kali (and especially on the labservers).

### UFW (Firewall)

```bash
# Overall status and default policy
sudo ufw status verbose

# Numbered rules (handy if you need to delete one later)
sudo ufw status numbered

# Is the service enabled and running?
sudo systemctl status ufw
```

### Docker

```bash
# List running containers
docker ps

# List all containers (including stopped)
docker ps -a

# Resource usage of running containers
docker stats --no-stream

# Disk usage by images, containers, volumes
docker system df

# Recent logs from a specific container (replace name)
# docker logs --tail 50 <container-name>
```

### Fail2ban

```bash
# Overall status
sudo fail2ban-client status

# Status of a specific jail (common ones: sshd, nginx-http-auth, etc.)
sudo fail2ban-client status sshd
```

### auditd

```bash
# Is auditd running?
sudo systemctl status auditd

# Recent audit events (last 20)
sudo ausearch -ts recent -i | tail -20

# Or a short summary of rule hits
sudo aureport -k --summary
```

### Other useful checks

```bash
# Suricata status (labservers)
sudo systemctl status suricata

# Recent Suricata alerts (if eve.json is used)
# sudo tail -20 /var/log/suricata/eve.json

# Disk I/O and top processes (install iotop if missing)
# sudo iotop -o

# Check for large log files
sudo du -sh /var/log/* | sort -hr | head -10

# Open files / network connections summary
sudo lsof -i -P -n | head -30
```

---

## 5. Kali-Specific Checks

Run these on the Kali laptop when you want to confirm the pentest environment is ready.

### Basic Kali health

```bash
# Confirm Kali version and rolling status
cat /etc/os-release

# Check for any held or broken packages
apt-mark showhold
sudo apt --fix-broken install -s   # simulation only
```

### GVM / OpenVAS

GVM can be installed natively or via Docker. Use the commands that match your setup.

**Native installation checks**

```bash
# Overall GVM health (best first check)
sudo gvm-check-setup

# Service status
sudo systemctl status gvmd ospd-openvas gsad

# Is the web UI listening? (default port 9392)
ss -tuln | grep 9392

# Recent GVM logs
sudo journalctl -u gvmd -n 20 --no-pager
sudo journalctl -u ospd-openvas -n 20 --no-pager
```

**Docker-based GVM checks** (if you are running the Greenbone containers)

```bash
# List GVM-related containers
docker ps -a | grep -E 'gvm|openvas|greenbone|gvmd|ospd|gsad'

# Quick status of the main services
docker ps --filter name=gvmd --filter name=ospd-openvas --filter name=gsad

# Recent logs from the manager (adjust container name if different)
# docker logs --tail 30 gvmd
```

**Feed and scanner readiness** (works for both native and many Docker setups)

```bash
# Check feed status (NVT, SCAP, CERT)
sudo gvmd --get-feeds

# Or via gvm-cli if configured
# gvm-cli --gmp-username admin --gmp-password <pass> socket --xml "<get_feeds/>"
```

### Other common Kali tools (quick readiness)

```bash
# Metasploit database
sudo msfdb status

# Nmap version
nmap --version

# Nuclei version (if installed)
nuclei -version

# Open ports commonly used by lab services
ss -tuln | grep -E '8080|3000|9392|443'
```

---

## 6. Labserver Only — Wazuh Manager Triage

These commands target the Dockerized Wazuh manager on the labserver.  
They will not work on the Ubuntu or Kali laptops (which normally run only an agent, if anything).

```bash
# Quick check — any alerts at all?
sudo docker exec single-node-wazuh.manager-1 grep -c "enter rule code" /var/ossec/logs/alerts/alerts.json

# Show the last few matching lines (looser match)
sudo docker exec single-node-wazuh.manager-1 grep -A 5 '"id":"enter rule code"' /var/ossec/logs/alerts/alerts.json | tail -50

# Or search the whole alerts directory (includes rotated files)
sudo docker exec single-node-wazuh.manager-1 grep -r "enter rule code" /var/ossec/logs/alerts/ | tail -20
```

---

## Optional One-Time Setup Notes

- On Kali, package updates are rolling — running the full-upgrade path regularly is expected.
- On Ubuntu, prefer reviewing `apt list --upgradable` before a large upgrade.
- Keep host clean; prefer Docker for new services where possible.
- Related controls: NIST CSF ID.AM (asset inventory), PR.IP (protective technology), DE.CM (continuous monitoring).

Last updated: 2026-12-14
