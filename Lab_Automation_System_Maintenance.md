# Lab Automation: System Maintenance Timers

Documented December 10, 2026.

This note records the daily maintenance automation set up on the Ubuntu laptop and Kali workstation, plus the GVM feed sync fix on Kali.

## Ubuntu Laptop (Ubuntu 26)

**Timer:** `system-maintenance.timer`  
**Schedule:** Daily at 03:15 (with up to 20 min randomized delay)  
**Persistent:** yes (catches up once if the machine was off)

**Script:** `/usr/local/bin/system-maintenance.sh`  
Runs as root and performs:
- `apt update` + `apt full-upgrade` (non-interactive, force-confdef/confold)
- `apt autoremove`, `autoclean`, `clean`
- `snap refresh`
- `flatpak uninstall --unused -y`
- `journalctl --vacuum-size=300M`
- Clean `/home/kevin/.cache/thumbnails/*`

**Check status:**
```bash
journalctl -u system-maintenance.service -n 30 --no-pager
systemctl list-timers system-maintenance.timer
```

## Kali Workstation

### System Maintenance
**Timer:** `system-maintenance.timer`  
**Schedule:** Daily at 02:30 (with up to 20 min randomized delay)  
**Persistent:** yes

**Script:** `/usr/local/bin/system-maintenance.sh`  
Runs as root and performs:
- `apt update` + `apt upgrade` (gentler than full-upgrade on rolling Kali)
- `apt autoremove`, `autoclean`, `clean`
- `journalctl --vacuum-size=300M`
- Clean `/home/kevin/.cache/thumbnails/*`

(No snap/flatpak in this version.)

**Check status:**
```bash
journalctl -u system-maintenance.service -n 30 --no-pager
```

### GVM Feed Sync
**Timer:** `greenbone-feed-sync.timer` (already present)  
**Schedule:** Daily (`OnCalendar=daily`) with up to 1 h randomized delay  
**Persistent:** yes

**Service fix (Dec 10, 2026):**  
The unit was failing with `Unknown user 'gvm'`. Changed `User=gvm` → `User=_gvm` in  
`/etc/systemd/system/greenbone-feed-sync.service`.

Now runs `greenbone-feed-sync` as the correct `_gvm` user.  
Successful test run completed in ~21 minutes.

**Check status:**
```bash
journalctl -u greenbone-feed-sync.service -n 40 --no-pager
systemctl status greenbone-feed-sync.service --no-pager
```

## Notes
- Both maintenance timers are independent of GVM.
- Unattended-upgrades remains active on the Ubuntu laptop for security updates.
- Old `@reboot` cron job on the Ubuntu laptop was disabled to avoid apt lock contention.
- Logs live in the systemd journal.

## Related
- Home lab detection notes remain in `/Home CS Lab – Detection & Analysis/`.
- GVM is used as part of the multi-sensor vulnerability scanning workflow.
