---
name: crowdsec-cn-deploy
description: >-
  Deploy the CrowdSec security and management stack onto Linux servers:
  (1) preserved existing host firewall/Docker rules, (2) CrowdSec engine with
  SQLite WAL + nftables bouncer, and (3) standalone Astryx crowdsec-ui web
  console with built-in kernel-level Mainland China inbound nftables firewall
  (table inet geo_cn_only) and scheduled CIDR updates. Use when deploying
  CrowdSec + CN-only protection to a new server, upgrading crowdsec-ui, or
  migrating off legacy standalone geo-cn-only systemd units.
---

# CrowdSec Deployment Runbook (Unified `crowdsec-ui` Edition)

Deploys a streamlined three-service security and management stack onto Debian/Ubuntu hosts:

1. **Existing host firewall (`ufw` / panel rules / Docker NAT)**: Left intact.
2. **CrowdSec Engine + `crowdsec-firewall-bouncer-nftables`**: Host/log intrusion detection (`v1.8.x`) with SQLite WAL enabled, `admin-allowlist`, and `table ip crowdsec` enforcement.
3. **Standalone `crowdsec-ui` console (`ui-v0.2.0+`)**: Single static-linked Go binary embedding the Astryx React console on `:18088`, authenticated via `X-Admin-Token` / `Authorization: Bearer`, with **built-in**:
   - Kernel CN-only inbound firewall management (`table inet geo_cn_only` at `priority -20` on WAN `input` & `forward`)
   - Custom IPv4/CIDR allowlist editing with immediate atomic reload
   - Real-time dropped packet/byte counters
   - Scheduled background CIDR list refresh (no standalone `geo-cn-only.sh` or systemd timer needed)
   - Automatic migration of existing `/etc/geo-cn-only/allowlist.txt` and `/var/lib/geo-cn-only/cn_ipv4.txt` on first startup

## Bundled Files

- Scripts:
  - [fix-bouncer.sh](./scripts/fix-bouncer.sh) — verifies or repairs `cs-firewall-bouncer` registration and placeholder `<API_KEY>`
  - [setup-ui.sh](./scripts/setup-ui.sh) — installs `crowdsec-ui`, generates `CROWDSEC_UI_TOKEN` (`0600`), enables systemd unit, and verifies `/api/overview`
- Resources / Templates:
  - [config.yaml.local](./resources/config.yaml.local) — enables SQLite WAL (`db_config.use_wal: true`)
  - [crowdsec-ui.service](./resources/crowdsec-ui.service) — systemd unit for `crowdsec-ui` (`:18088`, ordered after `nftables.service` and `crowdsec.service`)

---

## Step 0: Pre-flight Checks (Read-Only)

Run on the target host before making changes:

1. **Privileges & OS**: Verify `id`, `sudo -n true`, `/etc/os-release`, `uname -rm`.
2. **Memory & Disk**: Run `free -h` and `df -h /`. Combined runtime RSS is ~180–400 MiB depending on CAPI blocklist size. Warn the user if available RAM is tight or swap is full.
3. **Network & WAN interface**: Run `ip -4 route show default` and `ip -br addr` to identify the default WAN interface (e.g., `eth0`, `ens3`). Note `crowdsec-ui` auto-detects the default route interface unless pinned in the UI.
4. **Ports & Existing Firewall**:
   - Check `ss -tlnp` for `8080` (CrowdSec LAPI default), `6060` (Prometheus metrics), and `18088` (`crowdsec-ui`).
   - Check `which nft iptables ufw crowdsec docker nginx`, `ufw status`, and `nft list tables` to preserve custom egress/panel/Docker tables.
5. **Active SSH Port & Admin IPs**: Check `sshd` listening port and established SSH sessions (`ss -tnp state established` filtering the SSH sport). Record every active admin IP.
6. **Outbound Download Check**: Verify HTTP 200 to `https://install.crowdsec.net` and `https://ispip.clang.cn/all_cn.txt`.

---

## Step 1: Obtain `crowdsec-ui` Binary (`ui-v0.2.0+`)

### Option A: Download prebuilt release (recommended)

Download `crowdsec-ui-linux-amd64` (or `arm64`) and `SHA256SUMS.txt` from GitHub Releases:

```bash
TAG="ui-v0.2.0"
BASE_URL="https://github.com/kunker001/crowdsec/releases/download/${TAG}"
curl -fL "${BASE_URL}/SHA256SUMS.txt" -o /tmp/SHA256SUMS.txt
curl -fL "${BASE_URL}/crowdsec-ui-linux-amd64" -o /tmp/crowdsec-ui.new
(cd /tmp && grep ' crowdsec-ui-linux-amd64$' SHA256SUMS.txt | mv crowdsec-ui.new crowdsec-ui-linux-amd64 && sha256sum -c - && mv crowdsec-ui-linux-amd64 crowdsec-ui.new)
```

### Option B: Cross-compile locally from source

```powershell
# PowerShell (Windows):
$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -trimpath -ldflags "-s -w -X github.com/crowdsecurity/go-cs-lib/version.Version=ui-v0.2.0" -tags "netgo,osusergo,expr_debug,nomsgpack,sqlite_modernc" -o ./cmd/crowdsec-ui/crowdsec-ui-linux-amd64 ./cmd/crowdsec-ui
```

Rebuild `web/` (`npm --prefix web run build`) first if frontend code changed. Upload the binary to `/tmp/crowdsec-ui.new`, then delete the local temporary binary immediately.

---

## Step 2: Install CrowdSec & `nftables` Bouncer

Install `crowdsec` **first** and `crowdsec-firewall-bouncer-nftables` **second** (in separate `apt-get install` steps) so `dpkg` does not configure the bouncer before `/etc/crowdsec/config.yaml` exists:

```bash
curl -fsSL https://install.crowdsec.net | sudo DEBIAN_FRONTEND=noninteractive bash
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y crowdsec
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y crowdsec-firewall-bouncer-nftables
```

- If `nft` is missing on minimal systems, install `nftables` too.
- **If port `8080` is already occupied**: override `api.server.listen_uri: 127.0.0.1:9180` in `/etc/crowdsec/config.yaml.local`, update `url: http://127.0.0.1:9180/` in `/etc/crowdsec/local_api_credentials.yaml`, and update `api_url: http://127.0.0.1:9180/` in `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml`.

---

## Step 3: Configure CrowdSec (WAL, Bouncer, Collections, Allowlist)

1. Install [config.yaml.local](./resources/config.yaml.local) to `/etc/crowdsec/config.yaml.local` (`0644`, `root:root`) and restart `crowdsec`.
2. Run [fix-bouncer.sh](./scripts/fix-bouncer.sh) to confirm `cs-firewall-bouncer` is registered and `crowdsec-firewall-bouncer` is `active` (`sudo nft list tables` shows `table ip crowdsec`).
3. Ensure `crowdsecurity/iptables` is installed alongside auto-detected collections:
   ```bash
   sudo cscli collections install crowdsecurity/iptables
   sudo systemctl reload crowdsec
   ```
4. Whitelist all active admin SSH IPs in CrowdSec:
   ```bash
   sudo cscli allowlists create admin-allowlist -d "Admin SSH IPs"
   sudo cscli allowlists add admin-allowlist <ADMIN_IP_1> <ADMIN_IP_2> -d "Admin SSH IPs"
   ```

---

## Step 4: Deploy `crowdsec-ui` (with Built-in Geo Firewall)

1. Ensure the binary is staged at `/tmp/crowdsec-ui.new` and [crowdsec-ui.service](./resources/crowdsec-ui.service) is staged at `/tmp/crowdsec-ui.service` (adjust `--listen :18088` if port `18088` is occupied).
2. Run [setup-ui.sh](./scripts/setup-ui.sh) as root (`sudo bash /tmp/setup-ui.sh`), then remove `/tmp/setup-ui.sh`.
   - `crowdsec-ui` reads/writes its geo-firewall state in `<data_dir>/geo-firewall/` (e.g. `/var/lib/crowdsec/data/geo-firewall/config.json`, `cn_ipv4.txt`, `geo_cn_only.nft`), overrideable via `--geo-state-dir` / `CROWDSEC_UI_GEO_DIR`.
3. Open `http://<HOST_IP>:18088/`, enter `CROWDSEC_UI_TOKEN`, go to **「境外 IP 防护」**:
   - Confirm active admin SSH IP(s) are listed in the custom allowlist (enabling automatically attempts to add your current client IPv4 as `/32`).
   - Click **「开启境外防护」** and verify auto-update interval (default: 168h / weekly).

---

## Step 5: Migrating Off Legacy Standalone `geo-cn-only` Services

On hosts previously deployed with standalone `geo-cn-only.sh` / `geo-cn-only.service` / `geo-cn-only-update.timer`:

1. Upgrade and restart `crowdsec-ui` first. On first boot (when `<data_dir>/geo-firewall/config.json` does not exist yet), `crowdsec-ui` **automatically migrates**:
   - `/etc/geo-cn-only/allowlist.txt` -> `config.json` `allowlist`
   - `/var/lib/geo-cn-only/cn_ipv4.txt` -> `<data_dir>/geo-firewall/cn_ipv4.txt`
   - Active kernel `table inet geo_cn_only` -> `enabled: true`
2. Verify the **「境外 IP 防护」** page shows `生效中`, your migrated allowlist entries, and CIDR count `>= 2000`.
3. Disable and remove the retired standalone units & script (do NOT delete `table inet geo_cn_only` — use `disable --now` only after confirming `crowdsec-ui` is running, or disable the unit symlink first and let `crowdsec-ui` re-apply):
   ```bash
   sudo systemctl disable geo-cn-only.service geo-cn-only-update.timer
   sudo systemctl stop geo-cn-only-update.timer
   sudo rm /etc/systemd/system/geo-cn-only.service /etc/systemd/system/geo-cn-only-update.service /etc/systemd/system/geo-cn-only-update.timer /usr/local/sbin/geo-cn-only.sh
   sudo systemctl daemon-reload
   ```
   (Notice we avoid `systemctl stop geo-cn-only.service` because its old `ExecStop` would flush `table inet geo_cn_only`; if stopped, click **「开启境外防护」** or restart `crowdsec-ui` to restore the table immediately.)

---

## Step 6: Verification Checklist

- `systemctl is-active crowdsec crowdsec-firewall-bouncer crowdsec-ui` — all 3 report `active`.
- `sudo nft list tables` — shows existing host/Docker/egress tables untouched, plus `table ip crowdsec` and `table inet geo_cn_only`.
- `sudo cscli bouncers list`, `sudo cscli collections list`, `sudo cscli allowlists inspect admin-allowlist`.
- Outbound check: `curl -fsSI --max-time 5 https://ispip.clang.cn/all_cn.txt | head -n 1` returns `HTTP/2 200`.
- Memory check: `free -h` and RSS of `crowdsec`, `crowdsec-ui`, `crowdsec-firewall-bouncer`.
- External reachability: `http://<HOST_IP>:18088/` and `/api/overview` (with `X-Admin-Token`) return HTTP 200 and include `geo_firewall`.
- Local repo check: `git status --short` has no leftover binaries.

---

## Operational Notes & Pitfalls

- **Non-root SFTP**: Upload to `/tmp/` first, then move with `sudo install -m ... -o root -g root`.
- **Netcatty MCP policy rules**: Never use `$(...)` or `rm -f` / `rm -rf` inside `terminal_execute` / `terminal_start`; put logic needing `$(...)` in scripts uploaded via `sftp_write_file`. Use `terminal_start` + `schedule` + `terminal_poll` for long-running commands.
- **Emergency rollback (Geo Firewall)**: Either click **「关闭境外防护」** in the UI or run `sudo nft delete table inet geo_cn_only` directly (does not affect `ufw`, Docker, or CrowdSec).
- **SSL certificate renewal**: Blocking foreign inbound traffic breaks Let's Encrypt **HTTP-01** validation from non-CN servers. Use **DNS-01** for ACME certificates, or add validation IPs in the **「境外 IP 防护」** allowlist.
- **Security**: Never commit real `CROWDSEC_UI_TOKEN` values, API keys, or personal/admin IPs to version control.
