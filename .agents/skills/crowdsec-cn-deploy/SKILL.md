---
name: crowdsec-cn-deploy
description: >-
  Deploy the four-layer CrowdSec security and management stack onto Linux
  servers: (1) Option 1 kernel-level Mainland China inbound nftables firewall
  (table inet geo_cn_only), (2) preserved existing host firewall/Docker rules,
  (3) CrowdSec engine with SQLite WAL + nftables bouncer, and (4) standalone
  Astryx crowdsec-ui web console. Use when deploying CrowdSec + CN-only
  protection to a new server, upgrading crowdsec-ui, or troubleshooting the
  geo-cn-only firewall.
---

# CrowdSec Four-Layer Deployment Runbook

Deploys a non-intrusive four-layer security and management stack onto Debian/Ubuntu hosts:

1. **Kernel CN-only inbound firewall (`table inet geo_cn_only`)**: Hooks WAN `input` and `forward` at `nftables` `priority -20`, accepting non-WAN interfaces (`lo`, Docker bridges), `ct state established,related`, private/VPC CIDRs, custom admin allowlist (`/etc/geo-cn-only/allowlist.txt`), and Mainland China IPv4 CIDRs, while dropping other foreign IPv4 inbound traffic before touching application ports.
2. **Existing host firewall (`ufw` / panel rules / Docker NAT)**: Left intact.
3. **CrowdSec Engine + `crowdsec-firewall-bouncer-nftables`**: Host/log intrusion detection (`v1.8.x`) with SQLite WAL enabled, `admin-allowlist`, and `table ip crowdsec` enforcement.
4. **Standalone `crowdsec-ui` console**: Single static-linked Go binary embedding the Astryx React console, listening on `:18088` (or another free port) with `X-Admin-Token` / `Authorization: Bearer` authentication.

## Bundled Files

- Scripts:
  - [geo-cn-only.sh](./scripts/geo-cn-only.sh) — `nftables` CN-only inbound firewall manager (`enable | update | disable | status`)
  - [fix-bouncer.sh](./scripts/fix-bouncer.sh) — verifies or repairs `cs-firewall-bouncer` registration and placeholder `<API_KEY>`
  - [setup-ui.sh](./scripts/setup-ui.sh) — installs `crowdsec-ui`, generates `CROWDSEC_UI_TOKEN` (`0600`), enables systemd unit, and verifies `/api/overview`
- Resources / Templates:
  - [config.yaml.local](./resources/config.yaml.local) — enables SQLite WAL (`db_config.use_wal: true`)
  - [allowlist.txt.template](./resources/allowlist.txt.template) — template for `/etc/geo-cn-only/allowlist.txt`
  - [crowdsec-ui.service](./resources/crowdsec-ui.service) — systemd unit for `crowdsec-ui` (`:18088`)
  - [geo-cn-only.service](./resources/geo-cn-only.service) — systemd oneshot unit for boot-time rule loading
  - [geo-cn-only-update.service](./resources/geo-cn-only-update.service) — systemd oneshot unit for CIDR refresh
  - [geo-cn-only-update.timer](./resources/geo-cn-only-update.timer) — weekly Sunday `04:30` update timer

---

## Step 0: Pre-flight Checks (Read-Only)

Run on the target host before making changes:

1. **Privileges & OS**: Verify `id`, `sudo -n true`, `/etc/os-release`, `uname -rm`.
2. **Memory & Disk**: Run `free -h` and `df -h /`. Combined runtime RSS is ~180 MiB (`crowdsec` ~145 MiB, `crowdsec-ui` ~24 MiB, `bouncer` ~7 MiB). If available RAM is low and swap is near full, warn the user before and after installation.
3. **Network & WAN interface**: Run `ip -4 route show default` and `ip -br addr` to identify the default WAN interface (e.g., `eth0`, `ens3`). Check `ip -6 addr` (if public IPv6 exists, plan IPv6 handling explicitly; Option 1 targets IPv4).
4. **Ports & Existing Firewall**:
   - Check `ss -tlnp` for `8080` (CrowdSec LAPI default), `6060` (Prometheus metrics), and `18088` (`crowdsec-ui`).
   - Check `which nft iptables ufw crowdsec docker nginx`, `ufw status`, and `nft list tables` to preserve any custom egress/panel/Docker tables.
5. **Active SSH Port & Admin IPs**: Check `sshd` listening port and established SSH sessions (`ss -tnp state established` filtering the SSH sport). Record every active admin IP so none get locked out.
6. **Outbound Download Check**: Verify HTTP 200 to `https://install.crowdsec.net` and `https://ispip.clang.cn/all_cn.txt`.

---

## Step 1: Cross-Compile `crowdsec-ui` Locally

Run at the repository root on the workstation:

```powershell
# PowerShell (Windows):
$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -trimpath -ldflags "-s -w -X github.com/crowdsecurity/go-cs-lib/version.Version=v1.8.2" -tags "netgo,osusergo,expr_debug,nomsgpack,sqlite_modernc" -o ./cmd/crowdsec-ui/crowdsec-ui-linux-amd64 ./cmd/crowdsec-ui
```

- Rebuild `web/` (`npm --prefix web run build`) first **only** if `web/` changed or `cmd/crowdsec-ui/static/` is missing.
- For `arm64` hosts, set `GOARCH="arm64"`.
- Upload `./cmd/crowdsec-ui/crowdsec-ui-linux-amd64` to `/tmp/crowdsec-ui.new` on the target host, then **delete the local temporary binary immediately** so the repo stays clean.

---

## Step 2: Install CrowdSec & `nftables` Bouncer

Always install `crowdsec` **first** and `crowdsec-firewall-bouncer-nftables` **second** (in separate `apt-get install` steps) so `dpkg` does not configure the bouncer before `/etc/crowdsec/config.yaml` exists:

```bash
curl -fsSL https://install.crowdsec.net | sudo DEBIAN_FRONTEND=noninteractive bash
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y crowdsec
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y crowdsec-firewall-bouncer-nftables
```

- If `nft` is missing on minimal systems, include `nftables` in the `apt-get install` command.
- **If port `8080` is already occupied**: override `api.server.listen_uri: 127.0.0.1:9180` in `/etc/crowdsec/config.yaml.local`, update `url: http://127.0.0.1:9180/` in `/etc/crowdsec/local_api_credentials.yaml`, and update `api_url: http://127.0.0.1:9180/` in `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml`.

---

## Step 3: Configure CrowdSec (WAL, Bouncer, Collections, Allowlist)

1. Install [config.yaml.local](./resources/config.yaml.local) to `/etc/crowdsec/config.yaml.local` (`0644`, `root:root`) and restart `crowdsec`:
   ```bash
   sudo systemctl restart crowdsec
   ```
2. Run [fix-bouncer.sh](./scripts/fix-bouncer.sh) to confirm `cs-firewall-bouncer` is registered with a valid API key and `crowdsec-firewall-bouncer` is `active` (`sudo nft list tables` shows `table ip crowdsec`).
3. Ensure `crowdsecurity/iptables` is installed alongside auto-detected collections (`linux`, `sshd`, `nginx`, etc.):
   ```bash
   sudo cscli collections install crowdsecurity/iptables
   sudo systemctl reload crowdsec
   ```
4. Whitelist all discovered admin SSH IPs in CrowdSec **before** enabling blocking:
   ```bash
   sudo cscli allowlists create admin-allowlist -d "Admin SSH IPs"
   sudo cscli allowlists add admin-allowlist <ADMIN_IP_1> <ADMIN_IP_2> -d "Admin SSH IPs"
   ```

---

## Step 4: Deploy `crowdsec-ui`

1. Upload `crowdsec-ui-linux-amd64` to `/tmp/crowdsec-ui.new` and [crowdsec-ui.service](./resources/crowdsec-ui.service) to `/tmp/crowdsec-ui.service` (adjust `--listen :18088` if port `18088` is occupied).
2. Run [setup-ui.sh](./scripts/setup-ui.sh) as root (`sudo bash /tmp/setup-ui.sh`), then remove `/tmp/setup-ui.sh`.
3. `setup-ui.sh` installs `/usr/local/bin/crowdsec-ui` (`0755`), generates a 32-char hex token into `/etc/crowdsec/crowdsec-ui.env` (`0600`) if missing, enables `crowdsec-ui.service`, and verifies `http://127.0.0.1:18088/api/overview` using header `X-Admin-Token`.

---

## Step 5: Deploy Option 1 — CN-Only Inbound Firewall (`geo_cn_only`)

1. Seed `/etc/geo-cn-only/allowlist.txt` from [allowlist.txt.template](./resources/allowlist.txt.template) and add **every active admin SSH IP** (`<IP>/32`) **before** enabling the firewall.
2. Install [geo-cn-only.sh](./scripts/geo-cn-only.sh) to `/usr/local/sbin/geo-cn-only.sh` (`0755`, `root:root`).
   - By default, `geo-cn-only.sh` auto-detects `WAN_IF` from `ip -4 route show default`. To pin an interface explicitly, write `WAN_IF="eth0"` into `/etc/geo-cn-only/config.env`.
3. Install [geo-cn-only.service](./resources/geo-cn-only.service), [geo-cn-only-update.service](./resources/geo-cn-only-update.service), and [geo-cn-only-update.timer](./resources/geo-cn-only-update.timer) into `/etc/systemd/system/` (`0644`, `root:root`).
4. Load CIDRs, apply rules, and enable persistence + weekly updates:
   ```bash
   sudo systemctl daemon-reload
   sudo /usr/local/sbin/geo-cn-only.sh update
   sudo systemctl enable --now geo-cn-only.service geo-cn-only-update.timer
   ```
5. **Emergency rollback**: `sudo /usr/local/sbin/geo-cn-only.sh disable` immediately deletes `table inet geo_cn_only` without affecting `ufw`, Docker, or CrowdSec.

---

## Step 6: Verification Checklist

Verify on the target host and externally:

- `systemctl is-active crowdsec crowdsec-firewall-bouncer crowdsec-ui geo-cn-only geo-cn-only-update.timer` — all 5 report `active`.
- `sudo /usr/local/sbin/geo-cn-only.sh status` — reports `>= 2000` CN IPv4 CIDRs and both `input` and `forward` chains active.
- `sudo nft list tables` — shows existing host/Docker/egress tables untouched, plus `table ip crowdsec` and `table inet geo_cn_only`.
- `sudo cscli bouncers list`, `sudo cscli collections list`, `sudo cscli allowlists inspect admin-allowlist`.
- Outbound check: `curl -fsSI --max-time 5 https://ispip.clang.cn/all_cn.txt | head -n 1` returns `HTTP/2 200`.
- Memory check: `free -h` and RSS of `crowdsec`, `crowdsec-ui`, `crowdsec-firewall-bouncer`.
- External reachability: request `http://<HOST_IP>:18088/` and `/api/overview` (with `X-Admin-Token`) from outside to confirm UFW and cloud security group allow the UI port.
- Local repo check: `git status --short` has no leftover binaries.

---

## Operational Notes & Pitfalls

- **Non-root SFTP**: Cloud images (e.g. `ubuntu` user) cannot upload directly to `/etc/` or `/usr/local/sbin/` over SFTP. Upload to `/tmp/` first, then move with `sudo install -m ... -o root -g root`.
- **Netcatty MCP policy rules**:
  - Never use `$(...)` inside `terminal_execute` or `terminal_start` commands; put commands needing `$(...)` inside uploaded scripts (`sftp_write_file`).
  - Avoid `rm -f` / `rm -rf` in `terminal_execute`; use `rm /tmp/file` without `-f` for known temporary files.
  - For long-running `apt-get install` jobs, use `terminal_start` + `schedule` + `terminal_poll`.
- **SSL certificate renewal**: Blocking foreign inbound traffic breaks Let's Encrypt **HTTP-01** validation from non-CN servers. Use **DNS-01** for ACME certificates, or add CA validation IPs to `/etc/geo-cn-only/allowlist.txt` and run `sudo /usr/local/sbin/geo-cn-only.sh enable`.
- **Security**: Never commit real `CROWDSEC_UI_TOKEN` values, API keys, or personal/admin IPs to version control.
