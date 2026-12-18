# brocadectl

A web UI for Brocade ICX switches, written in Go and htmx as a single static binary. It reads switch state over SNMP, previews FastIron CLI changes over SSH before applying them, includes an optional browser terminal, and can optionally report the switch to a UniFi Network controller over inform.

## Quick Install (Linux / systemd)

```sh
curl -fsSL https://raw.githubusercontent.com/CS-5/brocadectl/main/install.sh | sudo bash
```

This downloads the matching prebuilt Linux release binary (`amd64`, `arm64`, or `armv7`), prompts for your switch credentials and writes `/etc/brocadectl/brocadectl.env`, and installs and starts the `brocadectl` systemd service. A prebuilt macOS (`arm64`) binary is also published on [Releases](https://github.com/CS-5/brocadectl/releases).

Follow logs with:

```sh
journalctl -u brocadectl -f
```

## Updating

```sh
sudo brocadectl update          # download latest release, verify SHA-256, and restart service
brocadectl update --check       # check whether a newer release is available
brocadectl version              # print installed version
```

Release builds passively check GitHub Releases for updates and show an indicator in the web UI. Set `UPDATE_CHECK_DISABLED=true` to turn this off.

## Switch Setup

On the ICX switch, enable read-only SNMP, LLDP, and SSH, then save with `write memory`:

```text
snmp-server community <ro-community> ro
lldp run
crypto key generate rsa modulus 2048
username <user> privilege 0 password <password>
aaa authentication login default local
ip ssh authentication-retries 3
write memory
```

## Other Ways to Run

### Try without a switch

Requires [mise](https://mise.jdx.dev) (installs the pinned Go toolchain) or Go 1.27+:

```sh
mise trust && mise install
mise run run
```

This starts a built-in fake switch with no login at `http://localhost:8080`.

### Docker

Create `brocadectl.env` (see [Configuration](#configuration)), build the image, and mount `/data` so UniFi inform state persists across restarts:

```sh
mise run docker
docker run -d --name brocadectl --restart unless-stopped \
  -p 8080:8080 \
  -v brocadectl-data:/data \
  --env-file brocadectl.env \
  brocadectl:dev
```

### From source / standalone

Create `brocadectl.env` (`*.env` is gitignored), trust it, and run:

```sh
mise trust brocadectl.env   # re-run after editing the file
mise run start              # builds ./bin/brocadectl and runs it with brocadectl.env
```

## Configuration

Settings are read from environment variables (ordered from required to optional):

| Variable | Default | Notes |
| --- | --- | --- |
| `AUTH_PASSWORD` | — | Required unless `AUTH_DISABLED=true` |
| `BROCADE_HOST` | — | Switch IP or hostname; required unless `BROCADE_FAKE=true` |
| `BROCADE_SNMP_COMMUNITY` | — | SNMPv2c read community; required unless using SNMPv3 or fake mode |
| `BROCADE_SNMPV3_USER` | — | SNMPv3 (authPriv) username; overrides v2c when set |
| `BROCADE_SNMPV3_AUTH` | `SHA` | SNMPv3 auth protocol (`SHA` or `MD5`) |
| `BROCADE_SNMPV3_AUTH_KEY` | — | SNMPv3 auth passphrase |
| `BROCADE_SNMPV3_PRIV` | `AES` | SNMPv3 privacy protocol (`AES` or `DES`) |
| `BROCADE_SNMPV3_PRIV_KEY` | — | SNMPv3 privacy passphrase |
| `BROCADE_SNMP_PORT` | `161` | Switch SNMP port |
| `BROCADE_SSH_USER` | — | Switch SSH username |
| `BROCADE_SSH_PASSWORD` | — | Switch SSH password |
| `BROCADE_SSH_PORT` | `22` | Switch SSH port |
| `BROCADE_ENABLE_PASSWORD` | — | Only needed if `enable` prompts for a password |
| `BROCADE_SSH_HOST_KEY` | — | Optional host key pin (e.g. `ssh-rsa AAAA...`); accepts any key and logs it if unset |
| `BROCADE_DEFAULT_VLAN` | `1` | Switch default VLAN ID |
| `BROCADE_FAKE` | `false` | Use built-in fake switch fixtures instead of a real switch |
| `LISTEN_ADDR` | `:8080` | HTTP listen address |
| `AUTH_USER` | `admin` | HTTP Basic Auth username |
| `AUTH_DISABLED` | `false` | Disable HTTP Basic Auth |
| `POLL_INTERVAL` | `30s` | SNMP polling interval |
| `CONFIG_REFRESH` | `5m` | How often `show running-config` is re-read over SSH |
| `UPDATE_CHECK_DISABLED` | `false` | Disable passive GitHub release update checks in the web UI |
| `INFORM_ENABLED` | `false` | Enable UniFi Network inform reporting |
| `INFORM_URL` | — | Required `http(s)` URL when `INFORM_ENABLED=true` (e.g. `http://192.168.1.1:8080/inform`) |
| `INFORM_STATE_DIR` | `./data` | Inform state directory (`/var/lib/brocadectl` in systemd, `/data` in Docker) |
| `INFORM_MODEL` | auto | UniFi model code (picked from port count when empty, e.g. `US24`/`US48`) |
| `INFORM_UPLINK_PORT` | — | FastIron port facing the gateway (e.g. `1/1/1`) |
| `INFORM_MAC` | SNMP MAC | Override the reported chassis MAC address |
| `INFORM_IP` | from `BROCADE_HOST` | Override the reported management IP address |

## UniFi Inform (optional)

- With `INFORM_ENABLED=true` and `INFORM_URL` set, the switch appears as *pending* in UniFi Network — click **Adopt** to pair it (no SSH required).
- Adoption state (including the controller authkey) is stored in `/var/lib/brocadectl` under systemd, `/data` in Docker, or `./data` standalone; keep this directory persistent or you will need to forget and re-adopt in UniFi.
- `lldp run` must be enabled on the Brocade so it processes LLDP instead of flooding frames between downstream UniFi switches.
- UniFi config pushes, reboots, and firmware upgrades are ignored — manage the switch through `brocadectl`.

## Development

```sh
mise run test           # run unit tests
mise run check          # run hk checks on changed files
mise run fix            # apply automatic hk fixes to changed files
mise run verify         # run hk checks since base branch plus unit tests
mise run build          # build static binary at ./bin/brocadectl
mise run hooks:install  # install git hooks via hk
```

## Disclaimer

`brocadectl` is an independent, personal project built for a specific homelab setup. It is not affiliated with, endorsed by, or supported by Brocade, Broadcom, Ruckus, CommScope, or Ubiquiti. Brocade, Ruckus, ICX, FastIron, UniFi, and any other product names are trademarks of their respective owners and are used here only to describe compatibility.

- It talks to the switch only through interfaces the switch already exposes to its administrator: SNMP, the FastIron CLI over SSH, and LLDP. No vendor firmware or software was decompiled or modified, and none is included or redistributed. Sample CLI output in the built-in fake switch is captured from the author's own hardware.
- UniFi inform support exists only so that a switch you own can appear in a UniFi Network controller you run.
- `brocadectl` can change your switch's running configuration. It has only been tested against the author's own hardware, so preview changes before applying them and keep a backup of your configuration. Use it at your own risk; it is provided without warranty of any kind (see [LICENSE](LICENSE)).

## License

[MIT](LICENSE)
