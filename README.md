# brocadectl

A web UI for the Brocade ICX6450 core switch, written in Go and htmx. It's a single static binary with no JS build step. It can also report the switch to a UniFi Network controller as an adopted UniFi switch (the "inform" protocol), so UniFi's topology shows the downstream UniFi switches under the Brocade instead of the gateway.

- **Reads** use SNMP: ports, counters, LLDP neighbors and the MAC table, polled every `POLL_INTERVAL`.
- **VLAN membership and port config** come from `show running-config` over SSH, re-read every `CONFIG_REFRESH` and after each change.
- **Writes** use the SSH CLI. Each port and VLAN edit is described per port, Cisco-style (native and tagged VLANs). The app converts it into FastIron's VLAN-first commands, shows them, and runs them only after you click Apply. Changes stay in the running-config until you press **Save config**, which runs `write memory`.
- **Ports:** edit one port, or select several ports and LAG primaries for a bulk change: add tagged VLANs, remove VLANs, set the native VLAN, or replace the membership outright. A port tagged in VLANs with no untagged VLAN shows native "none" (a trunk).
- **Dual-mode:** FastIron before 08.0.80 (the ICX6450 tops out at 08.0.30) can't make a port untagged in one VLAN and tagged in others. Such a port is tagged in all of them plus `dual-mode <native>`, and the planner emits that form automatically, based on the version read over SNMP.
- **LAGs:** create, add or remove members, and delete, using 08.0.x `lag "name" static|dynamic id N` syntax. A deployed LAG is configured through its primary port, which FastIron copies to the other members. New members are first aligned to the primary's VLANs.
- **Rejected commands:** if the switch rejects a command, the batch stops, config mode is exited, and the error and output are shown. The running-config is re-read after every write, CLI run and terminal session, so later plans start from what's really on the switch.
- **The CLI page** runs batches of exec or config-mode commands. Secrets (password/community/secret/key arguments) are masked in its history and are never logged.
- **The Terminal page** is a live SSH session in the browser (xterm.js over a WebSocket), with FastIron's own `?` help and tab completion. At most 2 sessions run at once.

## Setup

### 1. Try it without a switch

You need [mise](https://mise.jdx.dev) (it installs the pinned Go toolchain) or Go 1.27+.

```sh
git clone https://github.com/CS-5/brocadectl.git
cd brocadectl
mise trust && mise install
mise run run      # built-in fake switch, no login: http://localhost:8080
```

### 2. Prepare the switch

On the ICX, enable read-only SNMP, LLDP and SSH, then `write memory`:

```
snmp-server community <ro-community> ro
lldp run
crypto key generate rsa modulus 2048
username <user> privilege 0 password <password>
aaa authentication login default local
ip ssh authentication-retries 3
```

### 3. Configure

Create `brocadectl.env` (`*.env` is gitignored):

```sh
AUTH_PASSWORD=<web UI password>
BROCADE_HOST=192.168.1.2
BROCADE_SNMP_COMMUNITY=<ro-community>
BROCADE_SSH_USER=<user>
BROCADE_SSH_PASSWORD=<password>
# BROCADE_ENABLE_PASSWORD=<only if enable prompts for one>
# BROCADE_SSH_HOST_KEY=<pin it: the key is logged on first connect>

# Optional: show the switch in UniFi
# INFORM_ENABLED=true
# INFORM_URL=http://192.168.1.1:8080/inform
# INFORM_UPLINK_PORT=1/1/1
```

See [Environment](#environment) for every setting.

### 4. Run

Standalone:

```sh
mise run build
set -a; . ./brocadectl.env; set +a
./bin/brocadectl
```

Or with Docker:

```sh
mise run docker
docker run -d --name brocadectl --restart unless-stopped -p 8080:8080 \
  -v brocadectl-data:/data --env-file brocadectl.env brocadectl:dev
```

Open http://localhost:8080 and log in as `admin` with `AUTH_PASSWORD`.

`/data` (or `./data` standalone) holds the inform state, which includes the authkey the controller issued. Keep it on a volume. If you lose it, you have to forget and re-adopt the device in UniFi.

### 5. Adopt in UniFi (optional)

With `INFORM_ENABLED=true`, the switch appears as *pending* in UniFi Network. Click Adopt. No SSH is involved.

### Development

```sh
mise run test     # unit tests
mise run build    # ./bin/brocadectl, static binary
mise run docker   # brocadectl:dev image
```

## Environment

| Variable | Default | |
|---|---|---|
| `LISTEN_ADDR` | `:8080` | |
| `AUTH_USER` / `AUTH_PASSWORD` | `admin` / — | HTTP basic auth; the password is required unless `AUTH_DISABLED=true` |
| `BROCADE_FAKE` | `false` | Use built-in fixtures instead of a switch |
| `BROCADE_HOST` | — | Switch management address |
| `BROCADE_SNMP_COMMUNITY` | — | SNMP v2c read community |
| `BROCADE_SNMPV3_USER`, `_AUTH` (SHA/MD5), `_AUTH_KEY`, `_PRIV` (AES/DES), `_PRIV_KEY` | — | SNMPv3 (authPriv) instead of v2c |
| `BROCADE_SSH_USER` / `BROCADE_SSH_PASSWORD` | — | CLI login |
| `BROCADE_ENABLE_PASSWORD` | — | Only if `enable` prompts for one |
| `BROCADE_SSH_HOST_KEY` | — | Pin the host key (`ssh-rsa AAAA...`). When unset, any key is accepted, and the key seen on first connection is logged so you can pin it |
| `BROCADE_DEFAULT_VLAN` | `1` | |
| `POLL_INTERVAL` / `CONFIG_REFRESH` | `30s` / `5m` | |
| `INFORM_ENABLED` | `false` | When false, no inform traffic is sent and no reporter runs |
| `INFORM_URL` | — | e.g. `http://192.168.1.1:8080/inform` |
| `INFORM_UPLINK_PORT` | — | Brocade port facing the gateway, e.g. `1/1/1` |
| `INFORM_IP` | resolved from `BROCADE_HOST` | Management IP reported to the controller |
| `INFORM_MAC` | LLDP chassis MAC | Override the reported device MAC |
| `INFORM_MODEL` | `US24`/`US48` by port count | |
| `INFORM_STATE_DIR` | `./data` (`/data` in Docker) | |

## LLDP

LLDP has to actually run on the Brocade (`lldp run`). Otherwise it floods LLDP frames between the UniFi switches and the topology flaps.

## Inform behaviour

- **Adoption.** The device first appears as *pending* in UniFi. Adoption is a manual click in the controller, and no SSH is involved. The controller then issues an authkey, which is stored in `INFORM_STATE_DIR`. "Forget" in UniFi clears it.
- **Port numbering.** Ports are numbered 1..N in FastIron order: 1/1/1–48 become 1–48, and 1/2/1–4 become 49–52.
- **What is reported.** The LLDP table, port state and counters, and the MAC table. Ports that face an LLDP neighbor report only that neighbor's MAC, and the uplink port reports none. This keeps clients of downstream switches from being shown on the Brocade.
- **Ignored controller requests.** Firmware upgrades, reboots and config pushes from the controller don't map onto FastIron and are ignored. Configure the Brocade here, not in UniFi.
- **Testing.** Verified against UniFi Network 10.6.109 in a local sandbox: adoption, rename, restart persistence, and a downstream UniFi switch placed under the Brocade via LLDP. UniFi Network 11.x has not been tested.

## Not yet verified on a real ICX6450

All switch access has been exercised against the built-in fake switch only:

- **SNMP:** whether FastIron populates Q-BRIDGE `dot1qTpFdbPort` (falls back to `dot1dTpFdbPort`), and whether LLDP local port numbers equal ifIndex.
- **SSH:** login, `enable`, `skip-page-display` and prompt handling on 08.0.30.
- **LAG syntax:** re-entering an existing LAG with the full `lag ...` line, `no deploy`, `no lag "<name>" <type> id <n>`, the id range 1–256, and the 2-port minimum.
- **Dual-mode ordering:** tag first, then `dual-mode`; a bare `dual-mode` for the default VLAN.

Every change is previewed before it's applied, so read the commands the first few times.
