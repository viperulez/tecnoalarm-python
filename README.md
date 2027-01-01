# tecnoalarm-python

Python client for Tecnoalarm alarm panels over TCP.

Connects directly to TP and EV series panels on port 10001, using the DLE protocol with AES-128-CFB encryption.

## Supported panels

TP42, TP42E, TP312, TP312E, TP440, TP440E, TP888, TP888E, TP888P, TP888PE, EV50, EV50E, EV150, EV150E, EV424, EV424E.

## Installation

```bash
pip install tecnoalarm
```

Or from source:

```bash
git clone https://github.com/viperulez/tecnoalarm-python.git
cd tecnoalarm-python
pip install .
```

## Requirements

- Python 3.9+
- `cryptography` >= 38.0

## Quick start

You need the panel's IP address, the network passphrase (16 characters, set by the installer) and your user PIN (4-6 digits).

```bash
export TECNOALARM_PASSPHRASE="your_passphrase_"
export TECNOALARM_CODE="1234"

tecnoalarm 192.168.150.150 status
```

Or pass credentials as flags:

```bash
tecnoalarm 192.168.150.150 status --passphrase "your_passphrase_" --code 1234
```

## Commands

| Command | Description |
|---------|-------------|
| `status` | Panel status + armed programs + zone summary |
| `panel-status` | Raw panel status (voltages, flags, alarms) |
| `programs` | List program names and states |
| `remotes` | List remote/output names |
| `zones` | List all zone names |
| `code-names` | List user code names |
| `events` | Read event log |
| `permissions` | Show current user's permissions |
| `open-zones` | List currently open zones |
| `sync` | Full panel sync (all data in one shot) |
| `arm` | Arm one or more programs |
| `disarm` | Disarm one or more programs |
| `partial` | Start partial arming for a program |
| `partial-end` | End partial arming |
| `remote-on` | Activate a remote/output |
| `remote-off` | Deactivate a remote/output |
| `isolate` | Isolate (bypass) a zone |
| `reintegrate` | Reintegrate a bypassed zone |
| `mem-clear` | Clear alarm memory |
| `watch` | Continuous status monitoring |

## Examples

```bash
# Arm programs 1 and 2, auto-excluding open zones
tecnoalarm 192.168.150.150 arm 1 2 --exclude-open

# Disarm program 1
tecnoalarm 192.168.150.150 disarm 1

# Read last 50 events
tecnoalarm 192.168.150.150 events --limit 50

# Continuous monitoring every 30 seconds
tecnoalarm 192.168.150.150 watch --interval 30

# Full sync as JSON
tecnoalarm 192.168.150.150 sync --json

# Isolate zone 5
tecnoalarm 192.168.150.150 isolate 5

# Partial arm program 2
tecnoalarm 192.168.150.150 partial 2
```

## Library usage

```python
from tecnoalarm import Connection, login, read_panel_info, read_panel_status, do_arm

conn = Connection("192.168.150.150", 10001, "your_passphrase_")
session = login(conn, "1234")

info = read_panel_info(conn, session)
print(f"Panel: {info['model_name']} (serial {info['serial']})")

status = read_panel_status(conn, session)
print(f"Battery OK: {status['battery_ok']}")

do_arm(conn, session, info["model_id"], programs=[0, 1], exclude_open=True)

conn.close()
```

## Connection

The panel listens on TCP port 10001 (default). The passphrase is a 16-character string set during installation — it serves as the AES-128 key for all communication.

Default port: `10001`. Override with `--port`.

## Tests

```bash
pip install pytest
pytest
```

## Acknowledgements

Protocol cross-referenced with [tecnoctl](https://github.com/EnricoDev1/tecnoctl) by EnricoDev1 and [hass-tecnoalarm](https://github.com/rickycraft/hass-tecnoalarm) by rickycraft.

## License

MIT — see [LICENSE](LICENSE).
