# Port Checker

Fast concurrent TCP/UDP port scanner in Python with progress indicator, sorted output, banner grabbing and graceful timeout handling.

## Features

- **TCP & UDP scanning** - Choose `TCP`, `UDP`, or `Both` interactively after entering the target IP
- **Common ports mode** - 39 well-known ports derived from `SERVICE_NAMES` (`port_scanner.py:55`)
- **Full range scan** - `1-65535` via `--start` / `--end`
- **Concurrent** - `ThreadPoolExecutor` (`port_scanner.py:238`) with configurable `--workers` (default 100)
- **Progress indicator** - Throttled `Progress: X/Y (Z%) - Found N open` with `\r` overwrite (`port_scanner.py:272`)
- **Sorted output** - Collects then sorts before printing (`port_scanner.py:291`), no `as_completed` interleaving
- **Grace timeout** - `future.result(timeout=timeout+2)` (`port_scanner.py:248`) prevents hangs beyond `socket.settimeout`
- **Banner grabbing** - Opt-in `--banner` for TCP (`port_scanner.py:83`), `recv(1024)` sanitized to first printable line
- **Thread-safe** - Explicit `threading.Lock` + `COMMON_PORTS = sorted(SERVICE_NAMES.keys())` to avoid drift
- **Service names** - Custom DB (`port_scanner.py:10`) + fallback to `socket.getservbyport()`
- **Scan budget** - `--budget SECONDS` caps the whole run: no port is started after it passes, and each worker shortens its own socket timeout to what is left
- **JSON output** - `--json` prints a JSON array of `{port, protocol, state, service, banner}` on stdout, with all human output moved to stderr
- **Interruptible** - Ctrl-C drops the queued ports and returns within one connect timeout instead of working through the rest of the sweep

## Requirements

- Python 3.8+
- No external dependencies (stdlib only: `socket`, `argparse`, `concurrent.futures`, `threading`)

## Installation

```bash
git clone https://github.com/nevuro/port-checker.git
cd port-checker
python port_scanner.py --help
```

## Usage

### Interactive (default)

```bash
python port_scanner.py --common
```

```
Enter IP address (press Enter for 127.0.0.1): 192.168.1.10

Select scan type:
  1) TCP
  2) UDP
  3) Both (TCP + UDP)
Enter choice [1-3] (default 1 - TCP): 3
```

- Empty IP -> `127.0.0.1` (localhost) (`port_scanner.py:398`)
- Empty choice -> `TCP`
- `1`/`tcp`, `2`/`udp`, `3`/`both` accepted

### CLI Examples

```bash
# Common ports, TCP (interactive choice 1)
printf "\n1\n" | python port_scanner.py --common --timeout 0.5

# Common ports, UDP only (prompt skipped via --udp)
python port_scanner.py --common --udp --timeout 0.5

# Full range with banner and no progress bar
printf "\n1\n" | python port_scanner.py --start 1 --end 1024 --banner --no-progress

# Fast scan with 200 workers
printf "\n3\n" | python port_scanner.py --common --workers 200 --timeout 0.3

# Both protocols
printf "\n3\n" | python port_scanner.py --common --timeout 0.3

# JSON for diffing between runs (stdout is only the JSON array)
printf "127.0.0.1\n" | python port_scanner.py --common --json | jq -r '.[].port'

# Stop the whole scan after 30 seconds
printf "\n1\n" | python port_scanner.py --start 1 --end 65535 --budget 30 --no-progress
```

### Options

```
usage: port_scanner.py [-h] [--common] [--start START] [--end END]
                       [--workers WORKERS] [--timeout TIMEOUT] [--budget BUDGET]
                       [--udp] [--banner] [--no-progress] [--json]

options:
  --common           Scan common ports only (39 ports)
  --start START      Starting port (default: 1)
  --end END          Ending port (default: 65535)
  --workers WORKERS  Concurrent workers (default: 100)
  --timeout TIMEOUT  Socket timeout in seconds (default: 1)
  --budget BUDGET    Total seconds for the whole scan; ports with no time left
                     are reported as closed (default: 0 = no limit)
  --udp              Scan UDP only, skip interactive prompt (timeout = open|filtered)
  --banner           Grab banners from open TCP ports
  --no-progress      Disable progress indicator
  --json             Print a JSON array on stdout; headers and progress go to stderr
```

## How It Works

1. **Parse args** -> **Prompt IP** (`port_scanner.py:398`) -> `socket.gethostbyname()` (`port_scanner.py:447`)
2. **Select ports** (`port_scanner.py:461`): `COMMON_PORTS` or `range(start, end+1)`
3. **Select protocol** (`port_scanner.py:476`): interactive unless `--udp` set
4. **Scan** (`port_scanner.py:512`): `executor.submit(scan_port|scan_udp_port)` per port; TCP uses `connect_ex()==0`, UDP sends `b"\x00"` and treats `timeout` as `open|filtered`, `ConnectionResetError`/`WSAECONNRESET` as closed (`port_scanner.py:155`)
5. **Banners** (`port_scanner.py:262`): re-connects to open TCP ports if `--banner`
6. **Save** -> `open_ports.txt`:
   - Single protocol: `Port 5432: PostgreSQL`
   - Both: `Port 5432/TCP: PostgreSQL` / `Port 123/UDP: NTP` (`port_scanner.py:531`)
7. **Summary** printed sorted (`port_scanner.py:557`)

## Output

Console:
```
=======================================================
TCP PORT SCANNER
=======================================================
Target : 127.0.0.1
IP     : 127.0.0.1
Mode   : Common ports (TCP)
Workers: 100
Timeout: 1s
=======================================================

Scanning TCP...
--------------------------------------------------
Progress: 39/39 (100%) - Found 1 open
[OPEN] Port 5432: PostgreSQL

=======================================================
SCAN COMPLETE
=======================================================
Found 1 open port(s):

Port 5432: PostgreSQL

Results saved to: open_ports.txt
=======================================================
```

JSON (`--json`), one object per open port:
```
[
  {
    "port": 5432,
    "protocol": "tcp",
    "state": "open",
    "service": "PostgreSQL",
    "banner": null
  }
]
```
UDP ports are reported with `"state": "open|filtered"`, since a UDP timeout is
not proof that anything is listening.

File `open_ports.txt`:
```
Port 5432: PostgreSQL
```
or with `--banner`:
```
Port 5432: PostgreSQL - "SSH-2.0-OpenSSH_8.0"
```

## Project Structure

```
port-checker/
├── port_scanner.py   # main scanner
├── open_ports.txt    # last scan results (generated)
└── README.md
```

## Notes

- **Budget and Ctrl-C**: `--budget` gives the whole scan one deadline. Ports
  still queued when it passes are never started, and a worker that starts after
  the deadline returns immediately as closed. Ctrl-C drops the queued ports and
  exits within one connect timeout, instead of finishing the rest of the sweep.

- **UDP**: connectionless; `timeout` as `open|filtered` is heuristic and may yield false positives. Closed ports rely on ICMP unreachable (`port_scanner.py:184`).
- **Banners**: TCP-only, best-effort. Truncated to 120 chars, first line only.
- **Firewall**: Many systems filter ICMP or rate-limit; use lower `--workers` and higher `--timeout` on remote hosts.

## License

MIT
