# Netmon 4.0.0

Linux network telemetry and forensics observatory. Python 3.10+, standard library only, GPLv3. No root privileges normally required. The default presentation returns to the original framed, scrolling interface table; detailed inspection and graphs are optional.

## Usage

```bash
python3 main.py
python3 main.py -i 2 -n 10
python3 main.py --iface enp1s0 --details
python3 main.py --live --graphs
python3 main.py --once --all --details
python3 main.py --once --sockets --softnet --json
python3 main.py --jsonl > telemetry.jsonl
python3 main.py -n 10 --csv > traffic.csv
python3 main.py --once --all --save baseline.json
python3 main.py --once --compare baseline.json --json
```

## Telemetry

Native procfs, sysfs and rtnetlink provide interface counters, addresses, routes, neighbours, queues, protocol statistics and link metadata. Details add driver, master, flags, NUMA node, transmit queue length and additional sysfs counters. Socket statistics are kernel gauges and counters, not a connection inventory. Softnet statistics expose processed, dropped and time-squeeze values per procfs row (not a guaranteed CPU identifier).

Rates use monotonic elapsed time. Missing counters and resets invalidate the interval rather than manufacturing traffic. The first snapshot has no rate baseline. Table error/drop columns are interval deltas; cumulative counters remain in details and exports. Wide terminals display individual RX/TX errors, drops and packet rates; smaller terminals use compact or stacked layouts. `--header-every` controls repeated headings, `--no-color` disables ANSI colors, and `--live` opts into screen clearing. `--scroll` overrides clearing. `--graphs` shows bounded rolling history, averages and peaks.

## Limitations

The collectors are not atomic across kernel interfaces. Metadata is cached by default for ten seconds. Interface identity uses index, name and MAC, so reuse with identical identity between samples cannot be detected. Route multipath nexthops are not decoded. Snapshot comparisons cover interface metadata and counters, not full topology. Protocol deltas exclude known gauges but may include other non-counter fields. Optional collectors increase overhead; no thermal or performance benchmark on physical hardware has been performed. JSON schema version is 4; CSV retains the version 3 schema. Very narrow terminals truncate individual labels or values; structured output preserves full values. `--all` enables extended collectors but not the optional graphs or details presentation.

## License

GNU General Public License version 3; see LICENSE.
