#!/usr/bin/env python3
from __future__ import annotations

import argparse
import collections
import csv
import json
import math
import logging
import tempfile
import os
import shutil
import signal
import socket
import struct
import sys
import time
import unicodedata
from pathlib import Path
VERSION = '4.0.0'
FIELDS = ('rx_bytes', 'rx_packets', 'rx_errs', 'rx_drop', 'tx_bytes', 'tx_packets', 'tx_errs', 'tx_drop')
STOP = False


def stop(*_) -> None:
    global STOP
    STOP = True


def read(path) -> str | None:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def integer(path) -> int | None:
    try:
        return int(read(path))
    except (ValueError, TypeError):
        return None


def safe(s) -> str:
    return ''.join((c if not unicodedata.category(c).startswith('C') else '?' for c in str(s)))


def attrs(data) -> collections.abc.Iterator:
    pos = 0
    while pos + 4 <= len(data):
        size, kind = struct.unpack_from('=HH', data, pos)
        if size < 4 or pos + size > len(data):
            raise ValueError('invalid netlink attribute')
        yield (kind & 16383, data[pos + 4:pos + size])
        pos += size + 3 & ~3


def dump(kind, payload, expected) -> list[bytes]:
    result = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.settimeout(2)
        sock.bind((0, 0))
        sock.sendto(struct.pack('=IHHII', 16 + len(payload), kind, 769, 1, 0) + payload, (0, 0))
        while True:
            data, _, flags, sender = sock.recvmsg(1048576)
            if flags & socket.MSG_TRUNC or sender[0] != 0:
                raise OSError('invalid netlink response')
            pos = 0
            while pos + 16 <= len(data):
                size, typ, fl, seq, _ = struct.unpack_from('=IHHII', data, pos)
                if size < 16 or pos + size > len(data):
                    raise ValueError('invalid netlink message')
                body = data[pos + 16:pos + size]
                pos += size + 3 & ~3
                if seq != 1:
                    continue
                if fl & 16:
                    raise OSError('interrupted netlink dump')
                if typ == 4:
                    raise OSError('netlink overrun')
                if typ == 3:
                    if len(body) >= 4 and struct.unpack_from('=i', body)[0]:
                        raise OSError('netlink dump failed')
                    return result
                if typ == 2:
                    err = struct.unpack_from('=i', body)[0]
                    if err:
                        raise OSError(-err, os.strerror(-err))
                elif typ == expected:
                    result.append(body)


def addresses() -> dict:
    out = collections.defaultdict(list)
    for body in dump(22, struct.pack('=BBBBI', 0, 0, 0, 0, 0), 20):
        family, prefix, flags, scope, index = struct.unpack_from('=BBBBI', body)
        a = dict(attrs(body[8:]))
        raw = a.get(2, a.get(1))
        if raw and family in (socket.AF_INET, socket.AF_INET6):
            out[index].append({'address': socket.inet_ntop(family, raw), 'prefix': prefix, 'scope': scope})
    return out


def counters() -> dict | None:
    raw = read('/proc/net/dev')
    if raw is None:
        return None
    out = {}
    for line in raw.splitlines()[2:]:
        if ':' not in line:
            continue
        name, values = line.rsplit(':', 1)
        try:
            v = list(map(int, values.split()))
            out[name.strip()] = dict(zip(FIELDS, [v[i] for i in (0, 1, 2, 3, 8, 9, 10, 11)]))
        except (ValueError, IndexError):
            continue
    return out


def snapshot(selected, cache, ttl) -> dict:
    stats = counters()
    now = time.monotonic()
    links = socket.if_nameindex()
    if now - cache.get('time', -1e+20) >= ttl or links != cache.get('links'):
        try:
            addr = addresses()
            addr_error = None
        except (OSError, ValueError, struct.error) as e:
            addr = {}
            addr_error = str(e)
        meta = {}
        for idx, name in links:
            p = Path('/sys/class/net') / name
            speed = integer(p / 'speed')
            kind = 'loopback' if name == 'lo' else 'bridge' if (p / 'bridge').exists() else 'virtual' if '/virtual/' in os.path.realpath(p) else 'device'
            meta[idx] = {'name': name, 'ifindex': idx, 'mac': read(p / 'address'), 'mtu': integer(p / 'mtu'), 'speed_mbps': speed if speed and speed > 0 else None, 'duplex': read(p / 'duplex'), 'kind': kind, 'addresses': addr.get(idx) if addr_error else addr.get(idx, [])}
        cache.update(time=now, links=links, meta=meta, address_error=addr_error)
    rows = []
    for idx, name in links:
        if selected and name not in selected:
            continue
        p = Path('/sys/class/net') / name
        row = dict(cache['meta'][idx])
        row['mac'] = read(p / 'address')
        row.update(state=read(p / 'operstate') or 'unknown', carrier=integer(p / 'carrier'), counters=stats.get(name) if stats is not None else None)
        rows.append(row)
    return {'timestamp': time.time(), 'monotonic': now, 'interfaces': rows, 'address_error': cache.get('address_error'), 'counter_error': stats is None}


def analyze(cur, prev, history, limit) -> dict:
    old = {r['ifindex']: r for r in prev['interfaces']} if prev else {}
    elapsed = cur['monotonic'] - prev['monotonic'] if prev else 0
    events = []
    active = set()
    for r in cur['interfaces']:
        idx = r['ifindex']
        active.add(idx)
        p = old.get(idx)
        a, b = (r['counters'], p['counters'] if p else None)
        status = 'baseline'
        rates = None
        delta = None
        if p and (p['name'], p['mac']) != (r['name'], r['mac']):
            status = 'identity-change'
        elif a is None or (p and b is None):
            status = 'unavailable'
        elif p and a is not None and (b is not None) and (elapsed > 0):
            if any((a[k] < b[k] for k in FIELDS)):
                status = 'counter-reset'
            else:
                status = 'ok'
                delta = {k: a[k] - b[k] for k in FIELDS}
                rates = {k: v / elapsed for k, v in delta.items()}
        if status != 'ok':
            history.pop(idx, None)
        if rates is not None:
            h = history.setdefault(idx, collections.deque(maxlen=limit))
            h.append((rates['rx_bytes'], rates['tx_bytes'], elapsed))
        h = history.get(idx, [])
        r.update(status=status, delta=delta, rates=rates, history=list(h), average_rx=sum((x[0] * x[2] for x in h)) / sum((x[2] for x in h)) if h else None, peak_rx=max((x[0] for x in h), default=None), average_tx=sum((x[1] * x[2] for x in h)) / sum((x[2] for x in h)) if h else None, peak_tx=max((x[1] for x in h), default=None))
        if prev and (not p):
            events.append(f"{r['name']}: appeared")
        if p and p['carrier'] != r['carrier']:
            events.append(f"{r['name']}: carrier {p['carrier']} -> {r['carrier']}")
        if status in ('counter-reset', 'identity-change'):
            events.append(f"{r['name']}: {status}")
    for idx in old.keys() - active:
        history.pop(idx, None)
        events.append(f"{old[idx]['name']}: disappeared")
    cur.update(elapsed=elapsed, events=events)
    return cur


def rate(v) -> str:
    if v is None:
        return 'n/a'
    for unit in ('B/s', 'KiB/s', 'MiB/s', 'GiB/s', 'TiB/s'):
        if v < 1024 or unit == 'TiB/s':
            return f'{v:.1f} {unit}'
        v /= 1024


def spark(values, width=24) -> str:
    values = values[-width:]
    peak = max(values, default=0)
    return ''.join(('▁▂▃▄▅▆▇█'[min(7, int(v / peak * 7))] if peak else '▁' for v in values))


def terminal_color(text: str, code: str, enabled: bool) -> str:
    return f'\x1b[{code}m{text}\x1b[0m' if enabled else text


def format_cell(value, width: int, right: bool=False) -> str:
    text = safe(value)
    if len(text) > width:
        text = text[:max(0, width - 1)] + '…'
    return text.rjust(width) if right else text.ljust(width)


def format_packets(value) -> str:
    if value is None:
        return '-'
    return f'{value:.1f}' if value < 1000 else f'{value / 1000:.1f}k'


def interface_address(row: dict) -> str:
    addresses = row.get('addresses') or []
    return next((a['address'] for a in addresses if ':' not in a['address']), '-')


def render(s: dict, args: argparse.Namespace) -> None:
    width = max(12, shutil.get_terminal_size((126, 30)).columns)
    color = sys.stdout.isatty() and (not args.no_color) and ('NO_COLOR' not in os.environ) and (os.environ.get('TERM') != 'dumb')
    if args.live and not args.scroll and sys.stdout.isatty() and (not args.once):
        print('\x1b[H\x1b[2J', end='')

    def border(left, right):
        print(terminal_color(left + '─' * (width - 2) + right, '90', color))

    def framed(text, code=''):
        print('│ ' + terminal_color(format_cell(text, width - 4), code, color and bool(code)) + ' │')

    def section(title):
        border('┌', '┐')
        framed(title, '96')
        border('├', '┤')

    def end():
        border('└', '┘')
    columns = [('IFACE', 15), ('STATE', 14), ('IPv4', 15), ('RX RATE', 12), ('TX RATE', 12), ('RX PPS', 9), ('TX PPS', 9), ('RX ERR', 8), ('TX ERR', 8), ('RX DRP', 8), ('TX DRP', 8)]
    if width < 135:
        columns = [('IFACE', 15), ('STATE', 14), ('RX RATE', 12), ('TX RATE', 12), ('ERR Δ', 8), ('DROP Δ', 8)]
    if width < 78:
        columns = [('IFACE', 15), ('RX RATE', 12), ('TX RATE', 12)]

    def table_line(values):
        return ' '.join((format_cell(values.get(name, '-'), size, name not in ('IFACE', 'STATE', 'IPv4')) for name, size in columns))
    show_header = not args.no_header and (args.live or s['iteration'] == 1 or (s['iteration'] - 1) % args.header_every == 0)
    if show_header:
        section(f"NETMON {VERSION} | {time.strftime('%Y-%m-%d %H:%M:%S')} | sample {s['iteration']} | {s['elapsed']:.2f}s")
        if width >= 46:
            framed(table_line({name: name for name, _ in columns}))
            border('├', '┤')
    elif not args.no_header:
        border('┌', '┐')
    for row in s['interfaces']:
        rates = row['rates'] or {}
        delta = row['delta'] or {}
        values = {'IFACE': row['name'], 'STATE': row['state'], 'IPv4': interface_address(row), 'RX RATE': rate(rates.get('rx_bytes')), 'TX RATE': rate(rates.get('tx_bytes')), 'RX PPS': format_packets(rates.get('rx_packets')), 'TX PPS': format_packets(rates.get('tx_packets')), 'RX ERR': delta.get('rx_errs', '-'), 'TX ERR': delta.get('tx_errs', '-'), 'RX DRP': delta.get('rx_drop', '-'), 'TX DRP': delta.get('tx_drop', '-'), 'ERR Δ': sum((delta[k] for k in ('rx_errs', 'tx_errs'))) if delta else '-', 'DROP Δ': sum((delta[k] for k in ('rx_drop', 'tx_drop'))) if delta else '-'}
        code = '92' if row['state'] == 'up' else '93' if row['state'] == 'unknown' else '91'
        if width < 46:
            for key in ('IFACE', 'STATE', 'RX RATE', 'TX RATE', 'ERR Δ', 'DROP Δ'):
                framed(f'{key}: {values[key]}', code if key == 'IFACE' else '')
        else:
            framed(table_line(values), code)
        if row['status'] != 'ok':
            framed(f"  sample: {row['status']}", '93')
    if not s['interfaces']:
        framed('No matching interfaces', '93')
    if not args.no_header:
        end()
    if args.details or args.graphs:
        for row in s['interfaces']:
            section(f"INTERFACE DETAILS / {row['name']}")
            if args.details:
                for key in ('ifindex', 'state', 'carrier', 'kind', 'mtu', 'mac', 'speed_mbps', 'duplex', 'driver', 'master', 'tx_queue_len', 'flags', 'numa_node'):
                    framed(f'{key:<16}: {row.get(key)}')
                for address in row['addresses'] or []:
                    framed(f"address         : {address['address']}/{address['prefix']} scope={address['scope']}")
                for key, value in (row['counters'] or {}).items():
                    framed(f'{key:<16}: {value}')
                for key, value in row.get('extended_counters', {}).items():
                    framed(f'{key:<24}: {value}')
            if args.graphs:
                for direction in ('rx', 'tx'):
                    framed(f"{direction.upper()} AVG {rate(row['average_' + direction])}  PEAK {rate(row['peak_' + direction])}")
                    index = 0 if direction == 'rx' else 1
                    framed(spark([x[index] for x in row['history']], max(1, width - 4)), '96' if index == 0 else '94')
            end()
    for event in s['events']:
        print(terminal_color(safe(event), '93', color))
    if s['address_error']:
        print('Address collection unavailable', file=sys.stderr)
    if s['counter_error']:
        print('Counter collection unavailable', file=sys.stderr)
    sys.stdout.flush()


def extended_link_metadata(name: str) -> dict:
    path = Path('/sys/class/net') / name
    result = {}
    for key in ('tx_queue_len', 'numa_node'):
        result[key] = integer(path / ('device/numa_node' if key == 'numa_node' else key))
    result['flags'] = read(path / 'flags')
    for key, relative in (('driver', 'device/driver'), ('master', 'master')):
        link = path / relative
        result[key] = link.resolve().name if link.is_symlink() else None
    return result


def extended_link_counters(name: str) -> dict:
    path = Path('/sys/class/net') / name / 'statistics'
    result = {}
    for entry in sorted(path.glob('*')):
        if entry.name not in FIELDS:
            value = integer(entry)
            if value is not None:
                result[entry.name] = value
    return result


def socket_summary() -> dict:
    result = {}
    for filename in ('sockstat', 'sockstat6'):
        raw = read('/proc/net/' + filename)
        if raw is None:
            continue
        for line in raw.splitlines():
            name, _, tail = line.partition(':')
            parts = tail.split()
            try:
                result[name] = {key: int(value) for key, value in zip(parts[::2], parts[1::2])}
            except ValueError:
                continue
    return result


def softnet_summary() -> dict:
    raw = read('/proc/net/softnet_stat')
    if raw is None:
        return {'available': False, 'cpus': []}
    rows = []
    for index, line in enumerate(raw.splitlines()):
        try:
            values = [int(value, 16) for value in line.split()]
            rows.append({'row': index, 'processed': values[0], 'dropped': values[1], 'time_squeeze': values[2]})
        except (ValueError, IndexError):
            continue
    return {'available': True, 'cpus': rows}


def protocol() -> dict:
    result = {}
    for path in ('/proc/net/snmp', '/proc/net/netstat'):
        raw = read(path)
        if raw is None:
            continue
        lines = raw.splitlines()
        for a, b in zip(lines[::2], lines[1::2]):
            keys = a.split()
            vals = b.split()
            if keys and vals and (keys[0] == vals[0]) and (len(keys) == len(vals)):
                try:
                    result[keys[0].rstrip(':')] = dict(zip(keys[1:], map(int, vals[1:])))
                except ValueError:
                    pass
    return result


def ip_address(family, raw) -> str | None:
    if raw is None:
        return None
    if family not in (socket.AF_INET, socket.AF_INET6):
        return raw.hex()
    return socket.inet_ntop(family, raw)


def u32(raw) -> int | None:
    return struct.unpack_from('=I', raw)[0] if raw and len(raw) >= 4 else None


def routes() -> list[dict]:
    rows = []
    for body in dump(26, bytes(12), 24):
        family, dstlen, srclen, tos, table, proto, scope, kind, flags = struct.unpack_from('=BBBBBBBBI', body)
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        a = dict(attrs(body[12:]))
        rows.append(dict(family=family, destination=ip_address(family, a.get(1)) or ('0.0.0.0' if family == 2 else '::'), prefix=dstlen, source=ip_address(family, a.get(2)), source_prefix=srclen, gateway=ip_address(family, a.get(5)), ifindex=u32(a.get(4)), metric=u32(a.get(6)), table=u32(a.get(15)) if 15 in a else table, protocol=proto, scope=scope, type=kind, flags=flags, multipath=12 in a))
    return rows


def neighbours() -> list[dict]:
    rows = []
    for body in dump(30, bytes(12), 28):
        family, _, _, index, state, flags, kind = struct.unpack_from('=BBHiHBB', body)
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        a = dict(attrs(body[12:]))
        rows.append(dict(family=family, ifindex=index, address=ip_address(family, a.get(1)), lladdr=a[2].hex(':') if 2 in a else None, state=state, flags=flags, type=kind))
    return rows


def queues(name) -> list[dict]:
    rows = []
    for p in sorted((Path('/sys/class/net') / name / 'queues').glob('*')):
        row = {'name': p.name}
        for key in ('rps_cpus', 'rps_flow_cnt', 'xps_cpus', 'xps_rxqs', 'tx_maxrate'):
            value = read(p / key)
            if value is not None:
                row[key] = value
        for key in ('limit', 'inflight', 'limit_min', 'limit_max', 'hold_time'):
            value = integer(p / 'byte_queue_limits' / key)
            if value is not None:
                row['bql_' + key] = value
        rows.append(row)
    return rows


def protocol_delta(current, previous) -> dict:
    out = {}
    for group, values in current.items():
        old = previous.get(group, {})
        out[group] = {k: v - old[k] if k in old and v >= old[k] else None for k, v in values.items() if k not in ('CurrEstab', 'Forwarding', 'DefaultTTL', 'RtoAlgorithm', 'RtoMin', 'RtoMax', 'MaxConn')}
    return out


def diagnostics(sample) -> list[dict]:
    rows = []
    for r in sample['interfaces']:
        d = r['delta'] or {}
        for key in ('rx_errs', 'tx_errs', 'rx_drop', 'tx_drop'):
            if d.get(key, 0) > 0:
                rows.append(dict(interface=r['name'], severity='warning', metric=key, delta=d[key]))
        if r['status'] in ('unavailable', 'counter-reset', 'identity-change'):
            rows.append(dict(interface=r['name'], severity='info', metric=r['status']))
    return rows


def optional_collect(fn) -> dict:
    try:
        return {'data': fn(), 'error': None}
    except (OSError, ValueError, struct.error) as e:
        logging.debug('collection failed: %s', e)
        return {'data': None, 'error': str(e)}


def save_snapshot(path, sample) -> None:
    target = Path(path)
    with tempfile.NamedTemporaryFile(mode='w', dir=target.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            json.dump(sample, f, indent=2, allow_nan=False)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)


def compare_snapshots(path, sample) -> dict:
    with open(path) as f:
        old = json.load(f)
    if not isinstance(old, dict) or not isinstance(old.get('interfaces'), list):
        raise ValueError('invalid snapshot')
    if old.get('namespace') != sample.get('namespace') or old.get('boot_id') != sample.get('boot_id'):
        raise ValueError('snapshot boot or namespace differs')
    before = {r['ifindex']: r for r in old['interfaces']}
    after = {r['ifindex']: r for r in sample['interfaces']}
    result = {'added': sorted(after.keys() - before.keys()), 'removed': sorted(before.keys() - after.keys()), 'changed': []}
    for idx in sorted(before.keys() & after.keys()):
        a, b = (before[idx], after[idx])
        changes = {k: [a.get(k), b.get(k)] for k in ('name', 'mac', 'mtu', 'state', 'carrier', 'addresses', 'speed_mbps') if a.get(k) != b.get(k)}
        x, y = (a.get('counters'), b.get('counters'))
        delta = None
        if x and y and ((a['name'], a['mac']) == (b['name'], b['mac'])) and all((y[k] >= x[k] for k in FIELDS)):
            delta = {k: y[k] - x[k] for k in FIELDS}
        result['changed'].append(dict(ifindex=idx, name=b['name'], metadata=changes, counter_delta=delta))
    return result


def main() -> None:
    p = argparse.ArgumentParser(description='Linux network telemetry observatory')
    p.add_argument('-i', '--interval', type=float, default=2)
    p.add_argument('-n', '--iterations', type=int, default=0)
    p.add_argument('--iface', action='append')
    p.add_argument('--once', action='store_true')
    p.add_argument('--details', action='store_true')
    p.add_argument('--no-header', action='store_true')
    p.add_argument('--no-color', action='store_true')
    p.add_argument('--scroll', action='store_true')
    p.add_argument('--header-every', type=int, default=15, help='repeat column headings every N samples')
    p.add_argument('--live', action='store_true')
    p.add_argument('--graphs', action='store_true')
    p.add_argument('--sockets', action='store_true')
    p.add_argument('--softnet', action='store_true')
    p.add_argument('--debug', action='store_true')
    p.add_argument('--history', type=int, default=60)
    p.add_argument('--metadata-ttl', type=float, default=10)
    p.add_argument('--routes', action='store_true')
    p.add_argument('--neighbours', action='store_true')
    p.add_argument('--queues', action='store_true')
    p.add_argument('--diagnostics', action='store_true')
    p.add_argument('--save')
    p.add_argument('--compare')
    p.add_argument('--all', action='store_true')
    p.add_argument('--protocols', action='store_true')
    p.add_argument('--version', action='version', version=VERSION)
    g = p.add_mutually_exclusive_group()
    g.add_argument('--csv', action='store_true')
    g.add_argument('--json', action='store_true')
    g.add_argument('--jsonl', action='store_true')
    a = p.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.debug else logging.WARNING)
    if a.all:
        a.routes = a.neighbours = a.queues = a.diagnostics = a.protocols = a.sockets = a.softnet = True
    if (a.save or a.compare) and (not a.once):
        p.error('--save and --compare require --once')
    if a.csv and (a.routes or a.neighbours or a.queues or a.diagnostics or a.protocols or a.compare or a.sockets or a.softnet):
        p.error('extended telemetry requires text or JSON output')
    if not math.isfinite(a.interval) or a.interval < 0.1 or (not math.isfinite(a.metadata_ttl)) or (a.metadata_ttl < 0) or (a.iterations < 0) or (not 1 <= a.history <= 10000):
        p.error('invalid interval, metadata TTL, iterations or history')
    if a.header_every < 1:
        p.error('--header-every must be positive')
    if a.json and (not a.once):
        p.error('--json requires --once; use --jsonl for streaming')
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    cache = {}
    history = {}
    selected = set(a.iface or [])
    prev = None
    count = 0
    writer = None
    if a.csv:
        writer = csv.writer(sys.stdout)
        writer.writerow(['timestamp', 'elapsed', 'iface', 'ifindex', 'state', 'status'] + list(FIELDS) + ['delta_' + k for k in FIELDS] + ['rate_' + k for k in FIELDS])
    deadline = time.monotonic()
    while not STOP:
        s = analyze(snapshot(selected, cache, a.metadata_ttl), prev, history, a.history)
        s['schema_version'] = 4
        s['iteration'] = count + 1
        if a.details:
            for row in s['interfaces']:
                row.update(extended_link_metadata(row['name']))
                row['extended_counters'] = extended_link_counters(row['name'])
        if a.sockets:
            s['sockets'] = socket_summary()
        if a.softnet:
            s['softnet'] = softnet_summary()
        s['boot_id'] = read('/proc/sys/kernel/random/boot_id')
        s['namespace'] = os.readlink('/proc/self/ns/net')
        if a.protocols:
            s['protocols'] = protocol()
            s['protocol_delta'] = protocol_delta(s['protocols'], prev.get('protocols', {}) if prev else {})
        if a.routes:
            s['routes'] = optional_collect(routes)
        if a.neighbours:
            s['neighbours'] = optional_collect(neighbours)
        if a.queues:
            for r in s['interfaces']:
                r['queues'] = queues(r['name'])
        if a.diagnostics:
            s['diagnostics'] = diagnostics(s)
        if a.compare:
            s['comparison'] = compare_snapshots(a.compare, s)
        if a.save:
            save_snapshot(a.save, s)
        if a.once or prev is not None:
            if writer:
                for r in s['interfaces']:
                    writer.writerow([s['timestamp'], s['elapsed'], r['name'], r['ifindex'], r['state'], r['status']] + [(r[group] or {}).get(k) for group in ('counters', 'delta', 'rates') for k in FIELDS])
                sys.stdout.flush()
            elif a.json or a.jsonl:
                print(json.dumps(s, indent=2 if a.json else None, allow_nan=False), flush=True)
            else:
                render(s, a)
                for key in ('protocols', 'protocol_delta', 'routes', 'neighbours', 'diagnostics', 'comparison', 'sockets', 'softnet'):
                    if key in s:
                        print(safe(key) + ': ' + json.dumps(s[key], indent=2))
                if a.queues:
                    for r in s['interfaces']:
                        print(safe(r['name']) + ': ' + json.dumps(r['queues'], indent=2))
            count += 1
            if a.once or (a.iterations and count >= a.iterations):
                break
        prev = s
        deadline += a.interval
        if deadline < time.monotonic():
            deadline = time.monotonic() + a.interval
        while not STOP and time.monotonic() < deadline:
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))
if __name__ == '__main__':
    try:
        main()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f'netmon: {e}', file=sys.stderr)
        sys.exit(1)
