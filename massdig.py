#!/usr/bin/env python3
"""Bulk DNS inventory using dig; Python standard library only."""
import argparse
import csv
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

TYPES = ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA', 'DS')
FIELDS = ('Domain', 'DNS_Status', 'A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA', 'DS', 'DMARC', 'Error')
DOMAIN_RE = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$', re.I)
STATUS_RE = re.compile(r'\bstatus:\s*([A-Z]+)', re.I)

def lookup(domain, rtype, server, timeout):
    cmd = ['dig', '+time=2', '+tries=1', '+noall', '+comments', '+answer']
    if server:
        cmd.append('@' + server)
    cmd.extend([domain, rtype])
    try:
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 'TIMEOUT', '', 'timeout'
    except OSError as exc:
        return 'ERROR', '', str(exc)
    match = STATUS_RE.search(result.stdout)
    status = match.group(1).upper() if match else 'UNKNOWN'
    values = []
    for line in result.stdout.splitlines():
        if not line or line.startswith(';'):
            continue
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[3].upper() == rtype:
            values.append(parts[4])
    error = result.stderr.strip() if result.returncode else ''
    if result.returncode and status == 'UNKNOWN':
        status = 'ERROR'
    return status, '; '.join(values), error

def main():
    parser = argparse.ArgumentParser(description='Bulk dig TXT input to CSV output')
    parser.add_argument('input', type=Path, help='One domain per line')
    parser.add_argument('-o', '--output', type=Path, default=Path('dns_results.csv'))
    parser.add_argument('--server', help='Optional resolver or authoritative DNS server IP/hostname')
    parser.add_argument('--delay', type=float, default=0.2, help='Seconds between domains (default: 0.2)')
    parser.add_argument('--timeout', type=float, default=6, help='Per dig timeout in seconds (default: 6)')
    args = parser.parse_args()
    if not shutil.which('dig'):
        parser.error('dig not found. Install: sudo apt install dnsutils')
    if args.delay < 0 or args.timeout <= 0:
        parser.error('--delay must be >= 0 and --timeout must be > 0')
    try:
        lines = args.input.read_text(encoding='utf-8-sig').splitlines()
    except OSError as exc:
        parser.error(str(exc))
    domains = list(dict.fromkeys(line.strip().lower().rstrip('.') for line in lines if line.strip() and not line.lstrip().startswith('#')))
    if not domains:
        parser.error('Input file has no domains')
    try:
        with args.output.open('w', newline='', encoding='utf-8') as handle:
            writer = csv.DictWriter(handle, fieldnames=FIELDS)
            writer.writeheader()
            for index, domain in enumerate(domains, 1):
                row = {key: '' for key in FIELDS}
                row['Domain'] = domain
                if not DOMAIN_RE.fullmatch(domain):
                    row['DNS_Status'] = 'INVALID'
                    row['Error'] = 'Invalid domain syntax'
                else:
                    errors = []
                    for rtype in TYPES:
                        status, value, error = lookup(domain, rtype, args.server, args.timeout)
                        row[rtype] = value
                        if rtype == 'SOA':
                            row['DNS_Status'] = status
                        if error:
                            errors.append(f'{rtype}: {error}')
                    _, row['DMARC'], error = lookup('_dmarc.' + domain, 'TXT', args.server, args.timeout)
                    if error:
                        errors.append('DMARC: ' + error)
                    row['Error'] = ' | '.join(errors)
                writer.writerow(row)
                handle.flush()
                print(f'[{index}/{len(domains)}] {domain}: {row["DNS_Status"]}', flush=True)
                if index < len(domains):
                    time.sleep(args.delay)
    except OSError as exc:
        print(f'Cannot write output: {exc}', file=sys.stderr)
        return 1
    print(f'Saved: {args.output}')
    return 0

if __name__ == '__main__':
    sys.exit(main())
