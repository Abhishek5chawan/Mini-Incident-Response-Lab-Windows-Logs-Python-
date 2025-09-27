#!/usr/bin/env python3
# Simple analysis: detect IPs with > N failed logons within a short window
import csv, sys, datetime, collections

def load_logs(path):
    rows = []
    with open(path) as f:
        reader = csv.DictReader(f)
        for r in reader:
            rows.append(r)
    return rows

def detect_bruteforce(rows, threshold=3):
    counts = collections.Counter()
    for r in rows:
        msg = r.get('message','')
        if '4625' in r.get('eventid','') or 'failed' in msg.lower():
            # crude parse IP
            parts = msg.split('IP:')
            if len(parts) > 1:
                ip = parts[1].split(',')[0].strip()
                counts[ip] += 1
    return [ (ip,c) for ip,c in counts.items() if c >= threshold ]

if __name__ == '__main__':
    rows = load_logs('../logs/windows_export.csv')
    findings = detect_bruteforce(rows)
    with open('findings.csv','w') as out:
        out.write('ip,count\n')
        for ip,c in findings:
            out.write(f"{ip},{c}\n")
    print('Findings written to findings.csv')
