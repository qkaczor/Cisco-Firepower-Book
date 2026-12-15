#!/usr/bin/env python3
("Compare only summary fields in two same-domain FMC inventory exports; "
 "no network I/O.")
import json, sys
from pathlib import Path


def compare(a, b):
    if not a.get('domain_uuid') or a['domain_uuid'] != b.get('domain_uuid'):
        raise ValueError('Different or missing domain UUID')
    if set(a['objects']) != set(b['objects']):
        raise ValueError('Different inventory scopes')

    def index(rows):
        out = {}
        for x in rows:
            if 'id' not in x or x['id'] in out:
                raise ValueError('Missing or duplicate object ID')
            out[x['id']] = x
        return out

    result = {}
    for typ in sorted(a['objects']):
        old = index(a['objects'][typ])
        new = index(b['objects'][typ])
        result[typ] = {
            'added': [new[i] for i in sorted(new.keys() - old.keys())],
            'removed': [old[i] for i in sorted(old.keys() - new.keys())],
            'changed': [
                {'before': old[i], 'after': new[i]}
                for i in sorted(old.keys() & new.keys()) if old[i] != new[i]
            ]}
    return result


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Usage: inventory_diff.py before.json after.json')
    print(json.dumps(compare(*[json.loads(Path(p).read_text())
                               for p in sys.argv[1:]]), indent=2))
