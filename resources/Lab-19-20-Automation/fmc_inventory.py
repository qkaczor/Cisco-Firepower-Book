#!/usr/bin/env python3
("Read-only FMC inventory (except required authentication POST). "
 "No deploy or policy change.")
import argparse, getpass, json, os, sys
from pathlib import Path
from urllib.parse import urlparse
import requests


def inventory(base, username, password, ca=True, session=None):
    p = urlparse(base)
    if (p.scheme != 'https' or not p.hostname or p.username
            or p.password or p.query or p.fragment
            or p.path not in ('', '/')):
        raise ValueError(
            'Provide only an HTTPS FMC origin, e.g. https://fmc.lab.test')
    base = base.rstrip('/')
    client = session or requests.Session()
    r = client.post(
        base + '/api/fmc_platform/v1/auth/generatetoken',
        auth=(username, password), verify=ca, timeout=30,
        allow_redirects=False)
    r.raise_for_status()
    if r.status_code not in (200, 204):
        raise RuntimeError('Unexpected authentication status')
    token, domain = (r.headers.get('X-auth-access-token'),
                     r.headers.get('DOMAIN_UUID'))
    if not token or not domain:
        raise RuntimeError('Missing token or domain UUID; '
                           'inspect API Explorer for the release')
    from uuid import UUID
    domain = str(UUID(domain))
    prefix = base + '/api/fmc_config/v1/domain/' + domain
    result = {}
    for key, path in [('networks', '/object/networks'),
                      ('hosts', '/object/hosts'),
                      ('access_policies', '/policy/accesspolicies')]:
        offset = 0
        items = []
        seen = set()
        for page in range(1000):
            resp = client.get(
                prefix + path,
                headers={'X-auth-access-token': token},
                params={'offset': offset, 'limit': 100},
                verify=ca, timeout=30, allow_redirects=False)
            if resp.status_code != 200:
                resp.raise_for_status()
                raise RuntimeError('Unexpected response status')
            data = resp.json()
            chunk = data.get('items', [])
            if not isinstance(chunk, list):
                raise ValueError('Invalid items array')
            for x in chunk:
                if 'id' not in x or x['id'] in seen:
                    raise ValueError('Missing or repeated object ID; '
                                     'inventory incomplete')
                seen.add(x['id'])
                items.append({k: x[k] for k in ('id', 'name', 'type')
                              if k in x})
            paging = data.get('paging') or {}
            count = paging.get('count')
            nxt = paging.get('next')
            if nxt and not chunk:
                raise RuntimeError('Empty page with continuation')
            if (not nxt and (not isinstance(count, int)
                             or len(items) >= count)
                    and len(chunk) < 100):
                break
            if not nxt and isinstance(count, int) and len(items) >= count:
                break
            if not chunk:
                raise RuntimeError(
                    'Pagination ended before expected count')
            offset += len(chunk)
        else:
            raise RuntimeError('Page limit reached; inventory incomplete')
        result[key] = items
    return {'domain_uuid': domain, 'objects': result,
            'mode': 'read-only inventory; no deployment'}


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('fmc')
    a.add_argument('--username', required=True)
    a.add_argument('--ca-bundle')
    a.add_argument('--output', default='fmc_inventory.json')
    x = a.parse_args()
    data = inventory(x.fmc, x.username,
                     getpass.getpass('FMC password: '),
                     x.ca_bundle or True)
    out = Path(x.output)
    if out.exists():
        raise FileExistsError('Refusing to overwrite ' + str(out))
    with out.open('x') as f:
        json.dump(data, f, indent=2)
        f.write('\n')
    print('Inventory saved to', out, '— treat as confidential.')


if __name__ == '__main__':
    main()
