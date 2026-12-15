from fmc_inventory import inventory
from uuid import UUID

class R:
    def __init__(self, body=None, headers=None, status=200):
        self._body = body
        self.headers = headers or {}
        self.status_code = status
    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(str(self.status_code))
    def json(self):
        return self._body

class Mock:
    def __init__(self):
        self.calls = []
    def post(self, url, **kw):
        assert kw['verify'] is True and not kw['allow_redirects']
        self.calls.append(('POST', url))
        return R(headers={
            'X-auth-access-token': 'mock-token',
            'DOMAIN_UUID': '12345678-1234-1234-1234-123456789abc'},
            status=204)
    def get(self, url, **kw):
        self.calls.append(('GET', url))
        assert (kw['headers']['X-auth-access-token'] == 'mock-token'
                and kw['verify'] is True)
        if url.endswith('/networks'):
            if kw['params']['offset'] == 0:
                return R({'items': [{'id': 'n1', 'name': 'lab-net',
                                     'type': 'Network'}],
                          'paging': {'count': 2, 'next': ['placeholder']}})
            return R({'items': [{'id': 'n2', 'name': 'lab-dmz',
                                 'type': 'Network'}],
                      'paging': {'count': 2}})
        return R({'items': [], 'paging': {'count': 0}})

m = Mock()
out = inventory('https://fmc.lab.test', 'student', 'fake', session=m)
assert len(out['objects']['networks']) == 2 and len(m.calls) == 5
assert all(method == 'GET' for method, _ in m.calls[1:])
assert 'mock-token' not in str(out) and 'fake' not in str(out)
try:
    inventory('http://fmc.lab.test', 'a', 'b', session=m)
    raise AssertionError('TLS required')
except ValueError:
    pass
print('PASS: mock authentication, pagination, read-only retrieval, '
      'secret exclusion, HTTPS enforcement. No live FMC contacted.')
