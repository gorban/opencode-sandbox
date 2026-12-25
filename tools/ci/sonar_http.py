"""Child process for one bounded request to a publisher trust anchor."""

from contextlib import closing
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
import re
from runpy import run_path
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit


GITHUB_API = 'api.github.com'
SONAR = 'sonarcloud.io'
PYPI = 'files.pythonhosted.org'
WHEEL_ROOT_X86_64 = (
    'https://files.pythonhosted.org/packages/71/0b/'
    'd3bcbbc259fcced5fb67c5d78f6e7ee965f49760c14afd931e9e663a83b2/'
    'coverage-7.11.0-cp312-cp312-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl'
)
CE_URL = re.compile(
    r'https://sonarcloud\.io/api/ce/(?:'
    r'component\?component=gorban_opencode-sandbox&(?:branch=main|pullRequest=[1-9]\d{0,9})'
    r'|task\?id=[A-Za-z0-9_-]{10,90})', re.ASCII)
CE_PATHS = frozenset({'/api/ce/component', '/api/ce/task'})
CE_TOKEN = re.compile(r'[A-Za-z0-9_-]{25,128}', re.ASCII)
CE_FRAME = re.compile(rb'[A-Za-z0-9_-]{25,128}\n', re.ASCII)


def ce_url(url):
    if type(url) is not str or CE_URL.fullmatch(url) is None:
        raise ValueError('Unexpected CE request target')


def ce_credential(credential):
    try:
        if type(credential) is not str or CE_TOKEN.fullmatch(credential) is None:
            raise ValueError('Invalid CE credential')
    finally:
        credential = None


def request_limit(limit):
    if type(limit) is not int or not 0 < limit <= 2_000_000:
        raise ValueError('Invalid publisher response limit')


def ce_frame(stream):
    payload = tail = None
    try:
        payload = stream.read(129)
        tail = stream.read(1)
        if (type(payload) is not bytes or type(tail) is not bytes or tail
                or CE_FRAME.fullmatch(payload) is None):
            raise ValueError('Invalid CE credential input')
        return payload[:-1].decode('ascii')
    finally:
        stream = payload = tail = None


def ce_origin(url, parsed, credential):
    headers = None
    try:
        ce_url(url)
        if (parsed.scheme != 'https' or parsed.netloc != SONAR
                or parsed.path not in CE_PATHS or parsed.fragment
                or parsed.query != url.partition('?')[2]):
            raise ValueError('Unexpected CE request target')
        ce_credential(credential)
        headers = {'Accept': 'application/json', 'Authorization': f'Bearer {credential}'}
        return SONAR, headers
    finally:
        credential = headers = None


def api_host(host):
    if host == GITHUB_API:
        return GITHUB_API
    if host == SONAR:
        return SONAR
    raise ValueError('Unexpected publisher API host')


def origin(url, parsed, mode, credential):
    """The fixed host and extra headers for one request mode."""
    headers = None
    try:
        if mode in ('api', 'wheel') and credential is not None:
            raise ValueError('Unexpected credential for an unauthenticated request')
        if mode == 'wheel':
            wheel = run_path(str(Path(__file__).with_name('core_coverage.py')))['WHEEL']
            if url not in (wheel, WHEEL_ROOT_X86_64) or parsed.netloc != PYPI:
                raise ValueError('Unexpected coverage wheel URL')
            return PYPI, {}
        if mode == 'api':
            return api_host(parsed.netloc), {'Accept': 'application/json'}
        if mode == 'github':
            # A separate Actions token, sent only to the GitHub API origin.
            if parsed.netloc != GITHUB_API or not credential:
                raise ValueError('An authenticated request needs the GitHub API origin and a token')
            headers = {'Accept': 'application/vnd.github+json', 'Authorization': f'Bearer {credential}'}
            return GITHUB_API, headers
        if mode == 'ce':
            return ce_origin(url, parsed, credential)
        raise ValueError('Unexpected publisher request mode')
    finally:
        credential = headers = None


def request(url, limit, mode='api', credential=None):
    extra = headers = connection = response = None
    try:
        request_limit(limit)
        if mode == 'ce':
            ce_url(url)
            ce_credential(credential)
        parsed = urlsplit(url)
        path = parsed.path or '/'
        if parsed.scheme != 'https' or path.startswith('//'):
            raise ValueError('Unexpected publisher request target')
        host, extra = origin(url, parsed, mode, credential)
        headers = {'User-Agent': 'opencode-sandbox-sonar-publisher', **extra}

        # Connect to a fixed HTTPS origin and send only the path and query.
        target = f'{path}?{parsed.query}' if parsed.query else path
        with closing(HTTPSConnection(host, timeout=12)) as connection:
            connection.request('GET', target, headers=headers)
            with connection.getresponse() as response:
                if 300 <= response.status < 600:
                    raise HTTPError(url, response.status, 'Publisher API request failed', None, None)
                if response.status != 200:
                    raise ValueError('Unexpected publisher API status')
                data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError('Publisher response exceeded the byte limit')
        return data
    finally:
        credential = extra = headers = connection = response = None


def main():
    credential = None
    try:
        if len(sys.argv) != 4:
            raise ValueError('Invalid publisher request arguments')
        url, limit, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
        request_limit(limit)
        if mode == 'ce':
            ce_url(url)
            credential = ce_frame(sys.stdin.buffer)
        elif mode == 'github':
            credential = sys.stdin.readline().strip()
        sys.stdout.buffer.write(request(url, limit, mode, credential))
        return 0
    except HTTPError as error:
        # The parent uses 404 to distinguish an analysis that is still pending.
        print(error.code, file=sys.stderr)
        error.close()
        return 1
    except (HTTPException, OSError, ValueError):
        return 2
    finally:
        credential = None


if __name__ == '__main__':
    sys.exit(main())
