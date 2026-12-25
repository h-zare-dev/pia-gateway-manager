"""Install a private Xray copy. No changes to Docker or host Xray."""
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from layout import ROOT, load_config

API = 'https://api.github.com/repos/XTLS/Xray-core/releases/'
ARCH = {'x86_64':'64', 'aarch64':'arm64-v8a'}


def download(url, path):
    if url.startswith(API) and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('GH_TOKEN'):
        # Use the runner's read-only API quota for metadata only. Never send
        # credentials to release storage or include them in curl arguments.
        with path.open('wb') as output:
            subprocess.run(['gh','api',url],stdout=output,check=True,timeout=60)
        return
    subprocess.run(['curl','-q','-fsSL','--proto','=https','--proto-redir','=https',
                    '--max-time','180','--retry','2','-o',str(path),url],check=True)


def verify(path, digest):
    if not re.fullmatch('sha256:[0-9a-f]{64}',digest or ''):
        raise RuntimeError('No valid SHA-256 release digest')
    if hashlib.sha256(path.read_bytes()).hexdigest()!=digest[7:]:
        raise RuntimeError('Xray archive digest mismatch')


def version(path):
    line = subprocess.check_output([str(path),'version'],timeout=10,text=True).splitlines()[0]
    if not line.startswith('Xray '):
        raise RuntimeError('unexpected executable')
    return line.split()[1]


def install():
    target = ROOT/'xray'
    if target.is_symlink():
        raise RuntimeError('Refusing symlink')
    if target.exists():
        print('Keeping Xray',version(target))
        return
    with tempfile.TemporaryDirectory(dir=ROOT,prefix='.install-') as tmp:
        tmp = Path(tmp)
        local = os.environ.get('XRAY_SOURCE')
        binary = tmp/'xray'
        if local:
            shutil.copyfile(local,binary)
            expected = version(local)
        else:
            # The latest release removed settings.servers. Choose a known
            # matching validation binary without replacing an installed one.
            cfg = load_config() if (ROOT/'config.local.json').exists() else {}
            fmt = (cfg.get('routing') or {}).get('shadowsocks_format','legacy')
            tag = os.environ.get('XRAY_RELEASE','v26.12.22' if fmt=='flat' else 'v26.11.9')
            if tag!='latest' and not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+',tag):
                raise ValueError('invalid XRAY_RELEASE')
            download(API+('latest' if tag=='latest' else 'tags/'+tag),tmp/'release')
            meta = json.loads((tmp/'release').read_text())
            if meta['draft'] or meta['prerelease'] or tag not in ('latest',meta['tag_name']):
                raise RuntimeError('Expected stable release')
            expected = meta['tag_name'].removeprefix('v')
            name = 'Xray-linux-'+ARCH[platform.machine()]+'.zip'
            asset = next(a for a in meta['assets'] if a['name']==name)
            url = asset['browser_download_url']
            if not url.startswith('https://github.com/XTLS/Xray-core/releases/download/'):
                raise RuntimeError('Unexpected asset URL')
            download(url,tmp/'archive')
            verify(tmp/'archive',asset.get('digest'))
            with zipfile.ZipFile(tmp/'archive') as z:
                binary.write_bytes(z.read('xray'))
        binary.chmod(0o700)
        if version(binary)!=expected:
            raise RuntimeError('version mismatch')
        binary.replace(target)
        print('Installed Xray',expected)


if __name__=='__main__':
    os.umask(0o077)
    install()
