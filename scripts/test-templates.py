#!/usr/bin/env python3
"""LMScript templates -> pinned native lmazure SDK -> real azuresim, no mocks."""
from auth_helpers import server, request, signed, KEY, ACCOUNT
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
client = Path(sys.argv[2]).resolve()
local_engine = ROOT/'scripts/compiler/node_modules/@lmctl-ai/lmctl/bin/lmscript'
engine = os.environ.get('LMSCRIPT_BIN') or (str(local_engine) if local_engine.exists() else shutil.which('lmscript'))
if not engine:
    raise SystemExit('Set LMSCRIPT_BIN or install the pinned compiler from scripts/compiler')
# Node also runs the npm launcher portably on Windows; local mono is a JS launcher.
engine_command = ['node', str(Path(engine).resolve())]
script = ROOT/'examples/templates.lms'
env = {k:v for k,v in os.environ.items() if not k.startswith(('LMAZURE_', 'AZURE_'))}
env.update(LMAZURE_TEMPLATE_CLIENT=str(client), LMAZURE_LIVE='0', LMAZURE_ALLOW_WRITES='0')

def execute(root, mode, check=False):
    args = engine_command + (['--check'] if check else []) + [str(script), mode]
    result = subprocess.run(args, cwd=root, env=env, capture_output=True, text=True, encoding='utf-8', timeout=120)
    assert result.returncode == 0, (mode, result.stdout, result.stderr)
    assert KEY not in result.stdout + result.stderr, 'credential leaked'
    return result

with tempfile.TemporaryDirectory(prefix='azuresim-templates-') as tmp:
    root = Path(tmp)
    execute(root, 'prepare', check=True)
    assert not (root/'auth.json').exists(), 'check mode had effects'
    execute(root, 'prepare')
    config = json.loads((root/'auth.json').read_text(encoding='utf-8'))
    assert config['accounts'][ACCOUNT] == KEY
    payload = json.loads((root/'blob.json').read_text(encoding='utf-8'))
    assert payload['count'] == 3 and payload['tags'] == ['template', '雪']
    assert '${opaque}' in payload['name'], 'inserted text was rescanned'
    # Only the deliberate hostile marker may survive; no template variables may.
    for name in ['auth.json', 'blob.json', 'message.json', 'auth-probe.json']:
        rendered = (root/name).read_text(encoding='utf-8')
        assert '${' not in rendered.replace('${opaque}', ''), name
    probe = json.loads((root/'auth-probe.json').read_text(encoding='utf-8'))
    for mode in ['open', 'enforce']:
        with server(None, mode, config_path=root/'auth.json', data_dir=root/mode) as base:
            env['LMAZURE_SIM_ENDPOINT'] = base
            if mode == 'enforce': env['LMAZURE_SIM_KEY'] = KEY
            else: env.pop('LMAZURE_SIM_KEY', None)
            print(execute(root, mode).stdout.strip())
            auth = 'key' if mode == 'enforce' else None
            body = request(base, 'GET', '/'+ACCOUNT+'/template-container/payload.json', auth=auth)
            assert body == (root/'blob.json').read_bytes()
            assert (root/'download.json').read_bytes() == body
            # JSON is serialized compactly by LMScript for the queue wire body.
            expected_message = json.dumps(json.loads((root/'message.json').read_text(encoding='utf-8')),
                                          ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            assert (root/'received-message.json').read_bytes() == expected_message
            if mode == 'enforce':
                headers = signed(probe['method'], probe['path'], None, {})
                prefix, signature = headers['authorization'].rsplit(':', 1)
                damaged = bytearray(base64.b64decode(signature)); damaged[0] ^= 1
                headers['authorization'] = prefix + ':' + base64.b64encode(damaged).decode('ascii')
                request(base, probe['method'], probe['path'], auth=None, headers=headers,
                        status=403, error='AuthenticationFailed')
                request(base, 'DELETE', '/'+ACCOUNT+'/template-container?restype=container',
                        auth='key', status=403, error='AuthorizationPermissionMismatch')
                request(base, 'GET', '/'+ACCOUNT+'/template-container/payload.json',
                        auth=None, status=403, error='AuthenticationFailed')
    original = (root/'auth.json').read_bytes()
    execute(root, 'rotate')
    assert (root/'auth.json').read_bytes() != original
    assert '${' not in (root/'auth.json').read_text(encoding='utf-8')
    with server(None, 'enforce', config_path=root/'auth.json', data_dir=root/'enforce') as base:
        env['LMAZURE_SIM_ENDPOINT'] = base
        execute(root, 'rotated')
        request(base, probe['method'], probe['path'], auth='key',
                status=403, error='AuthorizationPermissionMismatch')
    # Restore policy and restart the same store: prove data survived and reads recover.
    execute(root, 'prepare')
    with server(None, 'enforce', config_path=root/'auth.json', data_dir=root/'enforce') as base:
        restored = request(base, probe['method'], probe['path'], auth='key')
        assert restored == (root/'blob.json').read_bytes()
print('Templates: 20 SDK calls, 7 HTTP checks; open/enforce, tampered signature, rotation, queue consume/delete passed')
