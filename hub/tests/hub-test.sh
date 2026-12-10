#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$root" <<'PY'
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

source = Path(sys.argv[1])
private = base64.b64encode(bytes(range(32))).decode()
public = base64.b64encode(bytes(range(32, 64))).decode()
existing_public = base64.b64encode(bytes(range(64, 96))).decode()
passed = 0


def check(label):
    global passed
    passed += 1
    print(f'ok {passed} - {label}', flush=True)


with tempfile.TemporaryDirectory(prefix='crowd-hub-test-') as temporary:
    scratch = Path(temporary)
    binary = scratch / 'bin'
    binary.mkdir()
    wg = binary / 'wg'
    wg.write_text(f'''#!/usr/bin/env python3
import sys
if sys.argv[1:] == ['genkey']:
    print({private!r})
elif sys.argv[1:] == ['pubkey']:
    assert sys.stdin.read().strip() == {private!r}
    print({public!r})
else:
    sys.exit(99)
''')
    wg.chmod(0o755)
    deploy = binary / 'ansible-playbook'
    shutil.copy2(source / 'hub/tests/fixtures/ansible-playbook', deploy)
    deploy.chmod(0o755)

    def context(name, peers='', supported=True):
        folder = scratch / name
        repo = folder / 'repo'
        (repo / 'hub').mkdir(parents=True)
        (repo / 'client').mkdir()
        home = folder / 'home'
        home.mkdir()
        fleet = folder / 'fleet'
        template = fleet / 'ansible/roles/wireguard/templates/fleet-guard.nft.j2'
        template.parent.mkdir(parents=True)
        template.write_text('support_hub' if supported else 'guest_hub')
        group_vars = fleet / 'ansible/group_vars'
        group_vars.mkdir(parents=True, exist_ok=True)
        (group_vars / 'all.yml').write_text('''wg_tunnel_prefix: "10.222.0"
wg_peers:
  - name: lab
    public_key: "lab-public-key="
    allowed_ips: "10.222.0.254/32, 192.168.1.0/24"
port_forwards: []
''')
        (fleet / 'scripts').mkdir()
        generator = fleet / 'scripts/gen-wg-peers.sh'
        generator.write_text('''#!/usr/bin/env bash
set -euo pipefail
printf 'generator:%s:%s\\n' "$PWD" "$SUPPORT_WG_PEERS" >>"$DEPLOY_LOG"
echo 'wg_peers:'
printf '  - name: lab\\n    public_key: "lab-public-key="\\n    allowed_ips: "10.222.0.254/32, 192.168.1.0/24"\\n'
for e in ${SUPPORT_WG_PEERS//;/ }; do
  IFS=: read -r n k o <<<"$e"
  printf '  - name: %s\\n    public_key: "%s"\\n    allowed_ips: "10.222.0.%s/32"\\n    support_hub: "arm-1"\\n' "$n" "$k" "$o"
done
''')
        generator.chmod(0o755)
        env_file = fleet / '.env'
        env_file.write_text(f'''# keep this comment
OTHER="untouched"
WG_TUNNEL_CIDR="10.222.0.0/24"
SSH_PRIVATE_KEY_PATH="{scratch / name / 'id_ed25519_oci'}"
USE_LAB_WG_CONTAINER=false
LAB_WG_PUBLIC_KEY="lab-public-key="
LAB_WG_ALLOWED_IPS="10.222.0.254/32, 192.168.1.0/24"
SUPPORT_WG_PEERS="{peers}" # keep trailing comment
''')
        env_file.chmod(0o600)
        env = {k: v for k, v in os.environ.items() if not k.startswith('CROWD_')}
        env.update(HOME=str(home), CROWD_HOME=str(home / 'state'), CROWD_REPO=str(repo),
                   CROWD_FLEET_ENV=str(env_file), CROWD_SSH='echo',
                   CROWD_BASE='https://example.com', CROWD_DEVICE_URL_BASE='https://example.com',
                   CROWD_GIT_BASE='https://example.com/fallback',
                   PATH=str(binary) + os.pathsep + os.environ['PATH'], DEPLOY_LOG=str(folder / 'deploy.log'))
        shutil.copy2(source / 'hub/cf-sign', repo / 'hub/cf-sign')
        (repo / 'client/config.json').write_text(json.dumps(dict(version=1, hub_tunnel_ip='10.222.0.1',
            hub_endpoint='crowd-fleet.fhijazi.com:51820', ssh_authorized_keys=['ssh-ed25519 AAAA test'])))
        (repo / 'client/agent.ps1').write_bytes(b'# fixture\r\nWrite-Output "test"\r\n')
        return repo, env_file, env

    def run(env, *args, ok=True, tool=None):
        result = subprocess.run(['bash', str(tool or source / 'hub/cf-device'), *args], env=env,
                                capture_output=True, text=True, timeout=20, cwd=scratch)
        if (result.returncode == 0) != ok:
            raise AssertionError(f'{args}: exit {result.returncode}; stderr={result.stderr}')
        assert private not in result.stdout and private not in result.stderr
        return result

    def ledger(env):
        return json.loads((Path(env['CROWD_HOME']) / 'devices.json').read_text())

    repo, env_file, env = context('devices', f'external:{existing_public}:100')
    for name in ('', '../evil', 'UPPER', '-leading', 'with space', 'x' * 33, 'a\nb'):
        run(env, 'new', name, ok=False)
    check('name validation rejects invalid names and traversal')

    output = run(env, 'new', 'first', '--rustdesk-password', 'test-secret').stdout
    first = ledger(env)[0]
    path = repo / 'd' / (first['id'] + '.json')
    device = json.loads(path.read_bytes())
    assert re.fullmatch(r'[0123456789abcdefghjkmnpqrstvwxyz]{16}', first['id'])
    assert device['wg_public_key'] == public and device['wg_private_key'] == private
    assert device['rustdesk_password'] == 'test-secret'
    assert (path.stat().st_mode & 0o777) == 0o644
    assert ((Path(env['CROWD_HOME']) / 'devices.json').stat().st_mode & 0o777) == 0o600
    assert set(first) == {'id', 'name', 'octet', 'created'}
    assert first['octet'] == 101 and f'first:{public}:101' in output
    commands = [line for line in output.splitlines() if line.startswith('powershell ')]
    assert len(commands) == 2 and 'https://example.com/install.ps1' in commands[0]
    assert ' -Id ' + first['id'] + '"' in commands[0]
    blob = re.search(r' -Blob ([A-Za-z0-9_-]+)"$', commands[1]).group(1)
    assert base64.urlsafe_b64decode(blob + '=' * (-len(blob) % 4)) == path.read_bytes()
    assert 'https://example.com/fallback/install.ps1' in commands[1]
    check('new writes mode-0644 device, private ledger, keypair, Crockford id and exact-byte Blob; no raw key output')

    run(env, 'new', 'second')
    run(env, 'new', 'explicit', '--octet', '110')
    assert [r['octet'] for r in ledger(env)] == [101, 102, 110]
    assert len({r['id'] for r in ledger(env)}) == 3
    for name, options in [('first', []), ('external', []), ('collision', ['--octet', '102']),
                          ('external-octet', ['--octet', '100']), ('outside', ['--octet', '150'])]:
        run(env, 'new', name, *options, ok=False)
    check('unique ids, valid JSON, ledger/env octet allocation, explicit octet and duplicate rejection')

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda n: run(env, 'new', f'parallel-{n}'), range(3)))
    assert len(ledger(env)) == 6 and len({r['octet'] for r in ledger(env)}) == 6
    check('flock serializes concurrent new operations without losing ledger records')

    listing = run(env, 'list').stdout
    assert 'external\t10.222.0.100\tconfigured' in listing
    assert 'first\t10.222.0.101\tpending' in listing
    reader = binary / 'live-reader'
    reader.write_text(f'''#!/usr/bin/env python3
import sys
assert sys.argv[1:] == ['wg show wg0']
print('peer: {existing_public}\\n  latest handshake: 2 minutes ago\\n  transfer: 5 KiB received, 6 KiB sent')
''')
    reader.chmod(0o755)
    live_env = dict(env, CROWD_SSH=str(reader))
    listing = run(live_env, 'list', '--live').stdout
    assert '2 minutes ago\t5 KiB received, 6 KiB sent' in listing
    assert 'wg show wg0' not in listing
    check('list merges ledger/env and live metrics using a fake reader, never SSH')

    before_env = env_file.read_bytes()
    removal = run(env, 'remove', 'second').stdout
    second = next(r for r in ledger(env) if r['name'] == 'second')
    assert second['removed'] and not (repo / 'd' / (second['id'] + '.json')).exists()
    assert path.exists() and env_file.read_bytes() == before_env
    assert 'Never applied' in removal and 'ansible-playbook' not in removal
    run(env, 'new', 'second', ok=False)
    run(env, 'apply', 'second', ok=False)
    check('remove of a pending device deletes only its file, marks the ledger, touches no hub config and refuses reapply')

    old_repo, old_file, old_env = context('old-pin', supported=False)
    run(old_env, 'new', 'old')
    original = old_file.read_bytes()
    rejected = run(old_env, 'apply', 'old', ok=False)
    assert 'silently ignores SUPPORT_WG_PEERS' in rejected.stderr and old_file.read_bytes() == original
    check('apply refuses an old pin with the precise support_hub reason')

    apply_out = run(env, 'apply', 'first').stdout
    assert f'external:{existing_public}:100;first:{public}:101' in env_file.read_text()
    assert '# keep trailing comment' in env_file.read_text()
    backups = list(env_file.parent.glob('.env.bak-*'))
    assert len(backups) == 1 and backups[0].read_bytes() == before_env
    assert (env_file.stat().st_mode & 0o777) == 0o600
    after = env_file.read_bytes()
    run(env, 'apply', 'first')
    assert env_file.read_bytes() == after and len(list(env_file.parent.glob('.env.bak-*'))) == 1
    assert not Path(env['DEPLOY_LOG']).exists()
    assert 'restarts wg0' in apply_out and 'cf-device apply first --run' in apply_out
    run(env, 'apply', 'first', '--run')
    log = Path(env['DEPLOY_LOG']).read_text()
    assert (len([l for l in log.splitlines() if l.startswith('generator:')]) == 1
            and len([l for l in log.splitlines() if l.startswith('ansible:')]) == 1
            and f'first:{public}:101' in log)
    check('apply backs up, preserves quoting/mode, is byte-idempotent and deploys only with --run (stubs)')

    public3 = base64.b64encode(bytes(range(96, 128))).decode()
    before_adopt = env_file.read_bytes()
    log_before_adopt = Path(env['DEPLOY_LOG']).read_text()
    for args in (('adopt', 'memorized', 'shortkey=', '102'), ('adopt', 'memorized', public3, '99'),
                 ('adopt', 'memorized', public3, '150'), ('adopt', 'memorized', public3, '101'),
                 ('adopt', 'memorized', existing_public, '102')):
        run(env, *args, ok=False)
    assert env_file.read_bytes() == before_adopt
    assert Path(env['DEPLOY_LOG']).read_text() == log_before_adopt
    check('adopt rejects malformed keys, out-of-range/used octets and mismatched existing names')

    adopt_out = run(env, 'adopt', 'memorized', public3, '102', '--run').stdout
    assert 'memorized' in env_file.read_text() and env_file.read_text().endswith(':102" # keep trailing comment\n')
    record = next(r for r in ledger(env) if r['name'] == 'memorized')
    assert record['adopted'] is True and record['id'] is None and record['octet'] == 102
    assert 'memorized' in (env_file.parent / 'ansible/group_vars/all.yml').read_text()
    log = Path(env['DEPLOY_LOG']).read_text()
    assert (len([l for l in log.splitlines() if l.startswith('generator:')]) == 2
            and len([l for l in log.splitlines() if l.startswith('ansible:')]) == 2)
    after_adopt = env_file.read_bytes()
    run(env, 'adopt', 'memorized', public3, '102')
    assert env_file.read_bytes() == after_adopt and len(ledger(env)) == len([r for r in ledger(env)])
    check('adopt appends the entry, records an adopted ledger row and materialises via --run; rerun is a no-op')

    all_before = (env_file.parent / 'ansible/group_vars/all.yml').read_text()
    run(env, 'remove', 'memorized', '--run')
    assert 'memorized' not in env_file.read_text()
    all_after = (env_file.parent / 'ansible/group_vars/all.yml').read_text()
    assert 'memorized' not in all_after and '  - name: first\n' in all_after
    first_before = all_before[all_before.index('  - name: first\n'):all_before.index('  - name: memorized\n')]
    first_after = all_after[all_after.index('  - name: first\n'):all_after.index('port_forwards:')]
    assert first_before == first_after
    log = Path(env['DEPLOY_LOG']).read_text()
    assert len([l for l in log.splitlines() if l.startswith('ansible:')]) == 3
    assert next(r for r in ledger(env) if r['name'] == 'memorized')['removed']
    second_removal = run(env, 'remove', 'memorized').stdout
    assert 'Never applied' in second_removal
    log = Path(env['DEPLOY_LOG']).read_text()
    assert len([l for l in log.splitlines() if l.startswith('ansible:')]) == 3
    check('remove --run revokes the env entry and its generated block, leaves other blocks byte-identical and never redeploys twice')

    missing_repo, missing_file, missing_env = context('missing-var')
    run(missing_env, 'new', 'missing')
    missing_file.write_text('OTHER="unchanged"\n')
    run(missing_env, 'apply', 'missing', ok=False)
    assert missing_file.read_text() == 'OTHER="unchanged"\n'
    check('apply refuses a missing SUPPORT_WG_PEERS variable instead of inventing it')

    cut_repo, cut_file, cut_env = context('cutover')
    cutover = cut_file.parent
    new_env = cutover / 'fleet.env'
    cut_file.rename(new_env)
    fleet = cutover / 'cloud-fleet'
    fleet.mkdir()
    (cutover / 'ansible').rename(fleet / 'ansible')
    (cutover / 'scripts').rename(fleet / 'scripts')
    (cutover / '.env').write_text('REQUIRED_SECRET_ENV="loaded"\n')
    generator = fleet / 'scripts/gen-wg-peers.sh'
    generator.write_text(generator.read_text() + '[[ "$REQUIRED_SECRET_ENV" == loaded ]]\n')
    cut_env['CROWD_FLEET_ENV'] = str(new_env)
    run(cut_env, 'new', 'cutover')
    run(cut_env, 'apply', 'cutover', '--run')
    assert 'generator:' in Path(cut_env['DEPLOY_LOG']).read_text()
    check('cutover locates sibling cloud-fleet and loads fleet.env plus sibling .env')

    prune_repo, _, prune_env = context('prune')
    run(prune_env, 'new', 'old-file')
    run(prune_env, 'new', 'fresh-file')
    old, fresh = [prune_repo / 'd' / (r['id'] + '.json') for r in ledger(prune_env)]
    os.utime(old, (time.time() - 90000,) * 2)
    assert 'Pruned 1' in run(prune_env, 'prune').stdout
    assert not old.exists() and fresh.exists()
    bad = prune_repo / 'd' / '..evil'
    bad.write_text('keep')
    os.utime(bad, (time.time() - 90000,) * 2)
    run(prune_env, 'prune', ok=False)
    assert bad.exists() and fresh.exists()
    bad.unlink()
    outside = prune_repo / 'evil'
    outside.write_text('never delete')
    link = prune_repo / 'd' / ('z' * 16 + '.json')
    link.symlink_to('../evil')
    run(prune_env, 'prune', ok=False)
    assert outside.read_text() == 'never delete' and link.is_symlink()
    link.unlink()
    (prune_repo / 'd' / 'invalid.json').write_text('keep')
    run(prune_env, 'prune', ok=False)
    invalid_ledger = ledger(prune_env)
    invalid_ledger[0]['id'] = '../evil'
    (Path(prune_env['CROWD_HOME']) / 'devices.json').write_text(json.dumps(invalid_ledger))
    run(prune_env, 'remove', 'old-file', ok=False)
    assert outside.exists()
    check('prune deletes only old valid files; refuses nonmatching names, traversal symlinks and unsafe ledger ids')

    sign_repo, _, sign_env = context('signing')
    key = scratch / 'signing.pem'
    subprocess.run(['openssl', 'genrsa', '-out', str(key), '2048'], check=True, capture_output=True, timeout=20)
    key.chmod(0o600)
    sign_env['CROWD_SIGNING_KEY'] = str(key)
    tool = sign_repo / 'hub/cf-sign'
    signed = run(sign_env, tool=tool)
    assert signed.stdout.count('Verified OK') == 2 and signed.stdout.count('SHA2-256') == 2
    pem = scratch / 'public.pem'
    subprocess.run(['openssl', 'rsa', '-in', str(key), '-pubout', '-out', str(pem)], check=True,
                   capture_output=True, timeout=20)
    for artifact in ('config.json', 'agent.ps1'):
        signature = sign_repo / 'client' / (artifact.split('.')[0] + '.sig')
        data = signature.read_bytes()
        assert data.count(b'\n') == 1 and data.endswith(b'\n')
        assert (signature.stat().st_mode & 0o777) == 0o644
        raw = scratch / (artifact + '.raw')
        raw.write_bytes(base64.b64decode(data.strip(), validate=True))
        subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(pem), '-signature', str(raw),
                        str(sign_repo / 'client' / artifact)], check=True, capture_output=True, timeout=20)
    assert not list((sign_repo / 'client').glob('.cf-sign-*'))
    check('cf-sign signs exact bytes with RSA-2048, writes single-line signatures, verifies and prints both hashes')

    original_signature = (sign_repo / 'client/config.sig').read_bytes()
    key.chmod(0o644)
    run(sign_env, tool=tool, ok=False)
    key.chmod(0o600)
    run(dict(sign_env, CROWD_SIGNING_KEY=str(scratch / 'missing.pem')), tool=tool, ok=False)
    config_path = sign_repo / 'client/config.json'
    config = json.loads(config_path.read_text())
    for field, value in [('hub_tunnel_ip', '10.222.0.2'), ('hub_endpoint', 'example.com:51820'),
                         ('ssh_authorized_keys', ['ssh-ed25519 AAAA\ncommand=bad']),
                         ('ssh_authorized_keys', ['ssh-ed25519 AAAA\rcommand=bad'])]:
        config_path.write_text(json.dumps(dict(config, **{field: value})))
        run(sign_env, tool=tool, ok=False)
        assert (sign_repo / 'client/config.sig').read_bytes() == original_signature
    config_path.write_text('{not json')
    run(sign_env, tool=tool, ok=False)
    check('cf-sign refuses missing/world-readable keys, wrong hub IP/endpoint, key newlines and invalid JSON')

print(f'PASS: {passed} checks; temporary fixtures only; no SSH or live deployment.')
PY
