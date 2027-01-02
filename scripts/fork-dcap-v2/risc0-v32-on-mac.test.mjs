import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdtempSync, mkdirSync, copyFileSync, writeFileSync, readFileSync, existsSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';

const source = dirname(fileURLToPath(import.meta.url));
const commit = 'a'.repeat(40);

// Guard/packaging checks only; mocks are never proof or build evidence.
function fixture(t, {platform = 'Darwin', version = '3.2.0'} = {}) {
  const root = mkdtempSync(join(tmpdir(), 'dcap-r0-mac-test-'));
  t.after(() => rmSync(root, {recursive: true, force: true}));
  const runner = join(root, 'scripts/fork-dcap-v2/risc0-v32-on-mac.sh');
  const builder = join(root, 'rust-crates/libraries/zkvm/methods/docker');
  const bin = join(root, 'bin');
  for (const path of [dirname(runner), builder, bin]) mkdirSync(path, {recursive: true});
  copyFileSync(join(source, 'risc0-v32-on-mac.sh'), runner);
  copyFileSync(join(source, '../../rust-crates/libraries/zkvm/methods/docker/common.sh'), join(builder, 'common.sh'));
  function stub(name, body) { writeFileSync(join(bin, name), `#!/bin/bash\n${body}\n`, {mode: 0o755}); }
  stub('git', `case "$*" in *rev-parse*) echo ${commit};; esac`);
  stub('uname', `echo ${platform}`);
  stub('cargo', `echo 'cargo-risczero ${version}'`);
  stub('r0vm', `echo 'risc0-r0vm ${version}'`);
  stub('rustc', 'exit 0');
  stub('docker', 'exit 0');
  writeFileSync(join(builder, 'reproduce-official.sh'), `#!/bin/bash
mkdir -p "$TMPDIR/dcap-risc0-official-pair.test"
echo mock-failed-build > "$TMPDIR/dcap-risc0-official-pair.test/evidence.tar.gz"
echo mock-docker-failure
exit 42
`);
  const output = join(root, 'result');
  const hashes = ['ata-sgx-v3.bin','ata-tdx-v4.bin','v5.bin'].map(name => {
    writeFileSync(join(root, name), '');
    return 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ' + name;
  });
  writeFileSync(join(dirname(runner),'hoodi-4323419.sha256'), hashes.join('\n')+'\n');
  const run = () => spawnSync('bash', [runner, commit, output, root], {
    encoding: 'utf8', env: {...process.env, PATH: `${bin}:${process.env.PATH}`},
  });
  return {run, output, root, builder, stub};
}

test('Mac runner rejects missing arguments', () => {
  const r = spawnSync('bash', [join(source, 'risc0-v32-on-mac.sh')], {encoding: 'utf8'});
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Usage:/);
});

test('Mac runner refuses VM execution before creating output', t => {
  const {run, output} = fixture(t, {platform: 'Linux'});
  const r = run();
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Mac, not the VM/);
  assert.equal(existsSync(output), false);
});

test('Mac runner refuses old proving tools', t => {
  const {run, output} = fixture(t, {version: '3.1.0'});
  assert.notEqual(run().status, 0);
  assert.equal(existsSync(output), false);
});

test('Mac runner preserves an existing result directory', t => {
  const {run, output} = fixture(t);
  mkdirSync(output);
  writeFileSync(join(output, 'checkpoint'), 'preserve');
  assert.notEqual(run().status, 0);
  assert.equal(readFileSync(join(output, 'checkpoint'), 'utf8'), 'preserve');
});

test('Mac runner refuses stale inputs before guest builds', t => {
  const {run, root, output} = fixture(t);
  writeFileSync(join(root,'v5.bin'), 'old');
  assert.notEqual(run().status, 0);
  assert.equal(existsSync(join(output, 'strict-build.log')), false);
});

test('Mac runner preserves the failed stage status and a limited return bundle', t => {
  const {run, output} = fixture(t);
  const r = run();
  assert.equal(r.status, 42, r.stdout + r.stderr);
  assert.equal(readFileSync(join(output, 'exit-status.txt'), 'utf8').trim(), '42');
  const listing = spawnSync('tar', ['-tzf', join(output, 'return.tar.gz')], {encoding: 'utf8'});
  assert.equal(listing.status, 0, listing.stderr);
  assert.match(listing.stdout, /strict-evidence.tar.gz/);
  assert.match(listing.stdout, /strict-build.log/);
  assert.doesNotMatch(listing.stdout, /builds\/|target\/|witness\//);
});

const strictId = '0x' + '1'.repeat(64);
const minimalId = '0x' + '2'.repeat(64);

// Stop at the first host build. Simulate only the verified archive layout:
// the runner must not take its ELF or ID from an unverified source tree.
function mockPair(t, minimal, mode = 'minimal') {
  const {run, output, root, builder, stub} = fixture(t);
  writeFileSync(join(builder, 'reproduce-official.sh'), `#!/bin/bash
mkdir -p "$TMPDIR/dcap-risc0-official-pair.test"
touch "$TMPDIR/dcap-risc0-official-pair.test/evidence.tar.gz"
`);
  writeFileSync(join(root, 'strict.id'), strictId + '\n');
  if (minimal !== null) writeFileSync(join(root, 'minimal.id'), minimal);
  stub('python3', `set -e
results="$5/a/results"
mkdir -p "$results"
touch "$results/risc0.elf"
case "$3" in
  */strict-evidence.tar.gz) name=strict; echo strict > "$results/program-mode.txt" ;;
  */minimal-evidence.tar.gz) name=minimal; echo ${mode} > "$results/program-mode.txt" ;;
  *) exit 9 ;;
esac
if [[ -f "$name.id" ]]; then cp "$name.id" "$results/native-id.txt"; fi`);
  stub('cargo', 'if [[ $1 == risczero ]]; then echo "cargo-risczero 3.2.0"; else exit 43; fi');
  return {result: run(), output};
}

for (const [label, value, error] of [
  ['identical', strictId + '\n', /IDs must differ/],
  ['missing', null, /Cannot read minimal image ID/],
  ['zero', '0x' + '0'.repeat(64) + '\n', /Invalid minimal image ID/],
  ['malformed', '0x1234\n', /Invalid minimal image ID/],
  ['multiple', minimalId + '\n' + strictId + '\n', /Invalid minimal image ID/],
]) test(`Mac runner stops before proving for ${label} image IDs`, t => {
  const {result, output} = mockPair(t, value);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, error);
  assert.equal(existsSync(join(output, 'host-build.log')), false);
});

test('Mac runner rejects a valid pair filed under the wrong mode', t => {
  const {result} = mockPair(t, minimalId + '\n', 'strict');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Unexpected guest mode/);
});

test('Mac runner carries distinct verified IDs and ELFs into the host stage', t => {
  const {result, output} = mockPair(t, minimalId + '\n');
  assert.equal(result.status, 43, result.stderr);
  for (const [mode, id] of [['strict', strictId], ['minimal', minimalId]]) {
    assert.equal(readFileSync(join(output, 'programs', mode + '.image-id'), 'utf8'), id + '\n');
    assert.ok(existsSync(join(output, 'programs', mode + '.elf')));
  }
});
