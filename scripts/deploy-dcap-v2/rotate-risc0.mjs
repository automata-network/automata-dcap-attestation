// In-place Hoodi upgrade. The existing deployment, including its original build provenance,
// stays intact. Only append a finalized rotation to the test manifest.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {createReadbackRpc, validatePrograms, validateBuildSources} from './publish-v2.mjs';
import {digest, frozenRoute, registryHashes} from './replacement.mjs';
import {risc0Release as release} from './risc0-release.mjs';

const lower = value => value.toLowerCase();
const equal = (x, y, message) => assert.equal(lower(x), lower(y), message);
const zero = '0x' + '0'.repeat(40);
const ordered = programs => [...programs].sort((a,b) => Number(a.minCheck) - Number(b.minCheck));
const read = file => JSON.parse(fs.readFileSync(file));
const ids = programs => ordered(programs).map(p => p.id);

// Bind the Foundry sequence to the dry run, including nonce and mode-specific inputs.
// Gas price and receipt fields are expected to change during broadcast.
export function sequenceHash(result, config, entry, previous, next) {
  assert.equal(result.chain, config.chainId);
  const changes = ids(next).map((id,i) => lower(id) !== lower(ids(previous)[i]));
  assert.equal(result.transactions.length, 2 + 3 * Number(changes[0]) + 2 * Number(changes[1]));
  const actions = result.transactions.map(({transactionType, transaction:t}) => {
    assert.equal(transactionType, 'CALL');
    assert.equal(Number(BigInt(t.chainId)), config.chainId);
    equal(t.from, config.owner);
    equal(t.to, entry);
    assert.equal(BigInt(t.value), 0n);
    assert.match(t.input, /^0x[0-9a-f]{8,}$/i);
    return [lower(t.from), lower(t.to), BigInt(t.nonce).toString(), lower(t.input)];
  });
  return digest(JSON.stringify(actions));
}

export async function requireIdleOwner(rpc, owner, nonce) {
  for (const tag of ['latest', 'pending']) {
    assert.equal(BigInt(await rpc('eth_getTransactionCount', [owner, tag])), BigInt(nonce),
      'Owner nonce changed since finalized simulation. Wait for finality and rerun.');
  }
}

export async function finalizedRotation(rpc, hashes, owner, entry, sourceNumber) {
  const final = await rpc('eth_getBlockByNumber', ['finalized', false]);
  assert.equal(new Set(hashes).size, hashes.length);
  for (const hash of hashes) {
    assert.match(hash, /^0x[0-9a-f]{64}$/i);
    const receipt = await rpc('eth_getTransactionReceipt', [hash]);
    equal(receipt.transactionHash, hash);
    assert.equal(BigInt(receipt.status), 1n);
    equal(receipt.from, owner);
    equal(receipt.to, entry);
    assert.ok(BigInt(receipt.blockNumber) > BigInt(sourceNumber));
    if (BigInt(receipt.blockNumber) > BigInt(final.number)) return null;
    equal((await rpc('eth_getBlockByNumber', [receipt.blockNumber,false])).hash, receipt.blockHash);
  }
  return final;
}

export function checkRotation(config, manifest) {
  assert.equal(config.chainId, 560048, 'Hoodi only');
  assert.equal(manifest.plan.chainId, config.chainId);
  assert.equal(manifest.currentPromoted, false);
  assert.ok(!manifest.risc0Rotations?.length, 'Rotation already published');
  equal(manifest.plan.owner, config.owner, 'Owner mismatch');
  validatePrograms(config);
  const previous = ordered(manifest.plan.programs);
  const next = ordered(config.programs);
  assert.equal(previous.length, 2);
  assert.equal(next.length, 2);
  assert.equal(next[0].buildSourceCommit, next[1].buildSourceCommit, 'Mixed build sources');
  for (const [i, program] of next.entries()) {
    const old = previous[i];
    assert.ok(old.backend === 1 && program.backend === 1 && old.minCheck === !!i && program.minCheck === !!i);
    equal(old.proofSelector, release.previous, 'Unexpected previous circuit');
    equal(old.verifier, program.verifier, 'Do not replace the official router');
    assert.notEqual(lower(previous[1-i].id), lower(program.id), 'Program mode cannot change');
    assert.notEqual(old.evidenceSha256, program.evidenceSha256, 'Fresh build evidence required');
  }
  return {previous, next};
}

export async function readRotation(manifest, rpc, programs, rotated) {
  const {contracts, owner} = manifest.plan;
  const entry = contracts.AutomataDcapAttestationV2;
  const router = programs[0].verifier;
  const call = (sig, type, ...args) => rpc.call(entry, sig, type, ...args);
  const creation = manifest.transactions.find(t => t.contractAddress && lower(t.contractAddress) === lower(entry));
  const receipt = await rpc.receipt(creation.transactionHash);
  assert.equal(BigInt(receipt.status), 1n);
  equal(receipt.contractAddress, entry);
  for (const [name, address] of Object.entries(contracts)) {
    assert.equal(digest(Buffer.from((await rpc.code(address)).slice(2), 'hex')), manifest.runtimeSha256[name], name);
  }
  equal(await call('owner()', 'address'), owner);
  assert.equal(await call('zkV2Paused()', 'bool'), false);
  for (const v of [3,4,5]) {
    equal(await call('quoteVerifiers(uint16)', 'address', v), contracts[`V${v}QuoteVerifierV2`]);
  }
  const sp1 = manifest.migratedSp1;
  for (const [backend, expected, defaultId, verifier] of [
    [1, programs, ids(programs)[0], router], [2, sp1.programs, sp1.defaultId, sp1.verifier],
  ]) {
    equal(await call('zkVerifierV2(uint8)', 'address', backend), verifier);
    equal(await call('programIdentifierV2(uint8)', 'bytes32', backend), defaultId);
    const actual = await call('programIdentifiersV2(uint8)', 'bytes32[]', backend);
    assert.deepEqual(actual.map(lower).sort(), expected.map(p => lower(p.id)).sort(), 'Unexpected program inventory');
    for (const p of expected) {
      assert.deepEqual(await call('programModeV2(uint8,bytes32)', 'bool,bool', backend, p.id), [true, p.minCheck]);
    }
  }
  equal(await rpc.route(entry, 2, sp1.selector), sp1.verifier);
  const events = await rpc.routeEvents(entry, receipt.blockNumber);
  assert.ok(events.every(e => !e.removed && e.backend === 1), 'Unexpected route changes on Hoodi');
  const expected = [[release.previous, lower(router)]];
  if (rotated) expected.push([release.previous, frozenRoute], [release.selector, lower(router)]);
  assert.deepEqual(events.map(e => [lower(e.selector), lower(e.verifier)]), expected, 'Unexpected route history');
  equal(await rpc.route(entry, 1, release.previous), rotated ? frozenRoute : router);
  equal(await rpc.route(entry, 1, release.selector), rotated ? router : zero);
  equal(await rpc.route(entry, 1, '0x00000000'), zero, 'Unexpected fallback');
  const stop = await rpc.call(router, 'verifiers(bytes4)', 'address', release.selector);
  assert.equal(await rpc.call(stop, 'paused()', 'bool'), false);
  const verifier = await rpc.call(stop, 'verifier()', 'address');
  equal(await rpc.call(verifier, 'SELECTOR()', 'bytes4'), release.selector);
  assert.equal(await rpc.call(verifier, 'VERSION()', 'string'), release.sdk);
  return {stop, verifier, feeBp: String(await call('getBp()', 'uint16'))};
}

export async function rotateRiscZero({root, out, config, state, checkpoint, pinned, rpc, url, live,
  resume, save, run, forgeArgument}) {
  const directory = path.join(root, 'rust-crates/libraries/network-registry/deployment/v2.0/560048');
  const file = path.join(directory, 'manifest.json');
  const manifest = read(file);
  const {previous, next} = checkRotation(config, manifest);
  const entry = manifest.plan.contracts.AutomataDcapAttestationV2;
  equal(read(path.join(directory, 'dcap.json')).AutomataDcapAttestationV2, entry);
  assert.equal(execFileSync('git', ['rev-parse', state.commit + ':evm/lib/risc0-ethereum'],
    {cwd:root, encoding:'utf8'}).trim(), release.submodule, 'Unexpected verifier submodule');
  validateBuildSources({sourceCommit:state.commit, programs:next});
  const hashes = registryHashes(directory);
  const snapshot = path.join(out, 'before.json');
  const script = 'RotateRiscZeroV2.s.sol';
  const args = ['script', 'forge-script/' + script + ':RotateRiscZeroV2', '--rpc-url', url,
    '--sender', config.owner, '--sig', 'rotate(address,address,address,bytes32[2],bytes32[2])',
    entry, config.owner, next[0].verifier, forgeArgument(ids(previous)), forgeArgument(ids(next))];
  const evm = path.join(root, 'evm');
  const env = {...process.env, FOUNDRY_PROFILE:'fork_osaka', FOUNDRY_BROADCAST:path.join(out,'broadcast'),
    FOUNDRY_CACHE_PATH:path.join(out,'cache')};
  const dir = path.join(env.FOUNDRY_BROADCAST, script, String(config.chainId));
  const latest = path.join(dir, 'rotate-latest.json');
  const verifySequence = result => sequenceHash(result, config, entry, previous, next);
  assert.ok(!resume || state.running === 'rotation', 'No interrupted rotation');
  if (!state.running && !state.stages.rotation) {
    assert.ok(!fs.existsSync(latest), 'Unexpected existing broadcast; inspect before continuing');
    const before = await readRotation(manifest, createReadbackRpc(rpc, pinned), previous, false);
    console.log('Permanent freeze:', release.previous, 'then enable:', release.selector,
      'strict/minimal:', ids(next));
    run('forge', [...args, '--fork-block-number', String(BigInt(pinned.number))], evm, env);
    const dry = read(path.join(dir, 'dry-run', 'rotate-latest.json'));
    const sequence = verifySequence(dry);
    const nonce = dry.transactions[0].transaction.nonce;
    save(snapshot, {hashes, before, number:pinned.number, hash:pinned.hash, sequence, nonce});
    if (!live) {
      console.log('PREFLIGHT/SIMULATION ONLY. No transaction or registry publication.');
      return;
    }
  }
  const source = read(snapshot);
  assert.deepEqual(source.hashes, hashes, 'V2 registry changed');
  assert.equal((await rpc('eth_getBlockByNumber', [source.number,false])).hash, source.hash);
  if (!state.stages.rotation) {
    assert.ok(live && (!state.running || (state.running === 'rotation' && resume)),
      'Inspect interrupted broadcast before using --broadcast --resume');
    const signer = Object.entries(config.accounts ?? {}).find(([address]) => lower(address) === lower(config.owner))?.[1];
    assert.ok(signer, 'Owner keystore required');
    assert.equal(await rpc('eth_getCode', [config.owner, pinned.number]), '0x', 'External signer required');
    if (resume) {
      assert.ok(fs.existsSync(latest), 'Missing interrupted broadcast; inspect owner nonce and receipts');
      assert.equal(verifySequence(read(latest)), state.sequence, 'Interrupted transaction sequence differs');
      assert.equal(source.sequence, state.sequence, 'Checkpoint changed');
    }
    const address = execFileSync('cast', ['wallet','address','--account',signer],
      {encoding:'utf8',stdio:['inherit','pipe','inherit']}).trim();
    equal(address, config.owner, 'Keystore owner mismatch');
    if (!resume) await requireIdleOwner(rpc, config.owner, source.nonce);
    state.sequence = source.sequence;
    state.running = 'rotation';
    checkpoint();
    run('forge', [...args, '--broadcast', '--slow', '--account', signer, ...(resume ? ['--resume'] : [])], evm, env);
    const result = read(latest);
    assert.equal(verifySequence(result), state.sequence, 'Unexpected broadcast transactions');
    state.transactions = result.transactions.map(t => t.hash);
    state.stages.rotation = true;
    delete state.running;
    checkpoint();
  }
  assert.ok(live, 'Use --broadcast to finalize a sent rotation');
  assert.equal(verifySequence(read(latest)), state.sequence, 'Changed broadcast');
  assert.deepEqual(read(latest).transactions.map(t => t.hash), state.transactions);
  const final = await finalizedRotation(rpc, state.transactions, config.owner, entry, source.number);
  if (!final) {
    console.log('WAIT_FINALIZATION: rerun --broadcast later. Completed rotation will not be resent.');
    return;
  }
  const after = await readRotation(manifest, createReadbackRpc(rpc, final), next, true);
  assert.deepEqual(after, source.before, 'Verifier or fee changed during rotation');
  assert.deepEqual(registryHashes(directory), hashes);
  const record = {sourceCommit:state.commit, previousManifestSha256:hashes['manifest.json'],
    frozenSelector:release.previous, programs:next, transactions:state.transactions, ...after,
    blockNumber:final.number, blockHash:final.hash};
  save(path.join(out,'readback.json'), record);
  save(file, {...manifest, risc0Rotations:[record]});
  state.stages.published = true;
  checkpoint();
  console.log('HOODI_RISC0_ROTATION_READBACK_PASS_NOT_PROOF_ACCEPTANCE');
}
