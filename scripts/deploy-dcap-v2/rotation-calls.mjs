// The original Forge rehearsal pins calldata. Never resubmit its historical gas
// limits or reuse a nonce after a mined revert.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {setTimeout as delay} from 'node:timers/promises';
import {risc0Release as release} from './risc0-release.mjs';

const lower = x => x.toLowerCase();
const hex = n => '0x' + BigInt(n).toString(16);
const maxGas = 1_000_000n; // upper bound per admin call, not the transaction limit
const invoke = args => execFileSync('cast', args, {encoding:'utf8', stdio:['inherit','pipe','inherit']}).trim();

export function rotationActions(previous, next) {
  const actions = [];
  function add(signature, args, change) {
    const input = invoke(['calldata', signature, '1', ...args.map(String)]);
    actions.push({name:signature.split('(')[0], input, change});
  }
  const changed = next.map((p,i) => lower(p.id) !== lower(previous[i].id));
  add('freezeVerifyRoute(uint8,bytes4)', [release.previous], s => { s.frozen = true; });
  next.forEach((p,i) => {
    if (changed[i]) add('addProgramIdentifierV2(uint8,bytes32,bool)', [p.id, p.minCheck],
      s => { s.programs.push(p); });
  });
  if (changed[0]) add('setDefaultProgramIdentifierV2(uint8,bytes32)', [next[0].id],
    s => { s.defaultProgram = next[0].id; });
  previous.forEach((p,i) => {
    if (changed[i]) add('removeProgramIdentifierV2(uint8,bytes32)', [p.id],
      s => { s.programs = s.programs.filter(x => x.id !== p.id); });
  });
  add('addVerifyRoute(uint8,bytes4,address)', [release.selector,next[0].verifier], s => { s.rotated = true; });
  return actions;
}

export function rotationProgress(previous, actions, count) {
  const state = {programs:[...previous], defaultProgram:previous[0].id, frozen:false, rotated:false};
  for (const action of actions.slice(0,count)) action.change(state);
  return state;
}

// A failed receipt consumes the nonce, but not the action. Missing receipts,
// reorgs, other senders and out-of-order transactions are never retried blindly.
export async function confirmedAttempts(rpc, plan, hashes) {
  const {owner, entry, chainId, actions, source} = plan;
  assert.equal(new Set(hashes.map(lower)).size, hashes.length, 'Duplicate transaction hash');
  const successful = [], failed = [];
  let nonce = BigInt(source.nonce);
  for (const hash of hashes) {
    assert.match(hash, /^0x[0-9a-f]{64}$/i);
    const action = actions[successful.length];
    assert.ok(action, 'Unexpected extra attempt');
    const [tx, receipt] = await Promise.all([
      rpc('eth_getTransactionByHash',[hash]), rpc('eth_getTransactionReceipt',[hash])
    ]);
    assert.ok(tx && receipt, 'Missing transaction or receipt; inspect before resuming');
    assert.equal(lower(tx.hash),lower(hash));
    assert.equal(lower(receipt.transactionHash),lower(hash));
    for (const item of [tx,receipt]) {
      assert.equal(lower(item.from),lower(owner));
      assert.equal(lower(item.to),lower(entry));
    }
    assert.equal(BigInt(tx.chainId),BigInt(chainId));
    assert.equal(BigInt(tx.value),0n);
    assert.equal(BigInt(tx.nonce),nonce,'Unexpected owner nonce');
    assert.equal(lower(tx.input),lower(action.input),'Unexpected calldata');
    assert.equal(tx.blockHash,receipt.blockHash);
    assert.equal(tx.blockNumber,receipt.blockNumber);
    assert.ok(BigInt(receipt.blockNumber)>BigInt(source.number));
    assert.equal((await rpc('eth_getBlockByNumber',[receipt.blockNumber,false])).hash,receipt.blockHash);
    const status = BigInt(receipt.status);
    assert.ok(status===0n || status===1n);
    if (status === 1n) successful.push(hash);
    else {
      // Record only canonical, public fields. A failed receipt alone does not
      // distinguish an out-of-gas error from other causes of a revert.
      assert.match(receipt.blockHash, /^0x[0-9a-f]{64}$/i);
      assert.ok(BigInt(receipt.gasUsed) > 0n && BigInt(receipt.gasUsed) <= BigInt(tx.gas), 'Invalid failed attempt gas');
      failed.push({
        transactionHash:hash, nonce:hex(nonce), action:action.name, status:hex(status),
        blockNumber:hex(receipt.blockNumber), blockHash:receipt.blockHash,
        gasLimit:hex(tx.gas), gasUsed:hex(receipt.gasUsed)
      });
    }
    nonce++;
  }
  return {successful,failed,nonce};
}

export function bufferedGas(...samples) {
  const values = samples.map(x=>BigInt(x));
  assert.ok(values.length && values.every(x=>x>=21000n), 'Invalid gas estimate');
  const limit = (values.reduce((a,b)=>a>b?a:b) * 130n + 99n) / 100n;
  assert.ok(limit <= maxGas, 'Gas estimate exceeds admin call budget');
  return limit;
}

// Simulate in order using the node's active gas rules. Later actions depend
// on writes from earlier ones and cannot be estimated independently up front.
export async function simulateRemaining(rpc, plan, progress, block) {
  const remaining = plan.actions.slice(progress.successful.length);
  const price = BigInt(await rpc('eth_gasPrice',[]));
  const blockStateCalls = remaining.map(({input},i)=>({calls:[{
    from:plan.owner, to:plan.entry, input, nonce:hex(progress.nonce+BigInt(i)),
    gas:hex(maxGas), gasPrice:hex(price*2n + BigInt(block.baseFeePerGas))
  }]}));
  const blocks = await rpc('eth_simulateV1',[{blockStateCalls,validation:true},block.number]);
  assert.equal(blocks.length, remaining.length, 'Incomplete simulation');
  return blocks.map(({calls},i)=>{
    assert.equal(calls.length,1);
    const [call] = calls;
    assert.ok(!call.error && BigInt(call.status)===1n, 'Simulation failed: '+remaining[i].name);
    const gas = BigInt(call.gasUsed);
    return {action:remaining[i],nonce:progress.nonce+BigInt(i),gas,limit:bufferedGas(gas)};
  });
}

export async function sendRemaining({rpc, plan, estimates, signer, url, idle, remember, cast=invoke}) {
  assert.ok(signer && !signer.startsWith('-'), 'Owner keystore required');
  assert.equal(lower(cast(['wallet','address','--account',signer])),lower(plan.owner),'Keystore owner mismatch');
  for (const {action,nonce,gas} of estimates) {
    await idle(rpc,plan.owner,nonce);
    const latest = await rpc('eth_estimateGas',[{from:plan.owner,to:plan.entry,data:action.input},'latest']);
    const limit = bufferedGas(gas,latest);
    console.log('Signing',action.name,'nonce',String(nonce),'gas limit',String(limit));
    const hash = cast(['send',plan.entry,action.input,'--rpc-url',url,'--chain',String(plan.chainId),
      '--account',signer,'--from',plan.owner,'--nonce',String(nonce),'--value','0','--gas-limit',String(limit),'--async']);
    assert.match(hash,/^0x[0-9a-f]{64}$/i,'Missing Cast hash; check owner nonce before resuming');
    remember(hash);
    console.log('Sent',hash);
    let receipt;
    for (let i=0; i<90; i++) {
      receipt = await rpc('eth_getTransactionReceipt',[hash]);
      if (receipt) break;
      await delay(2000);
    }
    assert.ok(receipt && lower(receipt.transactionHash)===lower(hash),'Receipt not available; inspect checkpoint');
    assert.equal(BigInt(receipt.status),1n,'Transaction reverted: '+hash);
    console.log('Confirmed',action.name,'gas used',Number(receipt.gasUsed));
  }
}
