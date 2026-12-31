import test from 'node:test';
import assert from 'node:assert/strict';
import {checkRotation, readRotation, sequenceHash, finalizedRotation, requireIdleOwner} from './rotate-risc0.mjs';
import {digest, frozenRoute} from './replacement.mjs';

const addr = n => '0x' + n.toString(16).padStart(40,'0');
const id = n => '0x' + n.toString(16).padStart(64,'0');
const current = '0x2f34b762', prior = '0xe71e6620';
function fixture(rotated = false) {
  const programs = [false,true].map((minCheck, i) => ({backend:1, minCheck, id:id(1+i), verifier:addr(3),
    buildSdkVersion:'3.1.0', proofSelector:prior, evidenceSha256:'a'.repeat(64)}));
  const config = {mode:'rotate-risc0',chainId:560048,owner:addr(1),programs:programs.map(p=>({...p,
    buildSdkVersion:'3.2.0',proofSelector:current,buildSourceCommit:'1'.repeat(40),
    artifactSha256:'2'.repeat(64), evidenceSha256:'3'.repeat(64)}))};
  const contracts = {AutomataDcapAttestationV2:addr(2),V3QuoteVerifierV2:addr(4),V4QuoteVerifierV2:addr(5),V5QuoteVerifierV2:addr(6)};
  const manifest = {currentPromoted:false,plan:{contracts,owner:addr(1),programs,chainId:560048},
    migratedSp1:{programs:[{id:id(4),minCheck:false}],selector:'0x4388a21c',defaultId:id(4), verifier:addr(7)},
    transactions:[{contractAddress:addr(2),transactionHash:id(6)}],
    runtimeSha256:Object.fromEntries(Object.keys(contracts).map(k=>[k,digest(Buffer.from('00','hex'))]))};
  const events = [{backend:1,selector:prior,verifier:addr(3)}];
  if (rotated) events.push({backend:1,selector:prior,verifier:frozenRoute},{backend:1,selector:current,verifier:addr(3)});
  const rpc = {
    receipt:async()=>({status:'0x1',blockNumber:'0x1',contractAddress:addr(2)}),
    code:async()=> '0x00',
    routeEvents:async()=>events,
    route:async(_,backend,s)=>backend===2 ? addr(7) : events.findLast(e=>e.selector===s)?.verifier ?? addr(0),
    call:async(_,sig,type,b,k)=>{
      switch(sig) {
        case 'zkVerifierV2(uint8)': return b===1 ? addr(3) : addr(7);
        case 'programIdentifierV2(uint8)': return b===1 ? id(1) : id(4);
        case 'programIdentifiersV2(uint8)': return b===1 ? [id(2),id(1)] : [id(4)];
        case 'programModeV2(uint8,bytes32)': return [true,k===id(2)];
        case 'quoteVerifiers(uint16)': return addr(b+1);
        case 'paused()': case 'zkV2Paused()': return false;
        case 'owner()': return addr(1);
        case 'getBp()': return '0';
        case 'verifiers(bytes4)': return addr(8);
        case 'verifier()': return addr(9);
        case 'SELECTOR()': return current;
        case 'VERSION()': return '3.2.0';
        default: throw Error(sig);
      }
    }
  };
  return {manifest, config, events, rpc};
}

test('same native IDs still require fresh builds; swapped modes, stale config and wrong chain refused',()=>{
  const {manifest,config} = fixture();
  checkRotation(config,manifest);
  for(const edits of [{id:id(2)}, {proofSelector:prior}, {buildSdkVersion:'3.1.0'}, {evidenceSha256:'a'.repeat(64)},
    {verifier:addr(5)},{buildSourceCommit:'f'.repeat(40)}]){
    const changed = structuredClone(config);
    Object.assign(changed.programs[0],edits);
    assert.throws(()=>checkRotation(changed,manifest));
  }
  assert.throws(()=>checkRotation({...config,chainId:1},manifest));
});

test('resume binds the nonce, owner, entrypoint, exact ordered calldata and chain to the simulation',()=>{
  const {config,manifest} = fixture();
  const {previous,next} = checkRotation(config,manifest);
  const sequence = {chain:560048,transactions:[0,1].map(i=>({transactionType:'CALL',
    transaction:{from:addr(1),to:addr(2),chainId:560048,input:id(i),value:0,nonce:i}}))};
  const hash = r => sequenceHash(r,config,addr(2),previous,next);
  const expected = hash(sequence);
  for(const edits of [{from:addr(7)},{to:addr(3)},{value:1},{chainId:1},{nonce:42},{input:id(42)}]) {
    const changed = structuredClone(sequence);
    Object.assign(changed.transactions[0].transaction,edits);
    if ('nonce' in edits || 'input' in edits) assert.notEqual(hash(changed),expected);
    else assert.throws(()=>hash(changed));
  }
  sequence.transactions.reverse();
  assert.notEqual(hash(sequence),expected);
  sequence.transactions.pop();
  assert.throws(()=>hash(sequence));
});

test('owner must have no intervening or pending nonce before first broadcast', async()=>{
  for (const [latest,pending] of [[4,4],[5,5],[4,5]]) {
    const rpc = (method,[owner,tag]) => {
      assert.equal(method,'eth_getTransactionCount');
      assert.equal(owner,addr(1));
      return tag === 'latest' ? latest : pending;
    };
    const check = requireIdleOwner(rpc,addr(1),'0x4');
    if (pending === 4) await check;
    else await assert.rejects(check,/Owner nonce/);
  }
});

test('finalization is read-only; wait on pending blocks and reject reorgs, failed and duplicate receipts', async()=>{
  const receipt = {status:1,from:addr(1),to:addr(2),blockNumber:8,blockHash:id(8)};
  const block = {number:7,hash:id(8)};
  const rpc = async (method,[arg]) => {
    if (method==='eth_getBlockByNumber') return block;
    assert.equal(method,'eth_getTransactionReceipt');
    return {...receipt,transactionHash:arg};
  };
  const check = (hashes=[id(4),id(5)]) => finalizedRotation(rpc,hashes,addr(1),addr(2),6);
  assert.equal(await check(),null);
  block.number=8;
  assert.equal(await check(),block);
  await assert.rejects(check([id(4),id(4)]));
  for (const change of [{blockHash:id(9)},{status:0},{to:addr(3)},{from:addr(3)},{blockNumber:5}]) {
    const saved = {...receipt};
    Object.assign(receipt,change);
    await assert.rejects(check());
    Object.assign(receipt,saved);
  }
});

test('rotation requires complete route history, real freeze, preserved SP1 and active verifier',async()=>{
  for (const rotated of [false,true]) {
    const {manifest,config,rpc,events} = fixture(rotated);
    const check = () => readRotation(manifest,rpc,rotated?config.programs:manifest.plan.programs,rotated);
    await check();
    events.push({backend:1,selector:'0xdeadbeef',verifier:addr(3)});
    await assert.rejects(check,/history/);
    events.pop();
    const original = rpc.call;
    for(const [key,value] of [['paused()',true],['VERSION()','3.1.0'],['SELECTOR()',prior],['programIdentifiersV2(uint8)',[]]]){
      rpc.call = (a,s,...rest) => s===key ? value : original(a,s,...rest);
      await assert.rejects(check);
    }
    rpc.call = original;
    if (rotated) {
      const route = rpc.route;
      rpc.route = (a,b,s) => s===prior ? addr(0) : route(a,b,s);
      await assert.rejects(check);
    }
  }
});
