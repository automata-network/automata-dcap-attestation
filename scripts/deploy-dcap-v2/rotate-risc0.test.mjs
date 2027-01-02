import test from 'node:test';
import assert from 'node:assert/strict';
import {checkRotation, readRotation, sequenceHash, finalizedRotation, requireIdleOwner} from './rotate-risc0.mjs';
import {digest, frozenRoute} from './replacement.mjs';
import {rotationActions,rotationProgress,confirmedAttempts,bufferedGas,simulateRemaining,sendRemaining} from './rotation-calls.mjs';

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

function interrupted() {
  const {config,manifest} = fixture();
  config.programs.forEach((p,i) => { p.id = id(i+10); });
  const {previous,next} = checkRotation(config,manifest);
  const actions = rotationActions(previous,next);
  const plan = {owner:config.owner,entry:addr(2),chainId:560048,actions,source:{number:4,nonce:299}};
  const hashes = [id(80),id(81),id(82)];
  const txs = hashes.map((hash,i)=>({hash,from:plan.owner,to:plan.entry,value:'0x0',gas:'0x215da',
    chainId:'0x88bb0',nonce:299+i,input:actions[i===0?0:1].input,blockNumber:6+i,blockHash:id(i+6)}));
  const receipts = txs.map((tx,i)=>({...tx,transactionHash:tx.hash,status:i===1?'0x0':'0x1',gasUsed:'0x215da'}));
  const rpc = async (method,[arg])=>{
    if (method==='eth_getTransactionByHash') return txs[hashes.indexOf(arg)];
    if (method==='eth_getTransactionReceipt') return receipts[hashes.indexOf(arg)];
    if (method==='eth_getBlockByNumber') return arg==='finalized' ? {number:8,hash:id(8)} : {hash:id(arg)};
    throw Error(method);
  };
  return {rpc,hashes,plan,txs,receipts,previous,next};
}

test('partial readback requires a frozen old route and no new route',async()=>{
  const {manifest,config,events,rpc}=fixture();
  const check=()=>readRotation(manifest,rpc,config.programs,false,true);
  await assert.rejects(check,/history/);
  events.push({backend:1,selector:prior,verifier:frozenRoute});
  await check();
  events.push({backend:1,selector:current,verifier:addr(3)});
  await assert.rejects(check,/history/);
});

test('recovery consumes a reverted nonce, not the failed action, and preserves the successful freeze',async()=>{
  const {rpc,hashes,plan,previous,next}=interrupted();
  const partial=await confirmedAttempts(rpc,plan,hashes.slice(0,2));
  const failed = [{transactionHash:hashes[1], nonce:'0x12c', action:'addProgramIdentifierV2',
    status:'0x0', blockNumber:'0x7', blockHash:id(7), gasLimit:'0x215da', gasUsed:'0x215da'}];
  assert.deepEqual(partial,{successful:[hashes[0]],failed,nonce:301n});
  assert.equal(plan.actions[partial.successful.length].name,'addProgramIdentifierV2');
  const progress=await confirmedAttempts(rpc,plan,hashes);
  assert.deepEqual(progress,{successful:[hashes[0],hashes[2]],failed,nonce:302n});
  const snapshot = count => rotationProgress(previous,plan.actions,count);
  assert.deepEqual(snapshot(1),{programs:previous,defaultProgram:previous[0].id,frozen:true,rotated:false});
  assert.deepEqual(snapshot(2).programs,[...previous,next[0]]);
  assert.equal(snapshot(3).defaultProgram,previous[0].id);
  assert.equal(snapshot(4).defaultProgram,next[0].id);
  assert.deepEqual(snapshot(6).programs,next);
  assert.equal(snapshot(6).rotated,false);
  assert.equal(snapshot(7).rotated,true);
});

test('publication rechecks reverted attempts separately from successful actions',async()=>{
  const {rpc,hashes,plan,receipts}=interrupted();
  const {successful,failed}=await confirmedAttempts(rpc,plan,hashes);
  const check=(failures=failed)=>finalizedRotation(rpc,successful,plan.owner,plan.entry,plan.source.number,failures);
  assert.deepEqual(await check(),{number:8,hash:id(8)});
  await assert.rejects(check([...failed,...failed]),/Duplicate attempt/);
  await assert.rejects(check([{...failed[0],transactionHash:successful[0]}]),/Duplicate attempt/);
  for (const edit of [{status:'0x1'}, {gasUsed:1}, {blockHash:id(90)}, {blockNumber:6}]) {
    const saved=receipts[1];
    receipts[1]={...saved,...edit};
    await assert.rejects(check());
    receipts[1]=saved;
  }
  // Only the freeze is finalized, not the subsequent failed registration.
  const pending=(method,args)=>args[0]==='finalized' ? {number:6,hash:id(6)} : rpc(method,args);
  assert.equal(await finalizedRotation(pending,successful.slice(0,1),plan.owner,plan.entry,4,failed),null);
  receipts[1].gasUsed='0x215db';
  await assert.rejects(confirmedAttempts(rpc,plan,hashes),/Invalid failed attempt gas/);
});

test('refuse missing receipts, reorgs, nonce gaps, duplicate hashes and changed transactions',async()=>{
  const {rpc,hashes,plan,txs,receipts}=interrupted();
  await assert.rejects(confirmedAttempts(rpc,plan,[hashes[0],hashes[0]]));
  for (const edit of [{input:plan.actions[2].input},{nonce:301},{chainId:1},{from:addr(4)},
    {value:1},{to:addr(4)},{blockHash:id(90)}]) {
    const saved=txs[1];
    txs[1]={...saved,...edit};
    await assert.rejects(confirmedAttempts(rpc,plan,hashes));
    txs[1]=saved;
  }
  receipts[1]=null;
  await assert.rejects(confirmedAttempts(rpc,plan,hashes),/Missing/);
});

test('chain simulation is ordered, starts at the next nonce and rejects partial responses or failed calls',async()=>{
  const {plan}=interrupted();
  const progress={successful:[id(80)],nonce:301n};
  const block={number:'0xa',baseFeePerGas:'0x42'};
  const blocks=plan.actions.slice(1).map(()=>({calls:[{gasUsed:364204,status:'0x1'}]}));
  const rpc=async(method,params)=>{
    if(method==='eth_gasPrice') return '0x42';
    assert.equal(method,'eth_simulateV1');
    assert.equal(params[0].validation,true);
    assert.equal(params[1],block.number);
    const calls=params[0].blockStateCalls.map(b=>b.calls[0]);
    assert.deepEqual(calls.map(c=>Number(c.nonce)),[301,302,303,304,305,306]);
    assert.deepEqual(calls.map(c=>c.input),plan.actions.slice(1).map(a=>a.input));
    return blocks;
  };
  const simulate=()=>simulateRemaining(rpc,plan,progress,block);
  assert.equal((await simulate())[0].limit,473466n);
  assert.equal(bufferedGas(364204,368262),478741n);
  assert.throws(()=>bufferedGas(900000),/budget/);
  assert.throws(()=>bufferedGas(0));
  blocks[1].calls[0].status='0x0';
  await assert.rejects(simulate(),/Simulation failed/);
  blocks.pop();
  await assert.rejects(simulate(),/Incomplete/);
});

test('Cast pins owner, chain, nonce and calldata; checkpoint precedes receipt; revert stops the batch',async()=>{
  const {plan}=interrupted();
  const estimates=plan.actions.slice(1).map((action,i)=>({action,nonce:BigInt(301+i),gas:364204n}));
  const saved=[],sent=[];
  const opts={plan,estimates,signer:'deployer',url:'https://unit-test.invalid',
    idle:requireIdleOwner,remember:h=>saved.push(h),
    cast:args=>{
      if(args[0]==='wallet') return plan.owner;
      const option=k=>args[args.indexOf(k)+1];
      assert.deepEqual(args.slice(0,3),['send',plan.entry,estimates[sent.length].action.input]);
      assert.equal(option('--account'),'deployer');
      assert.equal(option('--chain'),'560048');
      assert.equal(option('--from'),plan.owner);
      assert.equal(option('--gas-limit'),'478741');
      assert.equal(Number(option('--nonce')),301+sent.length);
      sent.push(args);
      return id(sent.length);
    },
    rpc:async(method,[arg])=>{
      if(method==='eth_getTransactionCount') return 301+sent.length;
      if(method==='eth_estimateGas') return 368262;
      assert.equal(method,'eth_getTransactionReceipt');
      assert.equal(saved.at(-1),arg);
      return {transactionHash:arg,status:sent.length===2?'0x0':'0x1',gasUsed:364204};
    }
  };
  await assert.rejects(sendRemaining({...opts,cast:()=>addr(5)}),/owner mismatch/);
  await assert.rejects(sendRemaining({...opts,rpc:async()=>305}),/nonce/);
  assert.equal(sent.length,0);
  await assert.rejects(sendRemaining(opts),/reverted/);
  assert.deepEqual(saved,[id(1),id(2)]);
  assert.equal(sent.length,2);
});
