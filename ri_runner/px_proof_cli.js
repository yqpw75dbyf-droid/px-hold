// CLI bridge: sinh 2 proof WASM cho px_hold.py.
//   node px_proof_cli.js <pxUuid> <nonce>
// In JSON {"a":"<YQFQByRtXzU=>","b":"<KVkYX2w2H20=>"} ra stdout.
const path=require('path');
const {initWasm,wasmA,wasmB}=require(path.join(__dirname,'..','har_artifacts','px_proof.js'));
(async()=>{
  const pxUuid=process.argv[2], nonce=process.argv[3];
  if(!pxUuid||!nonce){ console.error('usage: px_proof_cli.js <pxUuid> <nonce>'); process.exit(2); }
  await initWasm();
  globalThis._pxUuid=pxUuid;
  const a=wasmA();
  const b=wasmB(nonce);
  process.stdout.write(JSON.stringify({a,b}));
})().catch(e=>{ console.error('proof err:',e.message); process.exit(1); });
