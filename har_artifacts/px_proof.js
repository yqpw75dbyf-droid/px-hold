'use strict';
/**
 * PX captchav2 proof generator.
 * Produces YQFQByRtXzU= (a() fingerprint), KVkYX2w2H20= (b(nonce) encoding),
 * KVkYX2w2HW0= (sha256 of nonce), and the solved nonce itself.
 *
 * Usage:
 *   const { generateProof } = require('./px_proof');
 *   const result = await generateProof({
 *     prefix:      '5c82af03...',   // pow[0] from challenge
 *     hash_target: 'c3921ec0...',   // pow[1] from challenge
 *     difficulty:  15,              // pow[2] from challenge
 *     pxUuid:      'd95ff39d-...',  // from l0ll0l cmd
 *   });
 */
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

const wasmBytes = fs.readFileSync(path.join(__dirname, 'captcha_proof.wasm'));

// ---- wasm-bindgen heap ----
const heap = new Array(128).fill(undefined);
heap.push(undefined, null, true, false);
let heap_next = heap.length; // 132

function addHeapObject(obj) {
  if (heap_next === heap.length) heap.push(heap.length + 1);
  const idx = heap_next;
  heap_next = heap[idx];
  heap[idx] = obj;
  return idx;
}
function getObject(idx) { return heap[idx]; }
function dropObject(idx) {
  if (idx < 132) return;
  heap[idx] = heap_next;
  heap_next = idx;
}
function takeObject(idx) { const r = getObject(idx); dropObject(idx); return r; }
function isLikeNone(x) { return x === undefined || x === null; }

let cachedUint8Memory = null;
let cachedInt32Memory = null;
let WASM_VECTOR_LEN = 0;
let wasm = null;

function getMem8() {
  if (!cachedUint8Memory || !cachedUint8Memory.buffer || cachedUint8Memory.byteLength === 0)
    cachedUint8Memory = new Uint8Array(wasm.memory.buffer);
  return cachedUint8Memory;
}
function getMem32() {
  if (!cachedInt32Memory || !cachedInt32Memory.buffer || cachedInt32Memory.byteLength === 0)
    cachedInt32Memory = new Int32Array(wasm.memory.buffer);
  return cachedInt32Memory;
}

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });

function encodeStr(arg) {
  const buf = enc.encode(arg);
  const ptr = wasm.__wbindgen_malloc(buf.length, 1);
  getMem8().set(buf, ptr);
  WASM_VECTOR_LEN = buf.length;
  return ptr;
}
function getStr(ptr, len) { return dec.decode(getMem8().subarray(ptr, ptr + len)); }

// ---- wasm-bindgen imports ----
const wbg = {
  __wbindgen_string_get(arg0, arg1) {
    const obj = getObject(arg1);
    const ret = typeof obj === 'string' ? obj : undefined;
    if (isLikeNone(ret)) {
      getMem32()[arg0 / 4 + 1] = 0; getMem32()[arg0 / 4 + 0] = 0;
    } else {
      const ptr = encodeStr(ret);
      getMem32()[arg0 / 4 + 1] = WASM_VECTOR_LEN; getMem32()[arg0 / 4 + 0] = ptr;
    }
  },
  __wbindgen_object_drop_ref(arg0) { takeObject(arg0); },
  __wbindgen_string_new(arg0, arg1) { return addHeapObject(getStr(arg0, arg1)); },
  __wbg_instanceof_Window_e266f02eee43b570(arg0) {
    try { return getObject(arg0) instanceof Object; } catch { return false; }
  },
  __wbg_get_e6ae480a4b8df368(arg0, arg1, arg2) {
    // Called as (obj_idx, key_ptr, key_len) — read key string from WASM memory
    const key = (arg2 !== undefined && arg2 > 0 && arg2 < 64)
      ? getStr(arg1, arg2) : takeObject(arg1);
    const ret = getObject(arg0)[key];
    return addHeapObject(ret);
  },
  __wbg_crypto_c48a774b022d20ac(arg0) {
    const obj = getObject(arg0);
    const cr = (obj && obj.crypto) || globalThis.crypto || { getRandomValues: (b) => crypto.getRandomValues(b) };
    return addHeapObject(cr);
  },
  __wbindgen_is_object(arg0) {
    const val = getObject(arg0); return typeof val === 'object' && val !== null;
  },
  __wbg_process_298734cf255a885d(arg0) { return addHeapObject(undefined); },
  __wbg_versions_e2e78e134e3e5d01(arg0) { return addHeapObject(getObject(arg0)?.versions); },
  __wbg_node_1cd7a5d853dbea79(arg0)    { return addHeapObject(getObject(arg0)?.node); },
  __wbindgen_is_string(arg0)           { return typeof getObject(arg0) === 'string'; },
  __wbg_require_8f08ceecec0f4fee()     { return addHeapObject(require); },
  __wbg_msCrypto_bcb970640f50a1e8(arg0) {
    return addHeapObject({ getRandomValues: (buf) => crypto.getRandomValues(buf) });
  },
  __wbg_getRandomValues_37fa2ca9e4e07fab(arg0, arg1) {
    const cr = getObject(arg0); const buf = getObject(arg1);
    if (cr && typeof cr.getRandomValues === 'function') {
      cr.getRandomValues(buf);
    } else {
      globalThis.crypto.getRandomValues(buf);
    }
  },
  __wbg_randomFillSync_dc1e9a60c158336d(arg0, arg1) {
    const buf = takeObject(arg1);
    const cr = getObject(arg0);
    if (cr && typeof cr.randomFillSync === 'function') {
      cr.randomFillSync(buf);
    } else {
      require('crypto').randomFillSync(buf);
    }
  },
  __wbindgen_is_function(arg0)         { return typeof getObject(arg0) === 'function'; },
  __wbg_newnoargs_2b8b6bd7753c76ba(arg0, arg1) { return addHeapObject(new Function(getStr(arg0, arg1))); },
  __wbg_call_95d1ea488d03e4e8(arg0, arg1) {
    try { return addHeapObject(getObject(arg0).call(getObject(arg1))); }
    catch(e) { throw addHeapObject(e); }
  },
  __wbg_new_f9876326328f45ed(arg0)     { return addHeapObject(new Uint8Array(getObject(arg0))); },
  __wbg_self_e7c1f827057f6584()        { try { return addHeapObject(globalThis); } catch { return 0; } },
  __wbg_window_a09ec664e14b1b81()      { try { return addHeapObject(globalThis); } catch { return 0; } },
  __wbg_globalThis_87cbb8506fecf3a9()  { try { return addHeapObject(globalThis); } catch { return 0; } },
  __wbg_global_c85a9259e621f3db()      { try { return addHeapObject(global); }     catch { return 0; } },
  __wbindgen_is_undefined(arg0)        { return getObject(arg0) === undefined; },
  __wbg_call_9495de66fdbe016b(arg0, arg1, arg2) {
    try { return addHeapObject(getObject(arg0).call(getObject(arg1), getObject(arg2))); }
    catch(e) { throw addHeapObject(e); }
  },
  __wbg_buffer_cf65c07de34b9a08(arg0)  { return addHeapObject(getObject(arg0).buffer); },
  __wbg_newwithbyteoffsetandlength_9fb2f11355ecadf5(arg0, arg1, arg2) {
    return addHeapObject(new Uint8Array(getObject(arg0), arg1 >>> 0, arg2 >>> 0));
  },
  __wbg_new_537b7341ce90bb31(arg0)     { return addHeapObject(new Uint8Array(getObject(arg0))); },
  __wbg_set_17499e8aa4003ebd(arg0, arg1, arg2) { getObject(arg0).set(getObject(arg1), arg2 >>> 0); },
  __wbg_newwithlength_b56c882b57805732(arg0) { return addHeapObject(new Uint8Array(arg0 >>> 0)); },
  __wbg_subarray_7526649b91a252a6(arg0, arg1, arg2) {
    return addHeapObject(getObject(arg0).subarray(arg1 >>> 0, arg2 >>> 0));
  },
  __wbindgen_object_clone_ref(arg0)    { return addHeapObject(getObject(arg0)); },
  __wbindgen_throw(arg0, arg1)         { throw new Error(getStr(arg0, arg1)); },
  __wbindgen_memory()                  { return addHeapObject(wasm.memory); },
};

// ---- lazy WASM init ----
let wasmReady = null;
function initWasm() {
  if (!wasmReady) {
    wasmReady = WebAssembly.instantiate(wasmBytes, { wbg }).then(({ instance }) => {
      wasm = instance.exports;
    });
  }
  return wasmReady;
}

// ---- WASM call wrappers ----
function wasmA() {
  const retPtr = wasm.__wbindgen_add_to_stack_pointer(-16);
  wasm['a'](retPtr);
  const ptr = getMem32()[retPtr / 4 + 0];
  const len = getMem32()[retPtr / 4 + 1];
  const err = getMem32()[retPtr / 4 + 3];
  wasm.__wbindgen_add_to_stack_pointer(16);
  if (err) throw new Error('WASM a() error: heap[' + getMem32()[retPtr / 4 + 2] + ']');
  const result = getStr(ptr, len);
  if (ptr) wasm.__wbindgen_free(ptr, len, 1);
  return result;
}

function wasmB(nonce) {
  const retPtr = wasm.__wbindgen_add_to_stack_pointer(-16);
  const strPtr = encodeStr(nonce);
  const strLen = WASM_VECTOR_LEN;
  wasm['b'](retPtr, strPtr, strLen);
  const ptr    = getMem32()[retPtr / 4 + 0];
  const len    = getMem32()[retPtr / 4 + 1];
  const errIdx = getMem32()[retPtr / 4 + 2];
  const err    = getMem32()[retPtr / 4 + 3];
  wasm.__wbindgen_add_to_stack_pointer(16);
  if (err) {
    const errObj = getObject(errIdx);
    throw new Error('WASM b() error: ' + (errObj instanceof Error ? errObj.message : String(errObj)));
  }
  const result = getStr(ptr, len);
  if (ptr) wasm.__wbindgen_free(ptr, len, 1);
  return result;
}

// ---- PoW solver ----
// nonce = prefix.slice(0,-1) + hex(parseInt('0'+prefix[-1], 16) + counter>>60)
//       + slice(-difficulty, prefix_w + hex(counter & mask))
// Simplified to: nonce = prefix + hex(counter)  when w='' and e=lastHexChar
function solvePoW(prefix, hash_target, difficulty) {
  const maxIter = 1 << difficulty;
  for (let n = 0; n <= maxIter; n++) {
    const nonce = prefix + n.toString(16);
    const h = crypto.createHash('sha256').update(nonce).digest('hex');
    if (h === hash_target) return nonce;
  }
  throw new Error('PoW not found in 2^' + difficulty + ' iterations');
}

// ---- Public API ----
async function generateProof({ prefix, hash_target, difficulty, pxUuid }) {
  await initWasm();

  // Set window._pxUuid — WASM b() reads this from globalThis
  globalThis._pxUuid = pxUuid;

  const nonce        = solvePoW(prefix, hash_target, difficulty);
  const fingerprint  = wasmA();         // YQFQByRtXzU=
  const encodedNonce = wasmB(nonce);    // KVkYX2w2H20=
  const nonceHash    = crypto.createHash('sha256').update(nonce).digest('hex'); // KVkYX2w2HW0=

  return { nonce, fingerprint, encodedNonce, nonceHash };
}

module.exports = { generateProof, solvePoW, wasmA, wasmB, initWasm };

// ---- self-test ----
if (require.main === module) {
  (async () => {
    const ch1 = require('../_ch/ch_1.json');
    const [prefix, hash_target, difficulty] = ch1.ss.pow;
    const pxUuid = ch1.cmds.find(c => c.startsWith('l0ll0l')).split('|')[1];

    console.log('Challenge:', { prefix: prefix.slice(0,16)+'...', hash_target: hash_target.slice(0,16)+'...', difficulty });
    const result = await generateProof({ prefix, hash_target, difficulty, pxUuid });
    console.log('nonce:        ', result.nonce, '('+result.nonce.length+' chars)');
    console.log('nonceHash:    ', result.nonceHash, '(sha256 match:', result.nonceHash === hash_target, ')');
    console.log('fingerprint:  ', result.fingerprint.slice(0, 60) + '... ('+result.fingerprint.length+' chars)');
    console.log('encodedNonce: ', result.encodedNonce.slice(0, 60) + '... ('+result.encodedNonce.length+' chars)');
  })().catch(e => { console.error(e); process.exit(1); });
}
