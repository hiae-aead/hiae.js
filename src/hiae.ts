import { AESL_inplace } from "./aes.js";
import { C0, C1 } from "./constants.js";
import {
  BLOCK_SIZE,
  type Block,
  type EncryptResult,
  KEY_SIZE,
  NONCE_SIZE,
  STATE_BLOCKS,
  type State,
} from "./types.js";
import { cloneBlock, ctEq, xor, xor_inplace, zeroBlock } from "./utils.js";

function bitLength(byteLength: number): bigint {
  return BigInt(byteLength) * 8n;
}

function writeLE64(x: bigint, out: Uint8Array, offset: number): void {
  const low = Number(x & 0xffffffffn);
  const high = Number((x >> 32n) & 0xffffffffn);

  out[offset] = low & 0xff;
  out[offset + 1] = (low >> 8) & 0xff;
  out[offset + 2] = (low >> 16) & 0xff;
  out[offset + 3] = (low >> 24) & 0xff;
  out[offset + 4] = high & 0xff;
  out[offset + 5] = (high >> 8) & 0xff;
  out[offset + 6] = (high >> 16) & 0xff;
  out[offset + 7] = (high >> 24) & 0xff;
}

function absorbPadded(state: HiAEState, data: Uint8Array): void {
  const partialBytes = data.length % BLOCK_SIZE;
  const fullBytes = data.length - partialBytes;

  for (let offset = 0; offset < fullBytes; offset += BLOCK_SIZE) {
    state.absorbOffset(data, offset);
  }

  if (partialBytes > 0) {
    const block = new Uint8Array(BLOCK_SIZE);
    block.set(data.subarray(fullBytes));
    state.absorb(block);
  }
}

/**
 * HiAE state class managing the 2048-bit internal state
 */
export class HiAEState {
  private state: State;
  private head: number;
  // Pre-allocated work buffers to avoid allocations in hot paths
  private workBuffer1: Uint8Array;
  private workBuffer2: Uint8Array;
  private blockBuffer: Uint8Array;

  constructor() {
    this.state = new Array(STATE_BLOCKS);
    this.head = 0;
    for (let i = 0; i < STATE_BLOCKS; i++) {
      this.state[i] = zeroBlock();
    }
    this.workBuffer1 = new Uint8Array(BLOCK_SIZE);
    this.workBuffer2 = new Uint8Array(BLOCK_SIZE);
    this.blockBuffer = new Uint8Array(BLOCK_SIZE);
  }

  /**
   * Core update function
   */
  private update(xi: Block): void {
    const head = this.head;
    const s0 = this.state[head];
    const s1 = this.state[(head + 1) & 15];
    const s3 = this.state[(head + 3) & 15];
    const s13 = this.state[(head + 13) & 15];

    this.workBuffer1.set(s0);
    xor_inplace(this.workBuffer1, s1);
    AESL_inplace(this.workBuffer1);
    xor_inplace(this.workBuffer1, xi);

    this.workBuffer2.set(s13);
    AESL_inplace(this.workBuffer2);
    xor_inplace(this.workBuffer2, this.workBuffer1);

    this.state[head] = this.workBuffer2;
    this.workBuffer2 = s0; // Reuse the old state[0] buffer

    xor_inplace(s3, xi);
    xor_inplace(s13, xi);
    this.head = (head + 1) & 15;
  }

  /**
   * Update function with encryption, writing the ciphertext into out.
   */
  private updateEncInto(mi: Block, out: Uint8Array, outOffset: number): void {
    this.updateEncOffsetInto(mi, 0, out, outOffset);
  }

  private updateEncOffsetInto(
    mi: Uint8Array,
    miOffset: number,
    out: Uint8Array,
    outOffset: number,
  ): void {
    const head = this.head;
    const s0 = this.state[head];
    const s1 = this.state[(head + 1) & 15];
    const s3 = this.state[(head + 3) & 15];
    const s9 = this.state[(head + 9) & 15];
    const s13 = this.state[(head + 13) & 15];
    const w1 = this.workBuffer1;
    const w2 = this.workBuffer2;

    w1.set(s0);
    xor_inplace(w1, s1);
    AESL_inplace(w1);

    for (let i = 0; i < BLOCK_SIZE; i++) {
      const m = mi[miOffset + i];
      w1[i] ^= m;
      out[outOffset + i] = w1[i] ^ s9[i];
    }

    w2.set(s13);
    AESL_inplace(w2);
    xor_inplace(w2, w1);

    this.state[head] = w2;
    this.workBuffer2 = s0; // Reuse the old state[0] buffer

    for (let i = 0; i < BLOCK_SIZE; i++) {
      const m = mi[miOffset + i];
      s3[i] ^= m;
      s13[i] ^= m;
    }
    this.head = (head + 1) & 15;
  }

  /**
   * Update function with decryption, writing the plaintext into out.
   */
  private updateDecInto(ci: Block, out: Uint8Array, outOffset: number): void {
    this.updateDecOffsetInto(ci, 0, out, outOffset);
  }

  private updateDecOffsetInto(
    ci: Uint8Array,
    ciOffset: number,
    out: Uint8Array,
    outOffset: number,
  ): void {
    const head = this.head;
    const s0 = this.state[head];
    const s1 = this.state[(head + 1) & 15];
    const s3 = this.state[(head + 3) & 15];
    const s9 = this.state[(head + 9) & 15];
    const s13 = this.state[(head + 13) & 15];
    const w1 = this.workBuffer1;
    const w2 = this.workBuffer2;

    for (let i = 0; i < BLOCK_SIZE; i++) {
      w1[i] = ci[ciOffset + i] ^ s9[i];
    }

    w2.set(s0);
    xor_inplace(w2, s1);
    AESL_inplace(w2);

    for (let i = 0; i < BLOCK_SIZE; i++) {
      out[outOffset + i] = w2[i] ^ w1[i];
    }

    w2.set(s13);
    AESL_inplace(w2);
    xor_inplace(w2, w1);

    this.state[head] = w2;
    this.workBuffer2 = s0; // Reuse the old state[0] buffer

    for (let i = 0; i < BLOCK_SIZE; i++) {
      const mi = out[outOffset + i];
      s3[i] ^= mi;
      s13[i] ^= mi;
    }
    this.head = (head + 1) & 15;
  }

  /**
   * Diffuse function - performs 32 update rounds, alternating between x0 and x1
   */
  private diffuse(x0: Block, x1: Block): void {
    for (let i = 0; i < 16; i++) {
      this.update(x0);
      this.update(x1);
    }
  }

  /**
   * Initialize state with key and nonce
   */
  init(key: Uint8Array, nonce: Uint8Array): void {
    if (key.length !== KEY_SIZE) {
      throw new Error(`Invalid key size: expected ${KEY_SIZE} bytes, got ${key.length}`);
    }
    if (nonce.length !== NONCE_SIZE) {
      throw new Error(`Invalid nonce size: expected ${NONCE_SIZE} bytes, got ${nonce.length}`);
    }

    const k0 = key.subarray(0, 16);
    const k1 = key.subarray(16, 32);
    this.head = 0;

    // Initialize state blocks
    this.state[0] = cloneBlock(C0);
    this.state[1] = cloneBlock(k0);
    this.state[2] = cloneBlock(C0);
    this.state[3] = cloneBlock(nonce);
    this.state[4] = zeroBlock();
    this.state[5] = cloneBlock(k0);
    this.state[6] = zeroBlock();
    this.state[7] = cloneBlock(C1);
    this.state[8] = cloneBlock(k1);
    this.state[9] = zeroBlock();
    this.state[10] = xor(nonce, k1);
    this.state[11] = cloneBlock(C0);
    this.state[12] = cloneBlock(C1);
    this.state[13] = cloneBlock(k1);
    this.state[14] = zeroBlock();
    this.state[15] = xor(C0, C1);

    // Diffuse with k0 and k1
    this.diffuse(k0, k1);
  }

  /**
   * Absorb a block of associated data
   */
  absorb(ai: Block): void {
    this.update(ai);
  }

  absorbOffset(data: Uint8Array, offset: number): void {
    for (let i = 0; i < BLOCK_SIZE; i++) {
      this.blockBuffer[i] = data[offset + i];
    }
    this.update(this.blockBuffer);
  }

  /**
   * Encrypt a block into out.
   */
  encInto(mi: Block, out: Uint8Array, outOffset = 0): void {
    this.updateEncInto(mi, out, outOffset);
  }

  encOffsetInto(mi: Uint8Array, miOffset: number, out: Uint8Array, outOffset = 0): void {
    this.updateEncOffsetInto(mi, miOffset, out, outOffset);
  }

  /**
   * Encrypt a block.
   */
  enc(mi: Block): Block {
    const ci = new Uint8Array(BLOCK_SIZE);
    this.updateEncInto(mi, ci, 0);
    return ci;
  }

  /**
   * Decrypt a block into out.
   */
  decInto(ci: Block, out: Uint8Array, outOffset = 0): void {
    this.updateDecInto(ci, out, outOffset);
  }

  decOffsetInto(ci: Uint8Array, ciOffset: number, out: Uint8Array, outOffset = 0): void {
    this.updateDecOffsetInto(ci, ciOffset, out, outOffset);
  }

  /**
   * Decrypt a block.
   */
  dec(ci: Block): Block {
    const mi = new Uint8Array(BLOCK_SIZE);
    this.updateDecInto(ci, mi, 0);
    return mi;
  }

  /**
   * Decrypt a partial block into out.
   */
  decPartialInto(cn: Uint8Array, out: Uint8Array, outOffset = 0): void {
    const head = this.head;
    const s9 = this.state[(head + 9) & 15];

    this.workBuffer1.set(this.state[head]);
    xor_inplace(this.workBuffer1, this.state[(head + 1) & 15]);
    AESL_inplace(this.workBuffer1);

    this.blockBuffer.set(cn);
    for (let i = 0; i < cn.length; i++) {
      this.workBuffer1[i] ^= cn[i];
    }
    for (let i = cn.length; i < BLOCK_SIZE; i++) {
      this.blockBuffer[i] = this.workBuffer1[i] ^ s9[i];
    }

    this.updateDecInto(this.blockBuffer, this.blockBuffer, 0);
    for (let i = 0; i < cn.length; i++) {
      out[outOffset + i] = this.blockBuffer[i];
    }
  }

  /**
   * Decrypt a partial block.
   */
  decPartial(cn: Uint8Array): Uint8Array {
    const mi = new Uint8Array(cn.length);
    this.decPartialInto(cn, mi, 0);
    return mi;
  }

  /**
   * Finalize and produce authentication tag
   */
  finalize(adLenBits: bigint, msgLenBits: bigint): Block {
    const lenBlock = new Uint8Array(BLOCK_SIZE);
    writeLE64(adLenBits, lenBlock, 0);
    writeLE64(msgLenBits, lenBlock, 8);

    this.diffuse(lenBlock, lenBlock);

    // XOR all state blocks to produce tag
    const tag = cloneBlock(this.state[this.head]);
    for (let i = 1; i < STATE_BLOCKS; i++) {
      xor_inplace(tag, this.state[(this.head + i) & 15]);
    }

    return tag;
  }
}

/**
 * Encrypt a message with associated data
 */
export function encrypt(
  msg: Uint8Array,
  ad: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
): EncryptResult {
  const state = new HiAEState();
  state.init(key, nonce);
  absorbPadded(state, ad);

  const ct = new Uint8Array(msg.length);
  const partialBytes = msg.length % BLOCK_SIZE;
  const fullBytes = msg.length - partialBytes;

  for (let offset = 0; offset < fullBytes; offset += BLOCK_SIZE) {
    state.encOffsetInto(msg, offset, ct, offset);
  }

  if (partialBytes > 0) {
    const block = new Uint8Array(BLOCK_SIZE);
    const encryptedBlock = new Uint8Array(BLOCK_SIZE);
    block.set(msg.subarray(fullBytes));
    state.encInto(block, encryptedBlock, 0);
    ct.set(encryptedBlock.subarray(0, partialBytes), fullBytes);
  }

  return {
    ciphertext: ct,
    tag: state.finalize(bitLength(ad.length), bitLength(msg.length)),
  };
}

/**
 * Decrypt a ciphertext with associated data and verify authentication tag
 */
export function decrypt(
  ct: Uint8Array,
  tag: Uint8Array,
  ad: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
): Uint8Array | null {
  const state = new HiAEState();
  state.init(key, nonce);
  absorbPadded(state, ad);

  const msg = new Uint8Array(ct.length);
  const partialBytes = ct.length % BLOCK_SIZE;
  const fullBytes = ct.length - partialBytes;

  for (let offset = 0; offset < fullBytes; offset += BLOCK_SIZE) {
    state.decOffsetInto(ct, offset, msg, offset);
  }

  if (partialBytes > 0) {
    state.decPartialInto(ct.subarray(fullBytes), msg, fullBytes);
  }

  const expectedTag = state.finalize(bitLength(ad.length), bitLength(ct.length));
  if (!ctEq(tag, expectedTag)) {
    // Clear sensitive data
    msg.fill(0);
    return null;
  }

  return msg;
}

/**
 * Generate keystream (stream cipher mode)
 */
export function stream(len: number, key: Uint8Array, nonce?: Uint8Array): Uint8Array {
  if (len === 0) {
    return new Uint8Array(0);
  }

  const state = new HiAEState();
  state.init(key, nonce || new Uint8Array(NONCE_SIZE));

  const output = new Uint8Array(len);
  const zero = new Uint8Array(BLOCK_SIZE);
  const partialBytes = len % BLOCK_SIZE;
  const fullBytes = len - partialBytes;

  for (let offset = 0; offset < fullBytes; offset += BLOCK_SIZE) {
    state.encOffsetInto(zero, 0, output, offset);
  }

  if (partialBytes > 0) {
    const block = new Uint8Array(BLOCK_SIZE);
    state.encInto(zero, block, 0);
    output.set(block.subarray(0, partialBytes), fullBytes);
  }

  return output;
}

/**
 * Generate MAC (authentication only mode)
 */
export function mac(data: Uint8Array, key: Uint8Array, nonce: Uint8Array): Uint8Array {
  const state = new HiAEState();
  state.init(key, nonce);
  absorbPadded(state, data);

  return state.finalize(bitLength(data.length), 0n);
}
