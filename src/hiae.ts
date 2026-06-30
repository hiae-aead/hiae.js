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
    state.absorb(data.subarray(offset, offset + BLOCK_SIZE));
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
  // Pre-allocated work buffers to avoid allocations in hot paths
  private workBuffer1: Uint8Array;
  private workBuffer2: Uint8Array;
  private blockBuffer: Uint8Array;

  constructor() {
    this.state = new Array(STATE_BLOCKS);
    for (let i = 0; i < STATE_BLOCKS; i++) {
      this.state[i] = zeroBlock();
    }
    this.workBuffer1 = new Uint8Array(BLOCK_SIZE);
    this.workBuffer2 = new Uint8Array(BLOCK_SIZE);
    this.blockBuffer = new Uint8Array(BLOCK_SIZE);
  }

  /**
   * State rotation function - rotates blocks one position to the left
   */
  private rol(): void {
    const temp = this.state[0];
    for (let i = 0; i < STATE_BLOCKS - 1; i++) {
      this.state[i] = this.state[i + 1];
    }
    this.state[STATE_BLOCKS - 1] = temp;
  }

  /**
   * Core update function
   */
  private update(xi: Block): void {
    this.workBuffer1.set(this.state[0]);
    xor_inplace(this.workBuffer1, this.state[1]);
    AESL_inplace(this.workBuffer1);
    xor_inplace(this.workBuffer1, xi);

    this.workBuffer2.set(this.state[13]);
    AESL_inplace(this.workBuffer2);
    xor_inplace(this.workBuffer2, this.workBuffer1);

    const temp = this.state[0];
    this.state[0] = this.workBuffer2;
    this.workBuffer2 = temp; // Reuse the old state[0] buffer

    xor_inplace(this.state[3], xi);
    xor_inplace(this.state[13], xi);
    this.rol();
  }

  /**
   * Update function with encryption, writing the ciphertext into out.
   */
  private updateEncInto(mi: Block, out: Uint8Array, outOffset: number): void {
    this.workBuffer1.set(this.state[0]);
    xor_inplace(this.workBuffer1, this.state[1]);
    AESL_inplace(this.workBuffer1);
    xor_inplace(this.workBuffer1, mi);

    for (let i = 0; i < BLOCK_SIZE; i++) {
      out[outOffset + i] = this.workBuffer1[i] ^ this.state[9][i];
    }

    this.workBuffer2.set(this.state[13]);
    AESL_inplace(this.workBuffer2);
    xor_inplace(this.workBuffer2, this.workBuffer1);

    const temp = this.state[0];
    this.state[0] = this.workBuffer2;
    this.workBuffer2 = temp; // Reuse the old state[0] buffer

    xor_inplace(this.state[3], mi);
    xor_inplace(this.state[13], mi);
    this.rol();
  }

  /**
   * Update function with decryption, writing the plaintext into out.
   */
  private updateDecInto(ci: Block, out: Uint8Array, outOffset: number): void {
    this.workBuffer1.set(ci);
    xor_inplace(this.workBuffer1, this.state[9]);

    this.workBuffer2.set(this.state[0]);
    xor_inplace(this.workBuffer2, this.state[1]);
    AESL_inplace(this.workBuffer2);

    for (let i = 0; i < BLOCK_SIZE; i++) {
      out[outOffset + i] = this.workBuffer2[i] ^ this.workBuffer1[i];
    }

    this.workBuffer2.set(this.state[13]);
    AESL_inplace(this.workBuffer2);
    xor_inplace(this.workBuffer2, this.workBuffer1);

    const temp = this.state[0];
    this.state[0] = this.workBuffer2;
    this.workBuffer2 = temp; // Reuse the old state[0] buffer

    for (let i = 0; i < BLOCK_SIZE; i++) {
      const mi = out[outOffset + i];
      this.state[3][i] ^= mi;
      this.state[13][i] ^= mi;
    }
    this.rol();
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

  /**
   * Encrypt a block into out.
   */
  encInto(mi: Block, out: Uint8Array, outOffset = 0): void {
    this.updateEncInto(mi, out, outOffset);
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
    this.workBuffer1.set(this.state[0]);
    xor_inplace(this.workBuffer1, this.state[1]);
    AESL_inplace(this.workBuffer1);

    this.blockBuffer.set(cn);
    for (let i = 0; i < cn.length; i++) {
      this.workBuffer1[i] ^= cn[i];
    }
    for (let i = cn.length; i < BLOCK_SIZE; i++) {
      this.blockBuffer[i] = this.workBuffer1[i] ^ this.state[9][i];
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
    const tag = cloneBlock(this.state[0]);
    for (let i = 1; i < STATE_BLOCKS; i++) {
      xor_inplace(tag, this.state[i]);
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
    state.encInto(msg.subarray(offset, offset + BLOCK_SIZE), ct, offset);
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
    state.decInto(ct.subarray(offset, offset + BLOCK_SIZE), msg, offset);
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
    state.encInto(zero, output, offset);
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
