# HiAE

A TypeScript implementation of the HiAE (High-throughput Authenticated Encryption) algorithm as specified in [draft-pham-cfrg-hiae](https://hiae-aead.github.io/draft-pham-hiae/draft-pham-cfrg-hiae.html).

## Overview

HiAE is a high-throughput authenticated encryption algorithm designed for next-generation wireless systems (6G) and high-speed data transmission applications.
This package has no runtime dependencies and works in Node.js, Bun, Deno, and browsers.

It provides:

- Full authenticated encryption with associated data (AEAD)
- Stream cipher mode for keystream generation
- MAC mode for authentication without encryption
- Complete test coverage with all specification test vectors

## Installation

```bash
npm install hiae-aead
```

Or with Bun:

```bash
bun add hiae-aead
```

## Usage

### Basic Encryption/Decryption

```typescript
import { encrypt, decrypt } from "hiae-aead";

// 256-bit key (32 bytes)
const key = new Uint8Array(32);
// 128-bit nonce (16 bytes)
const nonce = new Uint8Array(16);

const plaintext = new TextEncoder().encode("Hello, World!");
const associatedData = new TextEncoder().encode("metadata");

// Encrypt
const { ciphertext, tag } = encrypt(plaintext, associatedData, key, nonce);

// Decrypt
const decrypted = decrypt(ciphertext, tag, associatedData, key, nonce);
if (decrypted === null) {
  console.error("Authentication failed!");
} else {
  console.log(new TextDecoder().decode(decrypted));
}
```

### Stream Cipher Mode

```typescript
import { stream } from "hiae-aead";

const keystream = stream(1024, key, nonce); // Generate 1024 bytes
```

### MAC Mode

```typescript
import { mac } from "hiae-aead";

const data = new TextEncoder().encode("Message to authenticate");
const tag = mac(data, key, nonce);
```

## API Reference

### `encrypt(msg, ad, key, nonce)`
- `msg`: Plaintext to encrypt (`Uint8Array`)
- `ad`: Associated data to authenticate (`Uint8Array`)
- `key`: 256-bit encryption key (`Uint8Array`, 32 bytes)
- `nonce`: 128-bit nonce (`Uint8Array`, 16 bytes)
- Returns: `{ ciphertext: Uint8Array, tag: Uint8Array }`

### `decrypt(ct, tag, ad, key, nonce)`
- `ct`: Ciphertext to decrypt (`Uint8Array`)
- `tag`: Authentication tag (`Uint8Array`, 16 bytes)
- `ad`: Associated data (`Uint8Array`)
- `key`: 256-bit encryption key (`Uint8Array`, 32 bytes)
- `nonce`: 128-bit nonce (`Uint8Array`, 16 bytes)
- Returns: Decrypted plaintext (`Uint8Array`) or `null` if authentication fails

### `stream(len, key, nonce?)`
- `len`: Length of keystream to generate in bytes
- `key`: 256-bit key (`Uint8Array`, 32 bytes)
- `nonce`: Optional 128-bit nonce (defaults to zeros)
- Returns: Keystream (`Uint8Array`)

### `mac(data, key, nonce)`
- `data`: Data to authenticate (`Uint8Array`)
- `key`: 256-bit key (`Uint8Array`, 32 bytes)
- `nonce`: 128-bit nonce (`Uint8Array`, 16 bytes)
- Returns: Authentication tag (`Uint8Array`, 16 bytes)

### Constants

- `BLOCK_SIZE` (`16`)
- `KEY_SIZE` (`32`)
- `NONCE_SIZE` (`16`)
- `TAG_SIZE` (`16`)

## Development

This repository uses Bun for development and testing.

```bash
bun install
bun test
bun run lint
bun run typecheck
bun run build
```

The test suite covers all specification test vectors, the AESL primitive, utility helpers, and edge cases.

## Security Notes

- **Never reuse a nonce** with the same key, as this compromises security.
- Use a cryptographically secure random number generator for keys and nonces.

## License

MIT
