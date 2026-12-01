import { expect, test } from "bun:test";
import { decrypt, encrypt, mac, stream } from "../src/hiae.js";

// Helper function to convert hex string to Uint8Array
function hex2bytes(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, "");
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return bytes;
}

// Helper function to convert Uint8Array to hex string
function bytes2hex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const testVectors = [
  {
    name: "Test Vector 1 - Empty plaintext, no AD",
    key: "4b7a9c3ef8d2165a0b3e5f8c9d4a7b1e2c5f8a9d3b6e4c7f0a1d2e5b8c9f4a7d",
    nonce: "a5b8c2d9e3f4a7b1c8d5e9f2a3b6c7d8",
    ad: "",
    msg: "",
    ct: "",
    tag: "a25049aa37deea054de461d10ce7840b",
  },
  {
    name: "Test Vector 2 - Single block plaintext, no AD",
    key: "2f8e4d7c3b9a5e1f8d2c6b4a9f3e7d5c1b8a6f4e3d2c9b5a8f7e6d4c3b2a1f9e",
    nonce: "7c3e9f5a1d8b4c6f2e9a5d7b3f8c1e4a",
    ad: "",
    msg: "55f00fcc339669aa55f00fcc339669aa",
    ct: "9f7212a396f6017cc97cee18c8afcea3",
    tag: "ed9e2edc8241c3184fc08972bd8e9952",
  },
  {
    name: "Test Vector 3 - Empty plaintext with AD",
    key: "9f3e7d5c4b8a2f1e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e",
    nonce: "3d8c7f2a5b9e4c1f8a6d3b7e5c2f9a4d",
    ad: "394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eafc0d1e2f30415263748",
    msg: "",
    ct: "",
    tag: "7e19c04f68f5af633bf67529cfb5e5f4",
  },
  {
    name: "Test Vector 4 - Rate-aligned plaintext (256 bytes)",
    key: "6c8f2d5a9e3b7f4c1d8a5e9f3c7b2d6a4f8e1c9b5d3a7e2f4c8b6d9a1e5f3c7d",
    nonce: "9a5c7e3f1b8d4a6c2e9f5b7d3a8c1e6f",
    ad: "",
    msg: "ffffffffffffffffffffffffffffffff".repeat(16),
    ct: "b2dd721280cbe867297633b9d0886e51ce9e5e158a4c3fcb31372c53316a6218276eeb2236a99e65aa1f875f6b9a56b4d26c37ca94fffc5b3eb899392f349768d58ddbce262797c9ec4d6e0d899784ed6a127a18ad10e052ab8668be7c82e2523fc3f355b5d5c64f6cbdb48d734f76f2c1bca23816e63f9e9c7733db4bcc7da541e3a92d7af205af6a32bbd9c3ccc688a46f6c7d718f2f0694dad96060810275a51b618a877b35a41c6841967c62503272c1bb33726baefe980361ebd1d0d8e0ede60d0243c36c9db160268ad00ca107ab0e6c23aadfbcf7716e191cdd80c3cd4a099db519a5fddfbfeb8e2fabc0245d85048f5511ee32a6ff270af379dc89e8",
    tag: "4f42c3042cba3973153673156309dd69",
  },
  {
    name: "Test Vector 5 - Rate + 1 byte plaintext",
    key: "3e9d6c5b4a8f7e2d1c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d",
    nonce: "6f2e8a5c9b3d7f1e4a8c5b9d3f7e2a6c",
    ad: "6778899aabbccddeef00112233445566",
    msg: `${"cc339669aa55f00f".repeat(32)}cc`,
    ct: "fcc852ecd11637c0ab1382975a7ae51375b21e5503e1e379ec1cb6ebc478e4ca3cfa2df41cf9a0c2588b4fe2a61e08cf65772af342f3874154713bc01517d87e229d8cfcd49481687d6d56bc7bd0bf2d7838f296337f393865fbac6aaac5685f845ab6f0eaeabcc2b72424daf76e7cb84c244311dc57a7dbc5836826d25ccc29100ca27e2958bc1dfe8e8cd1de52099a2d27cd3e5880698b401b62de1d0d8b83b111ce3526eb4d40cea3ed9d5334e46c79e8545a0c4e249d03649d2f33410749066120166103bb32cf06f46aba4cff3d4098f1ea954a6d28bb6eea68f156a92dc92ea05a982631a647392b8e051365a4467ac5af0c7f382606c58fe77246835934",
    tag: "61bac11505dd8bbf55e7fbb7489de7b0",
  },
  {
    name: "Test Vector 6 - Rate - 1 byte plaintext",
    key: "8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f",
    nonce: "4d8b2f6a9c3e7f5d1b8a4c6e9f3d5b7a",
    ad: "",
    msg: "00".repeat(255),
    ct: "85415e9c2e243e37abd96eaaac3025d0a84d3e0e96babce67c2e5b12399826125460b0a5d796be5652160107fbc8176900a22309580d75f926fb230b0db98abc88517ce9cfee504e9100cefe1ab387109c4272ccf029a789d73f3e1f1f0248d2a42492b22bf7a81a5c47c68550dc51f3cdc081859ae3fb86d5f066ff3b77af7d33e4e9ec0d17b9a9722ad0fd9a480c536469d125a40277d0a04bace53f1f861bb8f6cadcedfc8135150b55e017ec36b759a7407f41e72635158d957586b5edb985901eb0f46d2b949ec57cd0960002d07571fbeb83b5baeaeba3b13214cea2a30c0070975e6e2889205b910dfe898d1b912f6d47237be10b1a54662429a1e7",
    tag: "221dd1b69afb4e0c149e0a058e471a4a",
  },
  {
    name: "Test Vector 7 - Medium plaintext with AD",
    key: "5d9c3b7a8f2e6d4c1b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d7c",
    nonce: "8c5a7d3f9b1e6c4a2f8d5b9e3c7a1f6d",
    ad: "95a6b7c8d9eafb0c1d2e3f5061728394a5b6c7d8e9fa0b1c2d3e4f60718293a4b5c6d7e8f90a1b2c3d4e5f708192a3b4c5d6e7f8091a2b3c4d5e6f8091a2b3c4",
    msg: "32e14453e7a776781d4c4e2c3b23bca2441ee4213bc3df25021b5106c22c98e8a7b310142252c8dcff70a91d55cdc9103c1eccd9b5309ef21793a664e0d4b63c83530dcd1a6ad0feda6ff19153e9ee620325c1cb979d7b32e54f41da3af1c169a24c47c1f6673e115f0cb73e8c507f15eedf155261962f2d175c9ba3832f4933fb330d28ad6aae787f12788706f45c92e72aea146959d2d4fa01869f7d072a7bf43b2e75265e1a000dde451b64658919e93143d2781955fb4ca2a38076ac9eb49adc2b92b05f0ec7",
    ct: "aa0455f15376f488ba37554fe3070ed155fe44ebaa73193174fbd2e372efc902ca6c305f458ead0017e1af4e6a83271f90e350df7c65074a0a239e7f8aa254b39c72012738f00f60efe89e36791214e9df302fa93962554b6a0db0d4aad9ee760e164b7e331ea05ccea0ac870c59ab730226cb3fc9011a922c67ee7cc304a7d9b63fb185f05b3d6c4c2899e41f8bef9a2a83d2ef50d949647c419819880bee348008a4e3e8a18d08995c6a8ef1d30ac4b0e6895f9f647b6bdb402074ae440041092055562485b80c",
    tag: "e93686b266c481196d44536eb51b5f2d",
  },
  {
    name: "Test Vector 8 - Single byte plaintext",
    key: "7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a",
    nonce: "2e7c9f5d3b8a4c6f1e9b5d7a3f8c2e4a",
    ad: "",
    msg: "ff",
    ct: "3c",
    tag: "3cf9020bd1cc59cc5f2f6ce19f7cbf68",
  },
  {
    name: "Test Vector 9 - Two blocks plaintext",
    key: "4c8b7a9f3e5d2c6b1a8f9e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b",
    nonce: "7e3c9a5f1d8b4e6c2a9f5d7b3e8c1a4f",
    ad: "c3d4e5f60718293a4b5c6d7e8fa0b1c2d3e4f5061728394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eafc0d1e2",
    msg: "aa55f00fcc339669aa55f00fcc339669aa55f00fcc339669aa55f00fcc339669",
    ct: "e84ffe403b6a5b911d86b7eeedba72978346c5bca093798f69daf5d3e5a00ea3",
    tag: "7aea3fbce699ceb1d0737e0483217745",
  },
  {
    name: "Test Vector 10 - All zeros plaintext",
    key: "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d",
    nonce: "5f9d3b7e2c8a4f6d1b9e5c7a3d8f2b6e",
    ad: "daebfc0d1e2f405162738495a6b7c8d9",
    msg: "00".repeat(128),
    ct: "e51ed24dbbbb638fa9ed6eecf1f116f06e25543a2b3dd6598ed4e716555e65cab6307276b405ff60071b8926856082782e0dcc8a60ee6067c209d2e0ca8c11cd0f3bfc8413971cc341393e981fd289ff65ed27d03d65d46661ed284cea0b3a448837802a7bab70b66b54f57939221bdd410120ea1403444b4788272db01f39f7",
    tag: "ad0b841c3d145a6ee86dc7b67338f113",
  },
  {
    name: "Test Vector 11 - Partial-block AD and plaintext",
    key: "1122334455667788112233445566778811223344556677881122334455667788",
    nonce: "aabbccddeeff0011aabbccddeeff0011",
    ad: "0102030405060708090a0b0c0d",
    msg: "48656c6c6f576f726c64",
    ct: "750dca7cc9737f0aa154",
    tag: "7d292173b55ba02dae56ac1224b7e775",
  },
  {
    name: "Specification Example - Hello / World",
    key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    nonce: "00112233445566778899aabbccddeeff",
    ad: "48656c6c6f",
    msg: "576f726c64",
    ct: "ba50aacc20",
    tag: "45178cd06ef0a8bed8e9082fe49ec818",
  },
];

// Test encryption and decryption
testVectors.forEach((tv) => {
  test(`encrypt: ${tv.name}`, () => {
    const key = hex2bytes(tv.key);
    const nonce = hex2bytes(tv.nonce);
    const ad = hex2bytes(tv.ad);
    const msg = hex2bytes(tv.msg);

    const { ciphertext, tag } = encrypt(msg, ad, key, nonce);

    expect(bytes2hex(ciphertext)).toBe(tv.ct);
    expect(bytes2hex(tag)).toBe(tv.tag);
  });

  test(`decrypt: ${tv.name}`, () => {
    const key = hex2bytes(tv.key);
    const nonce = hex2bytes(tv.nonce);
    const ad = hex2bytes(tv.ad);
    const ct = hex2bytes(tv.ct);
    const tag = hex2bytes(tv.tag);
    const expectedMsg = hex2bytes(tv.msg);

    const msg = decrypt(ct, tag, ad, key, nonce);

    expect(msg).not.toBeNull();
    expect(msg).toEqual(expectedMsg);
  });
});

// Test invalid tag
test("decrypt with invalid tag", () => {
  const tv = testVectors[1]; // Use test vector 2
  const key = hex2bytes(tv.key);
  const nonce = hex2bytes(tv.nonce);
  const ad = hex2bytes(tv.ad);
  const ct = hex2bytes(tv.ct);
  const tag = hex2bytes(tv.tag);

  // Corrupt the tag
  tag[0] ^= 0x01;

  const msg = decrypt(ct, tag, ad, key, nonce);
  expect(msg).toBeNull();
});

// Test stream cipher mode
test("stream cipher mode", () => {
  const key = hex2bytes("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
  const nonce = hex2bytes("00112233445566778899aabbccddeeff");

  const keystream = stream(32, key, nonce);
  expect(keystream.length).toBe(32);

  // Stream with zero length
  const emptyStream = stream(0, key, nonce);
  expect(emptyStream.length).toBe(0);

  // Stream output must match encrypting an all-zero message with empty AD
  const tv6 = testVectors[5];
  const tv6Key = hex2bytes(tv6.key);
  const tv6Nonce = hex2bytes(tv6.nonce);
  expect(bytes2hex(stream(255, tv6Key, tv6Nonce))).toBe(tv6.ct);
});

// Test MAC mode
test("MAC mode", () => {
  const key = hex2bytes("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
  const nonce = hex2bytes("00112233445566778899aabbccddeeff");
  const data = new TextEncoder().encode("Hello, World!");

  const tag1 = mac(data, key, nonce);
  expect(tag1.length).toBe(16);

  // Same data should produce same tag
  const tag2 = mac(data, key, nonce);
  expect(tag1).toEqual(tag2);

  // Different data should produce different tag
  const data2 = new TextEncoder().encode("Hello, World");
  const tag3 = mac(data2, key, nonce);
  expect(tag1).not.toEqual(tag3);
});
