// Run: node --test tests/     Compares the teaching AES with OpenSSL and pins the results the page shows.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, randomBytes } from 'node:crypto';
import { encBlock, decBlock, encrypt, decrypt, gcmTag, damage, reuse, turns } from '../js/lib/aesmodes.js';

const hex = (s) => [...Buffer.from(s, 'hex')];
const cut = (b) => Array.from({ length: b.length / 16 }, (_, i) => [...b.subarray(i * 16, i * 16 + 16)]);
const flat = (bs) => Buffer.from(bs.flat()).toString('hex');
const NAME = { ECB: 'aes-128-ecb', CBC: 'aes-128-cbc', CFB: 'aes-128-cfb', OFB: 'aes-128-ofb', CTR: 'aes-128-ctr', XTS: 'aes-128-xts', GCM: 'aes-128-gcm' };

test('FIPS 197 example', () => {
  const k = hex('000102030405060708090a0b0c0d0e0f'), p = hex('00112233445566778899aabbccddeeff');
  assert.equal(flat([encBlock(k, p)]), '69c4e0d86a7b0430d8cdb78070b4c55a');
  assert.deepEqual(decBlock(k, encBlock(k, p)), p);
});

for (const mode of Object.keys(NAME)) {
  test(`${mode} equals OpenSSL and decrypts`, () => {
    for (let r = 0; r < 20; r++) {
      const key = randomBytes(16), key2 = randomBytes(16), iv = randomBytes(16), msg = randomBytes(96);
      if (r === 0) iv.fill(255); // counter wrap-around
      const c = createCipheriv(NAME[mode], mode === 'XTS' ? Buffer.concat([key, key2]) : key, mode === 'ECB' ? null : mode === 'GCM' ? iv.subarray(0, 12) : iv);
      if (mode === 'ECB' || mode === 'CBC') c.setAutoPadding(false);
      const want = Buffer.concat([c.update(msg), c.final()]);
      const o = { key: [...key], key2: [...key2], iv: [...iv] };
      const got = encrypt(mode, o, cut(msg));
      assert.equal(flat(got), want.toString('hex'));
      assert.equal(flat(decrypt(mode, o, got)), msg.toString('hex'));
      if (mode === 'GCM') assert.equal(flat([gcmTag(o, got)]), c.getAuthTag().toString('hex'));
    }
  });
}

const o = { key: [...randomBytes(16)], key2: [...randomBytes(16)], iv: [...randomBytes(16)] };
const B = (s) => [...s].map((x) => new Array(16).fill(x.charCodeAt(0)));

test('one flipped bit in block 3 of 6', () => {
  const want = { ECB: 'ok ok junk ok ok ok', CBC: 'ok ok junk bit ok ok', XTS: 'ok ok junk ok ok ok', CFB: 'ok ok bit junk ok ok', OFB: 'ok ok bit ok ok ok', CTR: 'ok ok bit ok ok ok', GCM: Array(6).fill('refused').join(' ') };
  for (const m in want) assert.equal(damage(m, o, B('ABCDEF'), 2).join(' '), want[m], m);
});
test('same key and IV for two messages', () => {
  const want = { ECB: 'same same safe same safe safe', CBC: 'same same safe safe safe safe', XTS: 'same same safe same safe safe', CFB: 'same same xor safe safe safe', OFB: 'same same xor same xor xor', CTR: 'same same xor same xor xor', GCM: 'same same xor same xor xor' };
  for (const m in want) assert.equal(reuse(m, o, B('ABCDEF'), B('ABXDYZ')).join(' '), want[m], m);
});
test('speed with 3 machines', () => {
  assert.deepEqual(turns('CBC', 'enc', 6, 3), [1, 2, 3, 4, 5, 6]);
  assert.deepEqual(turns('CBC', 'dec', 6, 3), [1, 1, 1, 2, 2, 2]);
  assert.deepEqual(turns('OFB', 'dec', 6, 3), [1, 2, 3, 4, 5, 6]);
});
