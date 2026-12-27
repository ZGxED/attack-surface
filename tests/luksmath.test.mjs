import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { race, howLong, split, merge, blind } from '../js/lib/luksmath.js';

test('guessing race', () => {
  assert.equal(race('pbkdf2', 'common').perSecond, 5000);
  assert.equal(race('argon2id', 'common').parallel, 96); // 24 GB / 256 MB
  assert.ok(Math.abs(race('battery', 'common').perSecond / 5000 - 2.91) < 0.01); // "about 3 times cheaper"
  assert.equal(howLong(race('pbkdf2', 'random8').seconds), '242 days');
  assert.equal(howLong(race('argon2id', 'random8').seconds), '34 years');
  assert.equal(howLong(race('argon2id', 'common').seconds), '10 seconds');
});
test('splitter: all pieces give the key, one lost piece gives nothing', () => {
  const key = [...randomBytes(32)], p = split(key, 4000, (n) => [...randomBytes(n)]);
  assert.equal(p.flat().length, 128000);
  assert.deepEqual(merge(p), key);
  p[1234] = [...randomBytes(32)];
  assert.notDeepEqual(merge(p), key);
});
test('blinding gives the same key every time', () => {
  for (const noise of [3, 58, 999]) assert.equal(blind(7, noise, 13).key, 91);
});
