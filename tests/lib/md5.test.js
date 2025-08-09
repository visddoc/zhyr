// tests/lib/md5.test.js
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const MD5 = require('../../src/js/algorithms/md5');

function runTest(name, fn) {
  console.log(`\n[TEST] ${name}`);
  try {
    fn();
    console.log('  ✅ PASSED');
  } catch (err) {
    console.error('  ❌ FAILED:', err && err.message ? err.message : err);
  }
}

console.log('=== MD5 Test Suite ===');

// 1. Basic string hashing
runTest("MD5 of 'hello world' (hex)", () => {
  const res = MD5.hash('hello world', 'hex');
  assert.strictEqual(res, '5eb63bbbe01eeed093cb22bb8f5acdc3');
});

// 2. Unicode/emoji
runTest('MD5 of emoji (hex)', () => {
  const inp = '😀';
  const res = MD5.hash(inp, 'hex');
  const expected = crypto.createHash('md5').update(inp).digest('hex');
  assert.strictEqual(res, expected);
});

// 3. Buffer input
runTest('MD5 of Buffer (hex)', () => {
  const buf = Buffer.from([0x00, 0xff, 0x10]);
  const res = MD5.hash(buf, 'hex');
  const expected = crypto.createHash('md5').update(buf).digest('hex');
  assert.strictEqual(res, expected);
});

// 4. Large buffer
runTest('MD5 of large buffer (10MB) (hex)', () => {
  const large = Buffer.alloc(10 * 1024 * 1024, 'A'); // 10MB
  const res = MD5.hash(large, 'hex');
  const expected = crypto.createHash('md5').update(large).digest('hex');
  assert.strictEqual(res, expected);
});

// 5. Empty string
runTest('MD5 empty string', () => {
  const res = MD5.hash('', 'hex');
  assert.strictEqual(res, 'd41d8cd98f00b204e9800998ecf8427e');
});

// 6. HMAC with key
runTest('HMAC-MD5 (hex)', () => {
  const res = MD5.hmac('hello', 'key', 'hex');
  const expected = crypto.createHmac('md5', 'key').update('hello').digest('hex');
  assert.strictEqual(res, expected);
});

// 7. Format outputs
runTest('Output base64 vs hex equivalence', () => {
  const a = MD5.hash('test', 'hex');
  const b = MD5.hash('test', 'base64');
  assert.strictEqual(Buffer.from(a, 'hex').toString('base64'), b);
});

runTest('Output buffer type', () => {
  const buf = MD5.hash('test', 'buffer');
  assert(Buffer.isBuffer(buf));
  assert.strictEqual(buf.toString('hex'), crypto.createHash('md5').update('test').digest('hex'));
});

// 8. Array / object helpers
runTest('hashArray with numbers', () => {
  const input = [0x61, 0x62, 0x63]; // 'abc'
  const res = MD5.hashArray(input, 'hex');
  const expected = crypto.createHash('md5').update(Buffer.from(input)).digest('hex');
  assert.strictEqual(res, expected);
});

runTest('hashObject', () => {
  const obj = { a: 1, b: 'x' };
  const res = MD5.hashObject(obj, 'hex');
  const expected = crypto.createHash('md5').update(JSON.stringify(obj)).digest('hex');
  assert.strictEqual(res, expected);
});

// 9. File helpers (create temp file)
const tmpPath = path.join(__dirname, 'tmp_md5_test.txt');
fs.writeFileSync(tmpPath, 'file-test-content');

runTest('hashFileSync', () => {
  const res = MD5.hashFileSync(tmpPath, 'hex');
  const expected = crypto.createHash('md5').update(fs.readFileSync(tmpPath)).digest('hex');
  assert.strictEqual(res, expected);
});

runTest('hashFile async', async () => {
  const res = await MD5.hashFile(tmpPath, 'hex');
  const expected = crypto.createHash('md5').update(fs.readFileSync(tmpPath)).digest('hex');
  assert.strictEqual(res, expected);
});

// stream
runTest('hashStream', async () => {
  const rs = fs.createReadStream(tmpPath);
  const res = await MD5.hashStream(rs, 'hex');
  const expected = crypto.createHash('md5').update(fs.readFileSync(tmpPath)).digest('hex');
  assert.strictEqual(res, expected);
});

// 10. error handling - strict
runTest('Invalid input should throw (hash)', () => {
  assert.throws(() => {
    MD5.hash(12345); // number not allowed as top-level (we require string/buffer/Uint8Array/Array)
  }, /data must be string or buffer|TypeError/);
});

runTest('Invalid key should throw (hmac)', () => {
  assert.throws(() => {
    MD5.hmac('hello', null);
  }, /key must be string or buffer|TypeError/);
});

// 11. safe variants do not throw
runTest('hashSafe returns empty string on invalid', () => {
  const res = MD5.hashSafe(null);
  assert.strictEqual(res, '');
});

runTest('hmacSafe returns empty string on invalid', () => {
  const res = MD5.hmacSafe(null, null);
  assert.strictEqual(res, '');
});

// 12. stress-lite (not too heavy)
runTest('Stress-lite 10k iterations', () => {
  let x = 'a';
  for (let i = 0; i < 10000; i++) {
    x = MD5.hash(x, 'hex');
  }
  assert.strictEqual(typeof x, 'string');
  assert.strictEqual(x.length, 32);
});

// cleanup
fs.unlinkSync(tmpPath);

console.log('\n=== All MD5 Tests Done ===');
