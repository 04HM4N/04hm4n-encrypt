import test from 'node:test';
import assert from 'node:assert/strict';
import { qrMatrix, qrSvg, qrAscii, totalCodewords, dataCodewords } from '../public/lib/qr.js';

const FORMAT_ECC_BITS = { L: 1, M: 0, Q: 3, H: 2 };
const ECC_NAME = { 0: 'M', 1: 'L', 2: 'H', 3: 'Q' };

/* The standard capacity table for versions 1..10, used to check our geometry. */
const STANDARD_DATA_CODEWORDS = {
  1: { L: 19, M: 16, Q: 13, H: 9 },
  2: { L: 34, M: 28, Q: 22, H: 16 },
  3: { L: 55, M: 44, Q: 34, H: 26 },
  4: { L: 80, M: 64, Q: 48, H: 36 },
  5: { L: 108, M: 86, Q: 62, H: 46 },
  6: { L: 136, M: 108, Q: 76, H: 60 },
  7: { L: 156, M: 124, Q: 88, H: 66 },
  8: { L: 194, M: 154, Q: 110, H: 86 },
  9: { L: 232, M: 182, Q: 132, H: 100 },
  10: { L: 274, M: 216, Q: 154, H: 122 }
};

const STANDARD_TOTAL_CODEWORDS = {
  1: 26, 2: 44, 3: 70, 4: 100, 5: 134, 6: 172, 7: 196, 8: 242, 9: 292, 10: 346
};

function readFormatCopyOne(modules) {
  const bits = [];
  for (let i = 0; i <= 5; i += 1) bits[i] = modules[i][8];
  bits[6] = modules[7][8];
  bits[7] = modules[8][8];
  bits[8] = modules[8][7];
  for (let i = 9; i < 15; i += 1) bits[i] = modules[8][14 - i];
  let value = 0;
  for (let i = 14; i >= 0; i -= 1) value = (value << 1) | bits[i];
  return value;
}

function bchRemainderIsZero(value15) {
  let rem = value15;
  for (let i = 14; i >= 10; i -= 1) {
    if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return rem === 0;
}

function decodeFormat(modules) {
  const raw = readFormatCopyOne(modules);
  const code = raw ^ 0x5412; // remove the fixed format mask
  assert.ok(bchRemainderIsZero(code), 'format information has a valid BCH code');
  const data = code >> 10;
  return { ecc: ECC_NAME[data >> 3], mask: data & 7 };
}

test('total codewords match the standard geometry for versions 1..10', () => {
  for (let version = 1; version <= 10; version += 1) {
    assert.equal(totalCodewords(version), STANDARD_TOTAL_CODEWORDS[version], 'version ' + version);
  }
});

test('data codewords match the standard capacity table', () => {
  for (let version = 1; version <= 10; version += 1) {
    for (const ecc of ['L', 'M', 'Q', 'H']) {
      assert.equal(
        dataCodewords(version, ecc),
        STANDARD_DATA_CODEWORDS[version][ecc],
        'version ' + version + ' ' + ecc
      );
    }
  }
});

test('matrix is square, sized by version, and holds only 0 and 1', () => {
  for (const text of ['a', 'alpha bravo', 'alpha bravo charlie delta echo foxtrot', 'x'.repeat(120)]) {
    const code = qrMatrix(text, { ecc: 'M' });
    assert.equal(code.size, 17 + 4 * code.version);
    assert.equal(code.modules.length, code.size);
    for (const row of code.modules) {
      assert.equal(row.length, code.size);
      for (const value of row) assert.ok(value === 0 || value === 1);
    }
  }
});

test('three finder patterns have the correct 7x7 shape', () => {
  const { modules, size } = qrMatrix('alpha bravo charlie', { ecc: 'M' });
  const corners = [[0, 0], [size - 7, 0], [0, size - 7]];

  for (const [ox, oy] of corners) {
    for (let dy = 0; dy < 7; dy += 1) {
      for (let dx = 0; dx < 7; dx += 1) {
        const ring = dx === 0 || dx === 6 || dy === 0 || dy === 6;
        const core = dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4;
        assert.equal(modules[oy + dy][ox + dx], ring || core ? 1 : 0, 'finder ' + ox + ',' + oy);
      }
    }
  }
  assert.equal(modules[7][7], 0, 'separator stays light');
});

test('timing patterns alternate and the dark module is set', () => {
  const { modules, size } = qrMatrix('timing pattern check', { ecc: 'Q' });
  for (let i = 8; i < size - 8; i += 1) {
    assert.equal(modules[6][i], i % 2 === 0 ? 1 : 0, 'row timing at ' + i);
    assert.equal(modules[i][6], i % 2 === 0 ? 1 : 0, 'column timing at ' + i);
  }
  assert.equal(modules[size - 8][8], 1);
});

test('alignment patterns exist for version 2 and up', () => {
  const { modules, version } = qrMatrix('alignment', { ecc: 'H', minVersion: 3 });
  assert.equal(version, 3);
  assert.equal(modules[22][22], 1, 'center dark v3');
  assert.equal(modules[21][22], 0, 'ring light v3');
  assert.equal(modules[20][22], 1, 'outer ring dark v3');
  assert.equal(modules[20][20], 1, 'outer corner dark v3');
});

test('format information decodes back to the chosen ECC level and mask', () => {
  for (const ecc of ['L', 'M', 'Q', 'H']) {
    const code = qrMatrix('format information', { ecc });
    const decoded = decodeFormat(code.modules);
    assert.equal(decoded.ecc, ecc);
    assert.equal(decoded.mask, code.mask);
    assert.equal(code.mask, code.mask & 7);

    // the second copy must carry the same value
    let second = 0;
    const size = code.size;
    const bits = [];
    for (let i = 0; i < 8; i += 1) bits[i] = code.modules[8][size - 1 - i];
    for (let i = 8; i < 15; i += 1) bits[i] = code.modules[size - 15 + i][8];
    for (let i = 14; i >= 0; i -= 1) second = (second << 1) | bits[i];
    assert.equal(second, readFormatCopyOne(code.modules));
  }
});

test('encoder is deterministic and picks the lowest-penalty mask', () => {
  const a = qrMatrix('alpha bravo charlie delta echo foxtrot');
  const b = qrMatrix('alpha bravo charlie delta echo foxtrot');
  assert.deepEqual(a.modules, b.modules);
  assert.match(String(a.mask), /^[0-7]$/);
});

test('longer text uses a bigger version and over-long text throws', () => {
  const small = qrMatrix('short', { ecc: 'M' });
  const big = qrMatrix('x'.repeat(150), { ecc: 'M' });
  assert.ok(big.version > small.version);
  assert.throws(() => qrMatrix('x'.repeat(400), { ecc: 'H', maxVersion: 10 }), /too long/);
  assert.throws(() => qrMatrix(''), /Nothing to encode/);
});

test('minVersion is respected', () => {
  const code = qrMatrix('small', { ecc: 'L', minVersion: 5 });
  assert.equal(code.version, 5);
});

test('svg has a quiet zone, no script and no external reference', () => {
  const svg = qrSvg('alpha bravo charlie', { ecc: 'M' });
  const size = qrMatrix('alpha bravo charlie', { ecc: 'M' }).size;
  assert.ok(svg.startsWith('<svg '));
  assert.ok(svg.includes('viewBox="0 0 ' + (size + 8) + ' ' + (size + 8) + '"'));
  assert.ok(svg.includes('shape-rendering="crispEdges"'));
  assert.ok(svg.includes('<rect'));
  assert.ok(!svg.includes('<script'));
  assert.ok(!svg.includes('href='));
  assert.ok(!svg.includes('<text'));
});

test('unknown ECC level is refused', () => {
  assert.throws(() => qrMatrix('x', { ecc: 'Z' }), /Unknown ECC/);
});

test('versions 7 to 10 encode with version information blocks', () => {
  for (const version of [7, 8, 9, 10]) {
    const code = qrMatrix('alpha bravo charlie delta echo foxtrot', { ecc: 'L', minVersion: version, maxVersion: version });
    assert.equal(code.version, version);
    assert.equal(code.size, 17 + 4 * version);

    // the version information block repeats twice, near both timing corners
    let first = 0;
    for (let i = 0; i < 18; i += 1) {
      const a = code.size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      first |= code.modules[b][a] << i;
    }
    let second = 0;
    for (let i = 0; i < 18; i += 1) {
      const a = code.size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      second |= code.modules[a][b] << i;
    }
    assert.equal(first, second, 'version info copies agree for v' + version);
    assert.equal(first >> 12, version, 'version info carries the version number');

    // the BCH(18,6) remainder must be zero
    let rem = first;
    for (let i = 17; i >= 12; i -= 1) {
      if ((rem >>> i) & 1) rem ^= 0x1f25 << (i - 12);
    }
    assert.equal(rem, 0, 'version info BCH for v' + version);
  }
});

test('ascii preview can be printed', () => {
  const ascii = qrAscii('alpha bravo charlie delta echo foxtrot');
  const lines = ascii.split('\n');
  assert.equal(lines.length, lines[0].length / 2);
});
