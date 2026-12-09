/*
  04HM4N QR encoder — byte mode, versions 1..10, ECC L/M/Q/H.

  No dependency, no network, no external reference. The module returns a
  matrix (1 = dark) and an SVG string. The app draws it so a phone can scan
  a generated passphrase.

  Structure follows ISO/IEC 18004:
    - mode indicator 0100, character count 8 bits (v1-9) or 16 bits (v10+)
    - terminator and pad codewords 0xEC / 0x11
    - Reed-Solomon over GF(256) with 0x11D, interleaved blocks
    - function patterns, format info (BCH 15,5), version info (BCH 18,6)
    - 8 data masks, chosen by the standard penalty score
*/

const ECC_ORDER = ['L', 'M', 'Q', 'H'];

/* [number of blocks, EC codewords per block] per version and ECC level. */
const BLOCK_TABLE = {
  1: { L: [1, 7], M: [1, 10], Q: [1, 13], H: [1, 17] },
  2: { L: [1, 10], M: [1, 16], Q: [1, 22], H: [1, 28] },
  3: { L: [1, 15], M: [1, 26], Q: [2, 18], H: [2, 22] },
  4: { L: [1, 20], M: [2, 18], Q: [2, 26], H: [4, 16] },
  5: { L: [1, 26], M: [2, 24], Q: [4, 18], H: [4, 22] },
  6: { L: [2, 18], M: [4, 16], Q: [4, 24], H: [4, 28] },
  7: { L: [2, 20], M: [4, 18], Q: [6, 18], H: [5, 26] },
  8: { L: [2, 24], M: [4, 22], Q: [6, 22], H: [6, 26] },
  9: { L: [2, 30], M: [5, 22], Q: [8, 20], H: [8, 24] },
  10: { L: [4, 18], M: [5, 26], Q: [8, 24], H: [8, 28] }
};

const ALIGNMENT_POSITIONS = {
  1: [],
  2: [6, 18],
  3: [6, 22],
  4: [6, 26],
  5: [6, 30],
  6: [6, 34],
  7: [6, 22, 38],
  8: [6, 24, 42],
  9: [6, 26, 46],
  10: [6, 28, 50]
};

const FORMAT_ECC_BITS = { L: 1, M: 0, Q: 3, H: 2 };

/* ------------------------------------------------------------------ *
 * GF(256)
 * ------------------------------------------------------------------ */

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);

(function buildTables() {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) EXP[i] = EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function rsGenerator(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const root = EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, degree) {
  const gen = rsGenerator(degree);
  const result = new Uint8Array(degree);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ result[0];
    result.copyWithin(0, 1);
    result[degree - 1] = 0;
    for (let j = 0; j < degree; j += 1) {
      result[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return result;
}

/* ------------------------------------------------------------------ *
 * Bit helpers
 * ------------------------------------------------------------------ */

function bit(value, index) {
  return ((value >>> index) & 1) !== 0;
}

function formatBits(ecc, mask) {
  const data = (FORMAT_ECC_BITS[ecc] << 3) | mask;
  let remainder = data;
  for (let i = 0; i < 10; i += 1) {
    remainder = (remainder << 1) ^ ((remainder >>> 9) * 0x537);
  }
  return ((data << 10) | remainder) ^ 0x5412;
}

function versionBits(version) {
  let remainder = version;
  for (let i = 0; i < 12; i += 1) {
    remainder = (remainder << 1) ^ ((remainder >>> 11) * 0x1f25);
  }
  return (version << 12) | remainder;
}

/* ------------------------------------------------------------------ *
 * Capacity and data codewords
 * ------------------------------------------------------------------ */

function blockShape(version, ecc) {
  const entry = BLOCK_TABLE[version] && BLOCK_TABLE[version][ecc];
  if (!entry) throw new Error('Unsupported version or ECC level.');
  return { blocks: entry[0], ecPerBlock: entry[1] };
}

/** Free (data) modules of a version, counted on the real reserved map. */
function freeModules(version) {
  const state = createMatrix(version * 4 + 17);
  drawFunctionPatterns(state, version, 'M', 0);
  let reserved = 0;
  for (let y = 0; y < state.reserved.length; y += 1) {
    for (let x = 0; x < state.reserved.length; x += 1) reserved += state.reserved[y][x] ? 1 : 0;
  }
  return state.reserved.length * state.reserved.length - reserved;
}

/** Total codewords of a version, derived from the module geometry. */
export function totalCodewords(version) {
  if (!Number.isInteger(version) || version < 1 || version > 10) throw new Error('Bad version.');
  return Math.floor(freeModules(version) / 8);
}

export function dataCodewords(version, ecc) {
  const shape = blockShape(version, ecc);
  return totalCodewords(version) - shape.blocks * shape.ecPerBlock;
}

function charCountBits(version) {
  return version < 10 ? 8 : 16;
}

function chooseVersion(byteLength, ecc, minVersion, maxVersion) {
  for (let version = Math.max(1, minVersion); version <= Math.min(40, maxVersion, 10); version += 1) {
    const capacity = dataCodewords(version, ecc) * 8;
    const needed = 4 + charCountBits(version) + byteLength * 8;
    if (needed <= capacity) return version;
  }
  throw new Error('Text is too long for this QR version range.');
}

function buildDataCodewords(bytes, version, ecc) {
  const capacity = dataCodewords(version, ecc) * 8;
  const bits = [];

  function put(value, length) {
    for (let i = length - 1; i >= 0; i -= 1) bits.push((value >>> i) & 1);
  }

  put(0b0100, 4); // byte mode
  put(bytes.length, charCountBits(version));
  for (let i = 0; i < bytes.length; i += 1) put(bytes[i], 8);

  put(0, Math.min(4, capacity - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);

  const data = new Uint8Array(Math.ceil(bits.length / 8));
  for (let i = 0; i < bits.length; i += 1) {
    if (bits[i]) data[i >> 3] |= 0x80 >> (i & 7);
  }

  const result = new Uint8Array(capacity / 8);
  result.set(data, 0);
  const pads = [0xec, 0x11];
  for (let i = data.length, p = 0; i < result.length; i += 1, p += 1) {
    result[i] = pads[p % 2];
  }
  return result;
}

function interleave(data, version, ecc) {
  const shape = blockShape(version, ecc);
  const total = data.length;
  const shortLength = Math.floor(total / shape.blocks);
  const longBlocks = total % shape.blocks;
  const blocks = [];
  let offset = 0;

  for (let i = 0; i < shape.blocks; i += 1) {
    const length = shortLength + (i >= shape.blocks - longBlocks ? 1 : 0);
    const block = data.slice(offset, offset + length);
    offset += length;
    blocks.push({ data: block, ec: rsRemainder(block, shape.ecPerBlock) });
  }

  const out = [];
  const maxData = shortLength + (longBlocks > 0 ? 1 : 0);
  for (let i = 0; i < maxData; i += 1) {
    for (const block of blocks) {
      if (i < block.data.length) out.push(block.data[i]);
    }
  }
  for (let i = 0; i < shape.ecPerBlock; i += 1) {
    for (const block of blocks) out.push(block.ec[i]);
  }
  return Uint8Array.from(out);
}

/* ------------------------------------------------------------------ *
 * Matrix construction
 * ------------------------------------------------------------------ */

function createMatrix(size) {
  const modules = [];
  const reserved = [];
  for (let i = 0; i < size; i += 1) {
    modules.push(new Uint8Array(size));
    reserved.push(new Uint8Array(size));
  }
  return { modules, reserved };
}

function setFunction(state, x, y, dark) {
  state.modules[y][x] = dark ? 1 : 0;
  state.reserved[y][x] = 1;
}

function drawFinder(state, x, y) {
  const size = state.modules.length;

  // 7x7 pattern: dark at distance 0, 1 and 3 from the centre, light at 2
  for (let dy = 0; dy < 7; dy += 1) {
    for (let dx = 0; dx < 7; dx += 1) {
      const distance = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
      setFunction(state, x + dx, y + dy, distance !== 2);
    }
  }

  // one light separator around the pattern, clipped to the matrix
  for (let i = -1; i <= 7; i += 1) {
    const spots = [[x + i, y - 1], [x + i, y + 7], [x - 1, y + i], [x + 7, y + i]];
    for (const [px, py] of spots) {
      if (px < 0 || py < 0 || px >= size || py >= size) continue;
      setFunction(state, px, py, false);
    }
  }
}

function drawAlignment(state, cx, cy) {
  for (let dy = -2; dy <= 2; dy += 1) {
    for (let dx = -2; dx <= 2; dx += 1) {
      const dark = Math.max(Math.abs(dx), Math.abs(dy)) !== 1;
      setFunction(state, cx + dx, cy + dy, dark);
    }
  }
}

function drawFunctionPatterns(state, version, ecc, mask) {
  const size = state.modules.length;

  drawFinder(state, 0, 0);
  drawFinder(state, size - 7, 0);
  drawFinder(state, 0, size - 7);

  for (let i = 8; i < size - 8; i += 1) {
    const dark = i % 2 === 0;
    setFunction(state, 6, i, dark);
    setFunction(state, i, 6, dark);
  }

  const positions = ALIGNMENT_POSITIONS[version] || [];
  const last = positions.length - 1;
  for (let i = 0; i < positions.length; i += 1) {
    for (let j = 0; j < positions.length; j += 1) {
      const corner = (i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0);
      if (corner) continue;
      drawAlignment(state, positions[i], positions[j]);
    }
  }

  // Reserve the format information areas and draw them right away.
  const bits = formatBits(ecc, mask);
  for (let i = 0; i <= 5; i += 1) setFunction(state, 8, i, bit(bits, i));
  setFunction(state, 8, 7, bit(bits, 6));
  setFunction(state, 8, 8, bit(bits, 7));
  setFunction(state, 7, 8, bit(bits, 8));
  for (let i = 9; i < 15; i += 1) setFunction(state, 14 - i, 8, bit(bits, i));
  for (let i = 0; i < 8; i += 1) setFunction(state, size - 1 - i, 8, bit(bits, i));
  for (let i = 8; i < 15; i += 1) setFunction(state, 8, size - 15 + i, bit(bits, i));
  setFunction(state, 8, size - 8, true); // dark module

  if (version >= 7) {
    const vbits = versionBits(version);
    for (let i = 0; i < 18; i += 1) {
      const dark = bit(vbits, i);
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunction(state, a, b, dark);
      setFunction(state, b, a, dark);
    }
  }
}

function drawData(state, codewords) {
  const size = state.modules.length;
  const totalBits = codewords.length * 8;
  let index = 0;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert += 1) {
      for (let j = 0; j < 2; j += 1) {
        const x = right - j;
        const y = upward ? size - 1 - vert : vert;
        if (state.reserved[y][x]) continue;
        const dark = index < totalBits && bit(codewords[index >> 3], 7 - (index & 7));
        state.modules[y][x] = dark ? 1 : 0;
        index += 1;
      }
    }
    upward = !upward;
  }
}

function maskBit(mask, row, col) {
  switch (mask) {
    case 0: return (row + col) % 2 === 0;
    case 1: return row % 2 === 0;
    case 2: return col % 3 === 0;
    case 3: return (row + col) % 3 === 0;
    case 4: return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
    case 5: return ((row * col) % 2) + ((row * col) % 3) === 0;
    case 6: return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
    case 7: return (((row + col) % 2) + ((row * col) % 3)) % 2 === 0;
    default: throw new Error('Bad mask.');
  }
}

function applyMask(state, mask) {
  const size = state.modules.length;
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      if (state.reserved[y][x]) continue;
      if (maskBit(mask, y, x)) state.modules[y][x] ^= 1;
    }
  }
}

function penalty(modules) {
  const size = modules.length;
  let score = 0;

  for (let y = 0; y < size; y += 1) {
    let run = 1;
    for (let x = 1; x <= size; x += 1) {
      if (x < size && modules[y][x] === modules[y][x - 1]) {
        run += 1;
      } else {
        if (run >= 5) score += 3 + (run - 5);
        run = 1;
      }
    }
  }
  for (let x = 0; x < size; x += 1) {
    let run = 1;
    for (let y = 1; y <= size; y += 1) {
      if (y < size && modules[y][x] === modules[y - 1][x]) {
        run += 1;
      } else {
        if (run >= 5) score += 3 + (run - 5);
        run = 1;
      }
    }
  }

  for (let y = 0; y < size - 1; y += 1) {
    for (let x = 0; x < size - 1; x += 1) {
      const v = modules[y][x];
      if (v === modules[y][x + 1] && v === modules[y + 1][x] && v === modules[y + 1][x + 1]) {
        score += 3;
      }
    }
  }

  const patterns = [
    [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0],
    [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]
  ];
  const matches = (get, length) => {
    let count = 0;
    for (let start = 0; start + 11 <= length; start += 1) {
      for (const pattern of patterns) {
        let ok = true;
        for (let i = 0; i < 11 && ok; i += 1) ok = get(start + i) === pattern[i];
        if (ok) count += 1;
      }
    }
    return count;
  };
  for (let y = 0; y < size; y += 1) score += 40 * matches((i) => modules[y][i], size);
  for (let x = 0; x < size; x += 1) score += 40 * matches((i) => modules[i][x], size);

  let dark = 0;
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) if (modules[y][x]) dark += 1;
  }
  const ratio = (dark * 100) / (size * size);
  score += Math.floor(Math.abs(ratio - 50) / 5) * 10;

  return score;
}

function buildMatrix(bytes, version, ecc, mask) {
  const state = createMatrix(version * 4 + 17);
  drawFunctionPatterns(state, version, ecc, mask);
  const data = buildDataCodewords(bytes, version, ecc);
  drawData(state, interleave(data, version, ecc));
  applyMask(state, mask);
  return state.modules;
}

/* ------------------------------------------------------------------ *
 * Public API
 * ------------------------------------------------------------------ */

function encodeOptions(options) {
  const opts = options || {};
  const ecc = String(opts.ecc || 'M').toUpperCase();
  if (ECC_ORDER.indexOf(ecc) === -1) throw new Error('Unknown ECC level: ' + opts.ecc);
  const minVersion = Math.max(1, Math.min(10, Number(opts.minVersion) || 1));
  const maxVersion = Math.max(minVersion, Math.min(10, Number(opts.maxVersion) || 10));
  return { ecc, minVersion, maxVersion };
}

/** Encode text as a QR matrix. Returns rows of 0/1 bytes. */
export function qrMatrix(text, options) {
  const { ecc, minVersion, maxVersion } = encodeOptions(options);
  const bytes = new TextEncoder().encode(String(text));
  if (!bytes.length) throw new Error('Nothing to encode.');
  const version = chooseVersion(bytes.length, ecc, minVersion, maxVersion);

  let best = null;
  for (let mask = 0; mask < 8; mask += 1) {
    const modules = buildMatrix(bytes, version, ecc, mask);
    const score = penalty(modules);
    if (!best || score < best.score) best = { mask, modules, score };
  }

  return {
    size: best.modules.length,
    version,
    ecc,
    mask: best.mask,
    modules: best.modules,
    codewords: dataCodewords(version, ecc)
  };
}

/** Encode text as an SVG string with a 4-module quiet zone. */
export function qrSvg(text, options) {
  const opts = options || {};
  const quiet = opts.quietZone === undefined ? 4 : Math.max(0, Number(opts.quietZone) || 0);
  const dark = opts.dark || '#070709';
  const light = opts.light || '#ffffff';
  const matrix = qrMatrix(text, opts);
  const total = matrix.size + quiet * 2;

  let path = '';
  for (let y = 0; y < matrix.size; y += 1) {
    for (let x = 0; x < matrix.size; x += 1) {
      if (matrix.modules[y][x]) path += 'M' + (x + quiet) + ' ' + (y + quiet) + 'h1v1h-1z';
    }
  }

  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + total + ' ' + total + '" ' +
    'width="' + total + '" height="' + total + '" shape-rendering="crispEdges" role="img" ' +
    'aria-label="QR code">' +
    '<rect width="' + total + '" height="' + total + '" fill="' + light + '"/>' +
    '<path d="' + path + '" fill="' + dark + '"/>' +
    '</svg>';
}

/** ASCII rendering, useful for tests and terminals. */
export function qrAscii(text, options) {
  const matrix = qrMatrix(text, options);
  const lines = [];
  for (let y = 0; y < matrix.size; y += 1) {
    let line = '';
    for (let x = 0; x < matrix.size; x += 1) line += matrix.modules[y][x] ? '##' : '  ';
    lines.push(line);
  }
  return lines.join('\n');
}
