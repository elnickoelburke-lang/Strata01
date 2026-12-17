/**
 * Strata Multi-Erasure Systematic Cauchy Reed-Solomon FEC Codec over GF(2^8).
 *
 * Primitive polynomial: x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
 * - Systematic: data shards 0..k-1 are transmitted unmodified; parity shards k..k+m-1
 *   are generated via a Cauchy matrix C[r][c] = inv((k + r) ^ c).
 * - Guaranteed MDS property: ANY k surviving shards out of (k + m) reconstruct ALL k
 *   original data shards bit-for-bit, surviving up to `m` simultaneous erasures in one burst.
 */

const GF_POLY = 0x11d;
const EXP_TABLE = new Uint8Array(512);
const LOG_TABLE = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP_TABLE[i] = x;
    LOG_TABLE[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= GF_POLY;
  }
  for (let i = 255; i < 512; i++) {
    EXP_TABLE[i] = EXP_TABLE[i - 255];
  }
})();

export function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return EXP_TABLE[LOG_TABLE[a] + LOG_TABLE[b]];
}

export function gfInv(a: number): number {
  if (a === 0) throw new Error('GF(2^8) division by zero');
  return EXP_TABLE[255 - LOG_TABLE[a]];
}

function buildEncodingMatrixRow(k: number, rowIndex: number): Uint8Array {
  const row = new Uint8Array(k);
  if (rowIndex < k) {
    row[rowIndex] = 1;
    return row;
  }
  for (let c = 0; c < k; c++) {
    row[c] = gfInv(rowIndex ^ c);
  }
  return row;
}

function invertMatrixGf256(matrix: Uint8Array[], k: number): Uint8Array[] {
  const aug: Uint8Array[] = new Array(k);
  for (let r = 0; r < k; r++) {
    const row = new Uint8Array(k * 2);
    row.set(matrix[r], 0);
    row[k + r] = 1;
    aug[r] = row;
  }

  for (let col = 0; col < k; col++) {
    let pivotRow = col;
    while (pivotRow < k && aug[pivotRow][col] === 0) {
      pivotRow++;
    }
    if (pivotRow === k) {
      throw new Error('Reed-Solomon submatrix is singular');
    }
    if (pivotRow !== col) {
      const tmp = aug[col];
      aug[col] = aug[pivotRow];
      aug[pivotRow] = tmp;
    }

    const pivotInv = gfInv(aug[col][col]);
    const pRow = aug[col];
    for (let j = 0; j < k * 2; j++) {
      pRow[j] = gfMul(pRow[j], pivotInv);
    }

    for (let r = 0; r < k; r++) {
      if (r === col) continue;
      const factor = aug[r][col];
      if (factor === 0) continue;
      const target = aug[r];
      for (let j = 0; j < k * 2; j++) {
        target[j] ^= gfMul(factor, pRow[j]);
      }
    }
  }

  const inv: Uint8Array[] = new Array(k);
  for (let r = 0; r < k; r++) {
    inv[r] = aug[r].slice(k, k * 2);
  }
  return inv;
}

export interface RsEncodedBlock {
  k: number;
  m: number;
  shardSize: number;
  originalByteLength: number;
  shards: Uint8Array[]; // length k + m (0..k-1 data, k..k+m-1 parity)
}

/**
 * Splits `payload` into `k` padded data shards and computes `m` Cauchy Reed-Solomon parity shards.
 */
export function encodeReedSolomon(payload: Uint8Array, k: number, m: number): RsEncodedBlock {
  if (!Number.isInteger(k) || !Number.isInteger(m) || k < 1 || m < 1 || k + m > 255) {
    throw new Error(`Invalid RS(${k}, ${m}) parameters; require k>=1, m>=1, k+m<=255`);
  }
  const shardSize = Math.max(1, Math.ceil(payload.byteLength / k));
  const shards: Uint8Array[] = new Array(k + m);

  for (let i = 0; i < k; i++) {
    const shard = new Uint8Array(shardSize);
    const start = i * shardSize;
    if (start < payload.byteLength) {
      const end = Math.min(payload.byteLength, start + shardSize);
      shard.set(payload.subarray(start, end), 0);
    }
    shards[i] = shard;
  }

  for (let p = 0; p < m; p++) {
    const row = buildEncodingMatrixRow(k, k + p);
    const parity = new Uint8Array(shardSize);
    for (let c = 0; c < k; c++) {
      const coeff = row[c];
      if (coeff === 0) continue;
      const dataShard = shards[c];
      for (let b = 0; b < shardSize; b++) {
        parity[b] ^= gfMul(coeff, dataShard[b]);
      }
    }
    shards[k + p] = parity;
  }

  return {
    k,
    m,
    shardSize,
    originalByteLength: payload.byteLength,
    shards,
  };
}

/**
 * Reconstructs original payload from any >= `k` surviving shards (indices in `0..k+m-1`).
 */
export function decodeReedSolomon(
  k: number,
  m: number,
  originalByteLength: number,
  receivedShards: Map<number, Uint8Array>
): { payload: Uint8Array; recoveredIndices: number[] } {
  if (receivedShards.size < k) {
    throw new Error(`Insufficient shards: need at least ${k}, got ${receivedShards.size}`);
  }

  const chosenIndices = Array.from(receivedShards.keys())
    .filter((idx) => Number.isInteger(idx) && idx >= 0 && idx < k + m)
    .sort((a, b) => a - b)
    .slice(0, k);

  if (chosenIndices.length < k) {
    throw new Error(`Insufficient valid shard indices: need ${k}, got ${chosenIndices.length}`);
  }

  const shardSize = receivedShards.get(chosenIndices[0])!.byteLength;
  const subMatrix: Uint8Array[] = new Array(k);
  const surviving: Uint8Array[] = new Array(k);
  for (let i = 0; i < k; i++) {
    const idx = chosenIndices[i];
    const s = receivedShards.get(idx)!;
    if (s.byteLength !== shardSize) {
      throw new Error('All RS shards in a block must have identical byte length');
    }
    subMatrix[i] = buildEncodingMatrixRow(k, idx);
    surviving[i] = s;
  }

  const invMatrix = invertMatrixGf256(subMatrix, k);
  const dataShards: Uint8Array[] = new Array(k);
  const recoveredIndices: number[] = [];

  for (let d = 0; d < k; d++) {
    if (receivedShards.has(d)) {
      dataShards[d] = receivedShards.get(d)!;
      continue;
    }
    recoveredIndices.push(d);
    const out = new Uint8Array(shardSize);
    const invRow = invMatrix[d];
    for (let c = 0; c < k; c++) {
      const coeff = invRow[c];
      if (coeff === 0) continue;
      const src = surviving[c];
      for (let b = 0; b < shardSize; b++) {
        out[b] ^= gfMul(coeff, src[b]);
      }
    }
    dataShards[d] = out;
  }

  const combined = new Uint8Array(k * shardSize);
  for (let d = 0; d < k; d++) {
    combined.set(dataShards[d], d * shardSize);
  }

  return {
    payload: combined.slice(0, originalByteLength),
    recoveredIndices,
  };
}
