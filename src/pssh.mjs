import { Writer, decode, one } from './protobuf.mjs';
import { CENC_HEADER, ALGORITHM } from './constants.mjs';

const toBuf = (v) => (Buffer.isBuffer(v) ? v : Buffer.from(v));

function buildCencHeader({ keyIds = [], algorithm = ALGORITHM.AESCTR, provider, contentId, policy }) {
  const w = new Writer();
  if (algorithm !== undefined && algorithm !== null) w.varint(CENC_HEADER.ALGORITHM, algorithm);
  for (const kid of keyIds) w.bytes(CENC_HEADER.KEY_ID, toBuf(kid));
  if (provider !== undefined) w.string(CENC_HEADER.PROVIDER, provider);
  if (contentId !== undefined) w.bytes(CENC_HEADER.CONTENT_ID, toBuf(contentId));
  if (policy !== undefined) w.string(CENC_HEADER.POLICY, policy);
  return w.finish();
}

export class PSSH {
  constructor(cencHeader, keyIds = []) {
    this.cencHeader = cencHeader;
    this.keyIds = keyIds;
  }

  static fromKeyIds(keyIds, opts = {}) {
    const ids = (Array.isArray(keyIds) ? keyIds : [keyIds]).map(normalizeKid);
    return new PSSH(buildCencHeader({ keyIds: ids, ...opts }), ids);
  }

  static fromCencHeader(data) {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'base64');
    const fields = decode(buf);
    return new PSSH(buf, (fields[CENC_HEADER.KEY_ID] || []).map((b) => b));
  }

  static fromBox(data) {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'base64');
    if (buf.length > 12 && buf.toString('ascii', 4, 8) === 'pssh') {
      const dataSize = buf.readUInt32BE(28);
      return PSSH.fromCencHeader(buf.subarray(32, 32 + dataSize));
    }
    return PSSH.fromCencHeader(buf);
  }
}

function normalizeKid(kid) {
  if (Buffer.isBuffer(kid)) return kid;
  if (kid instanceof Uint8Array) return Buffer.from(kid);
  const s = String(kid).trim();
  if (/^[0-9a-fA-F]{32}$/.test(s.replace(/-/g, ''))) return Buffer.from(s.replace(/-/g, ''), 'hex');
  return Buffer.from(s, 'base64');
}
