export class Writer {
  constructor() { this.chunks = []; }

  _varint(value) {
    let n = value;
    const out = [];
    do {
      let byte = n % 128;
      n = Math.floor(n / 128);
      if (n > 0) byte |= 0x80;
      out.push(byte);
    } while (n > 0);
    this.chunks.push(Buffer.from(out));
    return this;
  }

  _tag(field, wireType) { return this._varint((field << 3) | wireType); }

  varint(field, value) { this._tag(field, 0)._varint(value); return this; }

  bytes(field, buf) {
    const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
    this._tag(field, 2)._varint(b.length);
    this.chunks.push(b);
    return this;
  }

  string(field, str) { return this.bytes(field, Buffer.from(str, 'utf8')); }

  finish() { return Buffer.concat(this.chunks); }
}

export function decode(buf) {
  const fields = {};
  let i = 0;
  const readVarint = () => {
    let shift = 0, result = 0;
    for (;;) {
      if (i >= buf.length) throw new Error('protobuf: truncated varint');
      const byte = buf[i++];
      result += (byte & 0x7f) * Math.pow(2, shift);
      if ((byte & 0x80) === 0) break;
      shift += 7;
      if (shift > 56) throw new Error('protobuf: varint too long');
    }
    return result;
  };
  const push = (field, value) => { (fields[field] ||= []).push(value); };
  while (i < buf.length) {
    const tag = readVarint();
    const field = Math.floor(tag / 8);
    const wireType = tag & 7;
    if (wireType === 0) {
      push(field, readVarint());
    } else if (wireType === 2) {
      const len = readVarint();
      if (i + len > buf.length) throw new Error('protobuf: truncated length-delimited');
      push(field, buf.subarray(i, i + len));
      i += len;
    } else if (wireType === 5) {
      push(field, buf.subarray(i, i + 4)); i += 4;
    } else if (wireType === 1) {
      push(field, buf.subarray(i, i + 8)); i += 8;
    } else {
      throw new Error(`protobuf: unsupported wire type ${wireType}`);
    }
  }
  return fields;
}

export const one = (fields, field) => fields[field]?.[0];
