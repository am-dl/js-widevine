import { importPrivateKey } from './crypto.mjs';

const WVD_MAGIC = 'WVD';
export const DEVICE_TYPE = { CHROME: 1, ANDROID: 2 };

export class Device {
  constructor({ privateKey, clientId, type = null, securityLevel = null, flags = null }) {
    this.privateKey = privateKey;
    this.clientId = clientId;
    this.type = type;
    this.securityLevel = securityLevel;
    this.flags = flags;
  }

  static fromKey({ privateKeyPem, privateKeyDer, clientId, ...meta }) {
    let key;
    if (privateKeyPem) key = importPrivateKey(privateKeyPem);
    else if (privateKeyDer) key = importPrivateKey({ key: toBuf(privateKeyDer), format: 'der', type: 'pkcs1' });
    else throw new Error('Device.fromKey needs privateKeyPem or privateKeyDer');
    const cid = typeof clientId === 'string' ? Buffer.from(clientId, 'base64') : toBuf(clientId);
    return new Device({ privateKey: key, clientId: cid, ...meta });
  }

  static fromWVD(data) {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'base64');
    if (buf.toString('ascii', 0, 3) !== WVD_MAGIC) throw new Error('not a .wvd file');
    const version = buf[3];
    if (version !== 2) throw new Error(`unsupported .wvd version ${version}`);
    const type = buf[4];
    const securityLevel = buf[5];
    const flags = buf[6];
    let off = 7;
    const keyLen = buf.readUInt16BE(off); off += 2;
    const keyDer = buf.subarray(off, off + keyLen); off += keyLen;
    const cidLen = buf.readUInt16BE(off); off += 2;
    const clientId = buf.subarray(off, off + cidLen);
    return new Device({
      privateKey: importPrivateKey({ key: keyDer, format: 'der', type: 'pkcs1' }),
      clientId, type, securityLevel, flags,
    });
  }
}

function toBuf(v) { return Buffer.isBuffer(v) ? v : Buffer.from(v); }
