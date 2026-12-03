import { Writer, decode, one } from './protobuf.mjs';
import { aesCmac } from './cmac.mjs';
import {
  randomBytes, rsaPssSignSha1, rsaOaepDecryptSha1, aesCbcDecryptNoPad,
} from './crypto.mjs';
import {
  CENC_CONTENT_ID, CONTENT_ID, LICENSE_TYPE, LICENSE_REQUEST, REQUEST_TYPE,
  PROTOCOL_VERSION, SIGNED_MESSAGE, MESSAGE_TYPE, LICENSE, KEY_CONTAINER,
  KEY_TYPE, KEY_TYPE_NAME,
} from './constants.mjs';

function makeRequestId() {
  const alphabet = 'ABCDEF0123456789';
  const id = Buffer.alloc(32, 0x30);
  const rnd = randomBytes(16);
  for (let i = 0; i < 16; i++) id[i] = alphabet.charCodeAt(rnd[i] % alphabet.length);
  id[16] = 0x30; id[17] = 0x31;
  return id;
}

export class Cdm {
  constructor(device) {
    this.device = device;
    this.sessions = new Map();
  }

  static fromDevice(device) { return new Cdm(device); }

  open() {
    const sessionId = makeRequestId();
    const key = sessionId.toString('hex');
    this.sessions.set(key, { id: sessionId, context: null, keys: [] });
    return key;
  }

  close(sessionId) { this.sessions.delete(sessionId); }

  _session(sessionId) {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error('invalid or closed session');
    return s;
  }

  getLicenseChallenge(sessionId, pssh, { licenseType = LICENSE_TYPE.STREAMING } = {}) {
    const session = this._session(sessionId);

    const cencId = new Writer()
      .bytes(CENC_CONTENT_ID.PSSH, pssh.cencHeader)
      .varint(CENC_CONTENT_ID.LICENSE_TYPE, licenseType)
      .bytes(CENC_CONTENT_ID.REQUEST_ID, session.id)
      .finish();

    const contentId = new Writer().bytes(CONTENT_ID.CENC_ID, cencId).finish();

    const msg = new Writer()
      .bytes(LICENSE_REQUEST.CLIENT_ID, this.device.clientId)
      .bytes(LICENSE_REQUEST.CONTENT_ID, contentId)
      .varint(LICENSE_REQUEST.TYPE, REQUEST_TYPE.NEW)
      .varint(LICENSE_REQUEST.REQUEST_TIME, Math.floor(Date.now() / 1000))
      .varint(LICENSE_REQUEST.PROTOCOL_VERSION, PROTOCOL_VERSION.CURRENT)
      .varint(LICENSE_REQUEST.KEY_CONTROL_NONCE, randomBytes(4).readUInt32BE(0))
      .finish();

    const signature = rsaPssSignSha1(this.device.privateKey, msg);
    session.context = { requestMsg: msg };

    return new Writer()
      .varint(SIGNED_MESSAGE.TYPE, MESSAGE_TYPE.LICENSE_REQUEST)
      .bytes(SIGNED_MESSAGE.MSG, msg)
      .bytes(SIGNED_MESSAGE.SIGNATURE, signature)
      .finish();
  }

  parseLicense(sessionId, licenseMessage) {
    const session = this._session(sessionId);
    if (!session.context) throw new Error('no challenge was issued for this session');

    const signed = decode(Buffer.isBuffer(licenseMessage) ? licenseMessage : Buffer.from(licenseMessage));
    const sessionKeyCipher = one(signed, SIGNED_MESSAGE.SESSION_KEY);
    const licenseBytes = one(signed, SIGNED_MESSAGE.MSG);
    if (!sessionKeyCipher || !licenseBytes) throw new Error('license response missing session key or message');

    const sessionKey = rsaOaepDecryptSha1(this.device.privateKey, sessionKeyCipher);

    const encContext = Buffer.concat([
      Buffer.from('ENCRYPTION'), Buffer.from([0x00]),
      session.context.requestMsg, uint32be(16 * 8),
    ]);
    const encKey = aesCmac(sessionKey, Buffer.concat([Buffer.from([0x01]), encContext]));

    const license = decode(licenseBytes);
    const keys = [];
    for (const containerBytes of license[LICENSE.KEY] || []) {
      const kc = decode(containerBytes);
      const id = one(kc, KEY_CONTAINER.ID);
      const iv = one(kc, KEY_CONTAINER.IV);
      const keyCipher = one(kc, KEY_CONTAINER.KEY);
      const typeId = one(kc, KEY_CONTAINER.TYPE);
      if (!iv || !keyCipher) continue;
      const keyBytes = unpad(aesCbcDecryptNoPad(encKey, iv, keyCipher));
      keys.push({
        kid: id ? id.toString('hex') : null,
        key: keyBytes.toString('hex'),
        keyBytes,
        typeId: typeId ?? null,
        type: KEY_TYPE_NAME[typeId] || (typeId ?? 'UNKNOWN'),
      });
    }
    session.keys = keys;
    return keys;
  }

  getKeys(sessionId, type) {
    const keys = this._session(sessionId).keys;
    if (type === undefined) return keys;
    const wanted = typeof type === 'number' ? KEY_TYPE_NAME[type] : type;
    return keys.filter((k) => k.type === wanted);
  }

  getContentKey(sessionId) {
    return this.getKeys(sessionId, KEY_TYPE.CONTENT)[0]?.key ?? null;
  }
}

function uint32be(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function unpad(buf) {
  if (buf.length === 0) return buf;
  const count = buf[buf.length - 1];
  if (count <= 0 || count > buf.length) return buf;
  return buf.subarray(0, buf.length - count);
}
