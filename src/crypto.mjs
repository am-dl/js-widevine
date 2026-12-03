import crypto from 'node:crypto';

export const randomBytes = (n) => crypto.randomBytes(n);

export function importPrivateKey(pem) {
  return crypto.createPrivateKey(pem);
}

export function publicKeyFromPrivate(privateKeyObject) {
  return crypto.createPublicKey(privateKeyObject);
}

export function rsaPssSignSha1(privateKeyObject, data) {
  return crypto.sign('sha1', data, {
    key: privateKeyObject,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
  });
}

export function rsaPssVerifySha1(publicKeyObject, data, signature) {
  return crypto.verify('sha1', data, {
    key: publicKeyObject,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
  }, signature);
}

export function rsaOaepDecryptSha1(privateKeyObject, ciphertext) {
  return crypto.privateDecrypt({
    key: privateKeyObject,
    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: 'sha1',
  }, ciphertext);
}

export function rsaOaepEncryptSha1(publicKeyObject, plaintext) {
  return crypto.publicEncrypt({
    key: publicKeyObject,
    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: 'sha1',
  }, plaintext);
}

export function aesEcbEncryptBlock(key, block) {
  const cipher = crypto.createCipheriv(`aes-${key.length * 8}-ecb`, key, null);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

export function aesCbcDecryptNoPad(key, iv, data) {
  const decipher = crypto.createDecipheriv(`aes-${key.length * 8}-cbc`, key, iv);
  decipher.setAutoPadding(false);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

export function aesCbcEncryptNoPad(key, iv, data) {
  const cipher = crypto.createCipheriv(`aes-${key.length * 8}-cbc`, key, iv);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}
