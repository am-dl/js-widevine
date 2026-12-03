export const CENC_HEADER = {
  ALGORITHM: 1,
  KEY_ID: 2,
  PROVIDER: 3,
  CONTENT_ID: 4,
  POLICY: 6,
};
export const ALGORITHM = { UNENCRYPTED: 0, AESCTR: 1 };

export const CENC_CONTENT_ID = {
  PSSH: 1,
  LICENSE_TYPE: 2,
  REQUEST_ID: 3,
};
export const CONTENT_ID = { CENC_ID: 1 };
export const LICENSE_TYPE = { STREAMING: 1, OFFLINE: 2, AUTOMATIC: 3 };

export const LICENSE_REQUEST = {
  CLIENT_ID: 1,
  CONTENT_ID: 2,
  TYPE: 3,
  REQUEST_TIME: 4,
  PROTOCOL_VERSION: 6,
  KEY_CONTROL_NONCE: 7,
};
export const REQUEST_TYPE = { NEW: 1, RENEWAL: 2, RELEASE: 3 };
export const PROTOCOL_VERSION = { CURRENT: 21 };

export const SIGNED_MESSAGE = {
  TYPE: 1,
  MSG: 2,
  SIGNATURE: 3,
  SESSION_KEY: 4,
};
export const MESSAGE_TYPE = { LICENSE_REQUEST: 1, LICENSE: 2, SERVICE_CERTIFICATE: 3 };

export const LICENSE = {
  ID: 1,
  POLICY: 2,
  KEY: 3,
};
export const KEY_CONTAINER = {
  ID: 1,
  IV: 2,
  KEY: 3,
  TYPE: 4,
};
export const KEY_TYPE = { SIGNING: 1, CONTENT: 2, KEY_CONTROL: 3, OPERATOR_SESSION: 4 };
export const KEY_TYPE_NAME = { 1: 'SIGNING', 2: 'CONTENT', 3: 'KEY_CONTROL', 4: 'OPERATOR_SESSION' };
