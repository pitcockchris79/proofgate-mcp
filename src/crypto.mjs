import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Deterministic JSON serialization with recursively sorted object keys.
 * Ensures identical hashes regardless of property insertion order.
 */
export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item === undefined ? null : item)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`);
  return `{${pairs.join(',')}}`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function computeKeyId(publicKeyPem) {
  return sha256Hex(publicKeyPem).slice(0, 16);
}

/**
 * Loads an Ed25519 keypair from disk, or generates and persists one (0o600).
 * When keyFilePath is null/undefined, returns an ephemeral in-memory keypair.
 */
export function loadOrCreateKeyPair(keyFilePath) {
  if (!keyFilePath) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    return {
      publicKeyPem: publicKey,
      privateKeyPem: privateKey,
      keyId: computeKeyId(publicKey),
    };
  }

  const resolved = path.resolve(keyFilePath);
  if (fs.existsSync(resolved)) {
    const raw = JSON.parse(fs.readFileSync(resolved, 'utf8'));
    if (raw.publicKeyPem && raw.privateKeyPem) {
      return {
        publicKeyPem: raw.publicKeyPem,
        privateKeyPem: raw.privateKeyPem,
        keyId: raw.keyId || computeKeyId(raw.publicKeyPem),
      };
    }
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const keyPair = {
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    keyId: computeKeyId(publicKey),
  };

  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, JSON.stringify(keyPair, null, 2), { mode: 0o600 });
  try {
    fs.chmodSync(resolved, 0o600);
  } catch {
    // ignore if filesystem does not support chmod
  }
  return keyPair;
}

export function signText(text, privateKeyPem) {
  return crypto.sign(null, Buffer.from(text, 'utf8'), privateKeyPem).toString('base64');
}

export function verifySignature(text, signatureB64, publicKeyPem) {
  try {
    if (typeof text !== 'string' || typeof signatureB64 !== 'string' || !publicKeyPem) {
      return false;
    }
    const sig = Buffer.from(signatureB64, 'base64');
    return crypto.verify(null, Buffer.from(text, 'utf8'), publicKeyPem, sig);
  } catch {
    return false;
  }
}

export function computeAuditHash({ prevHash, seq, timestamp, eventType, mandateId, actor, payloadCanonical }) {
  return sha256Hex([prevHash, seq, timestamp, eventType, mandateId || '', actor, payloadCanonical].join('|'));
}

export function hashApiKey(rawKey) {
  return sha256Hex(String(rawKey));
}

export function generateToken(prefix = 'pg') {
  return `${prefix}_${crypto.randomBytes(18).toString('hex')}`;
}
