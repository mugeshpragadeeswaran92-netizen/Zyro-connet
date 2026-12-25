import * as crypto from 'crypto';

export interface CanonicalP256Jwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

/**
 * Strictly parses and validates a public ECDH/ECDSA P-256 JWK.
 * Rejects placeholder objects ("pending", "adminPortal"), malformed JSON, non-P-256 keys,
 * and ANY JWK containing a private key scalar ("d").
 */
export function parseStrictPublicP256Jwk(jwkString: string | null | undefined): CanonicalP256Jwk {
  if (!jwkString || typeof jwkString !== 'string') {
    throw new Error('Missing device public identity key.');
  }
  if (jwkString.includes('"pending"') || jwkString.includes('"adminPortal"')) {
    throw new Error('Placeholder or administrative portal devices cannot participate in end-to-end encrypted conversations.');
  }
  let parsed: any;
  try {
    parsed = JSON.parse(jwkString);
  } catch {
    throw new Error('Device public identity key must be valid JSON JWK.');
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Invalid JWK object.');
  }
  if ('d' in parsed) {
    throw new Error('SECURITY REJECTION: Private key parameter "d" must NEVER be sent to the server.');
  }
  if (parsed.kty !== 'EC' || parsed.crv !== 'P-256' || typeof parsed.x !== 'string' || typeof parsed.y !== 'string') {
    throw new Error('Device public identity key must be a valid EC P-256 public JWK with x and y coordinates.');
  }
  // RFC 7638 lexicographical member order matches existing V2.1/Android/iOS/Dart fingerprint computation
  return { crv: 'P-256', kty: 'EC', x: parsed.x, y: parsed.y };
}

export function isValidE2eeDeviceKey(jwkString: string | null | undefined): boolean {
  try {
    parseStrictPublicP256Jwk(jwkString);
    return true;
  } catch {
    return false;
  }
}

export function canonicalizeP256Jwk(jwkString: string): string {
  const clean = parseStrictPublicP256Jwk(jwkString);
  return JSON.stringify(clean);
}

export function computeIdentityFingerprint(jwkString: string): string {
  return crypto.createHash('sha256').update(canonicalizeP256Jwk(jwkString)).digest('hex');
}

/**
 * Verifies an ECDSA P-256 SHA-256 detached signature (Base64 IEEE-P1363 or DER) over `message`
 * using the supplied public ECDSA P-256 JWK. Used to authenticate device key registration & rotations.
 */
export function verifyEcdsaP256Proof(signingPubJwkString: string, message: string, signatureBase64: string): boolean {
  try {
    const clean = parseStrictPublicP256Jwk(signingPubJwkString);
    const pubKey = crypto.createPublicKey({ key: clean as unknown as crypto.JsonWebKey, format: 'jwk' });
    const sigBuf = Buffer.from(signatureBase64, 'base64');
    // Accept both standard DER (Node crypto default) and raw IEEE-P1363 (Web Crypto subtle default)
    if (crypto.verify('sha256', Buffer.from(message, 'utf8'), pubKey, sigBuf)) {
      return true;
    }
    return crypto.verify(
      'sha256',
      Buffer.from(message, 'utf8'),
      { key: pubKey, dsaEncoding: 'ieee-p1363' },
      sigBuf,
    );
  } catch {
    return false;
  }
}
