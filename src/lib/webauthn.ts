import { base64UrlEncode, constantTimeEqualString } from './authCore';

export function base64UrlDecode(input: string): Uint8Array {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  if (typeof atob === 'function') {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(data));
  return new Uint8Array(digest);
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await sha256Bytes(new TextEncoder().encode(text));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

// ============================================================================
// Minimal RFC 8949 CBOR Decoder (for WebAuthn Attestation & COSE Public Keys)
// ============================================================================

interface CborDecodeResult {
  value: unknown;
  offset: number;
}

function readCborUint(bytes: Uint8Array, offset: number, additional: number): { num: number; next: number } {
  if (additional < 24) return { num: additional, next: offset };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (additional === 24) {
    if (offset + 1 > bytes.length) throw new Error('CBOR_TRUNCATED');
    return { num: bytes[offset], next: offset + 1 };
  }
  if (additional === 25) {
    if (offset + 2 > bytes.length) throw new Error('CBOR_TRUNCATED');
    return { num: view.getUint16(offset, false), next: offset + 2 };
  }
  if (additional === 26) {
    if (offset + 4 > bytes.length) throw new Error('CBOR_TRUNCATED');
    return { num: view.getUint32(offset, false), next: offset + 4 };
  }
  if (additional === 27) {
    if (offset + 8 > bytes.length) throw new Error('CBOR_TRUNCATED');
    const hi = view.getUint32(offset, false);
    const lo = view.getUint32(offset + 4, false);
    return { num: hi * 0x100000000 + lo, next: offset + 8 };
  }
  throw new Error('CBOR_UNSUPPORTED_INT');
}

function decodeCborAt(bytes: Uint8Array, startOffset: number): CborDecodeResult {
  if (startOffset >= bytes.length) throw new Error('CBOR_TRUNCATED');
  const initial = bytes[startOffset];
  const major = initial >> 5;
  const additional = initial & 0x1f;
  let cursor = startOffset + 1;

  if (major === 0) {
    const { num, next } = readCborUint(bytes, cursor, additional);
    return { value: num, offset: next };
  }
  if (major === 1) {
    const { num, next } = readCborUint(bytes, cursor, additional);
    return { value: -1 - num, offset: next };
  }
  if (major === 2) {
    const { num: len, next } = readCborUint(bytes, cursor, additional);
    if (next + len > bytes.length) throw new Error('CBOR_TRUNCATED');
    return { value: bytes.slice(next, next + len), offset: next + len };
  }
  if (major === 3) {
    const { num: len, next } = readCborUint(bytes, cursor, additional);
    if (next + len > bytes.length) throw new Error('CBOR_TRUNCATED');
    const text = new TextDecoder().decode(bytes.subarray(next, next + len));
    return { value: text, offset: next + len };
  }
  if (major === 4) {
    const { num: len, next } = readCborUint(bytes, cursor, additional);
    cursor = next;
    const arr: unknown[] = [];
    for (let i = 0; i < len; i += 1) {
      const item = decodeCborAt(bytes, cursor);
      arr.push(item.value);
      cursor = item.offset;
    }
    return { value: arr, offset: cursor };
  }
  if (major === 5) {
    const { num: len, next } = readCborUint(bytes, cursor, additional);
    cursor = next;
    const map = new Map<unknown, unknown>();
    for (let i = 0; i < len; i += 1) {
      const keyRes = decodeCborAt(bytes, cursor);
      const valRes = decodeCborAt(bytes, keyRes.offset);
      map.set(keyRes.value, valRes.value);
      cursor = valRes.offset;
    }
    return { value: map, offset: cursor };
  }
  if (major === 6) {
    const { next } = readCborUint(bytes, cursor, additional);
    return decodeCborAt(bytes, next);
  }
  if (major === 7) {
    if (additional === 20) return { value: false, offset: cursor };
    if (additional === 21) return { value: true, offset: cursor };
    if (additional === 22) return { value: null, offset: cursor };
    if (additional === 23) return { value: undefined, offset: cursor };
    if (additional === 25) return { value: 0, offset: cursor + 2 };
    if (additional === 26) return { value: 0, offset: cursor + 4 };
    if (additional === 27) return { value: 0, offset: cursor + 8 };
  }
  throw new Error('CBOR_UNSUPPORTED_TYPE');
}

export function decodeCbor(bytes: Uint8Array): unknown {
  return decodeCborAt(bytes, 0).value;
}

// ============================================================================
// ASN.1 DER ECDSA Signature -> IEEE P1363 Raw (r || s) Converter
// ============================================================================

export function derEcdsaToP1363(sig: Uint8Array, coordinateSize = 32): Uint8Array | null {
  // Already raw IEEE P1363 format
  if (sig.length === coordinateSize * 2) return sig;
  if (sig.length < 8 || sig[0] !== 0x30) return null;

  let offset = 1;
  let seqLen = sig[offset++];
  if (seqLen & 0x80) {
    const lenBytes = seqLen & 0x7f;
    if (lenBytes === 0 || lenBytes > 2 || offset + lenBytes > sig.length) return null;
    seqLen = 0;
    for (let i = 0; i < lenBytes; i += 1) {
      seqLen = (seqLen << 8) | sig[offset++];
    }
  }
  if (offset + seqLen > sig.length) return null;

  const readInt = (): Uint8Array | null => {
    if (offset >= sig.length || sig[offset++] !== 0x02) return null;
    if (offset >= sig.length) return null;
    let len = sig[offset++];
    if (len & 0x80) {
      const lenBytes = len & 0x7f;
      if (lenBytes === 0 || lenBytes > 2 || offset + lenBytes > sig.length) return null;
      len = 0;
      for (let i = 0; i < lenBytes; i += 1) {
        len = (len << 8) | sig[offset++];
      }
    }
    if (offset + len > sig.length) return null;
    let slice = sig.subarray(offset, offset + len);
    offset += len;
    while (slice.length > 0 && slice[0] === 0x00) {
      slice = slice.subarray(1);
    }
    if (slice.length > coordinateSize) return null;
    const padded = new Uint8Array(coordinateSize);
    padded.set(slice, coordinateSize - slice.length);
    return padded;
  };

  const r = readInt();
  const s = readInt();
  if (!r || !s) return null;

  const raw = new Uint8Array(coordinateSize * 2);
  raw.set(r, 0);
  raw.set(s, coordinateSize);
  return raw;
}

// ============================================================================
// Server-Side WebAuthn Registration & Assertion Verification (Pure Web Crypto)
// ============================================================================

export interface WebAuthnRegistrationPayload {
  credentialId: string;
  clientDataJSON: string;
  attestationObject?: string;
  authenticatorData?: string;
  publicKeySpki?: string;
  publicKeyAlgorithm?: number;
}

export interface VerifiedWebAuthnRegistration {
  ok: true;
  credentialId: string;
  publicKeyJwk: JsonWebKey;
  algorithm: number;
  signCount: number;
}

export interface WebAuthnVerifyFailure {
  ok: false;
  error:
    | 'INVALID_WEBAUTHN_PAYLOAD'
    | 'WEBAUTHN_CHALLENGE_MISMATCH'
    | 'WEBAUTHN_ORIGIN_MISMATCH'
    | 'WEBAUTHN_RP_MISMATCH'
    | 'WEBAUTHN_USER_PRESENCE_REQUIRED'
    | 'WEBAUTHN_UNSUPPORTED_ALGORITHM'
    | 'WEBAUTHN_SIGNATURE_INVALID'
    | 'WEBAUTHN_REPLAY_DETECTED';
}

function parseClientDataJson(clientDataB64Url: string): {
  raw: Uint8Array;
  type?: string;
  challenge?: string;
  origin?: string;
} | null {
  try {
    const raw = base64UrlDecode(clientDataB64Url);
    const parsed = JSON.parse(new TextDecoder().decode(raw)) as {
      type?: string;
      challenge?: string;
      origin?: string;
    };
    return { raw, ...parsed };
  } catch {
    return null;
  }
}

function coseMapToJwk(coseMap: Map<unknown, unknown>): { jwk: JsonWebKey; alg: number } | null {
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);

  // EC2 P-256 (ES256, alg = -7)
  if (kty === 2 && alg === -7) {
    const crv = coseMap.get(-1);
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    if (crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array)) return null;
    if (x.length !== 32 || y.length !== 32) return null;
    return {
      alg: -7,
      jwk: {
        kty: 'EC',
        crv: 'P-256',
        x: base64UrlEncode(x),
        y: base64UrlEncode(y),
        ext: true,
      },
    };
  }

  // RSA (RS256, alg = -257)
  if (kty === 3 && alg === -257) {
    const n = coseMap.get(-1);
    const e = coseMap.get(-2);
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array)) return null;
    return {
      alg: -257,
      jwk: {
        kty: 'RSA',
        n: base64UrlEncode(n),
        e: base64UrlEncode(e),
        ext: true,
      },
    };
  }

  return null;
}

async function importAndExportPublicKey(jwk: JsonWebKey, alg: number): Promise<JsonWebKey | null> {
  try {
    if (alg === -7 && jwk.kty === 'EC') {
      const key = await crypto.subtle.importKey(
        'jwk',
        jwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['verify']
      );
      const exported = (await crypto.subtle.exportKey('jwk', key)) as JsonWebKey;
      return { kty: 'EC', crv: 'P-256', x: exported.x, y: exported.y };
    }
    if (alg === -257 && jwk.kty === 'RSA') {
      const key = await crypto.subtle.importKey(
        'jwk',
        jwk,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        true,
        ['verify']
      );
      const exported = (await crypto.subtle.exportKey('jwk', key)) as JsonWebKey;
      return { kty: 'RSA', n: exported.n, e: exported.e };
    }
    return null;
  } catch {
    return null;
  }
}

async function spkiToJwk(spkiBytes: Uint8Array, alg: number): Promise<JsonWebKey | null> {
  try {
    if (alg === -7) {
      const key = await crypto.subtle.importKey(
        'spki',
        toArrayBuffer(spkiBytes),
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['verify']
      );
      const exported = (await crypto.subtle.exportKey('jwk', key)) as JsonWebKey;
      return { kty: 'EC', crv: 'P-256', x: exported.x, y: exported.y };
    }
    if (alg === -257) {
      const key = await crypto.subtle.importKey(
        'spki',
        toArrayBuffer(spkiBytes),
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        true,
        ['verify']
      );
      const exported = (await crypto.subtle.exportKey('jwk', key)) as JsonWebKey;
      return { kty: 'RSA', n: exported.n, e: exported.e };
    }
    return null;
  } catch {
    return null;
  }
}

export async function verifyWebAuthnRegistration(params: {
  payload: WebAuthnRegistrationPayload;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
}): Promise<VerifiedWebAuthnRegistration | WebAuthnVerifyFailure> {
  const { payload, expectedChallenge, expectedOrigin, expectedRpId } = params;
  if (!payload?.credentialId || !payload?.clientDataJSON) {
    return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
  }

  const clientData = parseClientDataJson(payload.clientDataJSON);
  if (!clientData || clientData.type !== 'webauthn.create') {
    return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
  }
  if (!clientData.challenge || !constantTimeEqualString(clientData.challenge, expectedChallenge)) {
    return { ok: false, error: 'WEBAUTHN_CHALLENGE_MISMATCH' };
  }
  if (clientData.origin !== expectedOrigin) {
    return { ok: false, error: 'WEBAUTHN_ORIGIN_MISMATCH' };
  }

  let authData: Uint8Array | null = null;
  if (payload.attestationObject) {
    try {
      const attMap = decodeCbor(base64UrlDecode(payload.attestationObject));
      if (attMap instanceof Map) {
        const extracted = attMap.get('authData');
        if (extracted instanceof Uint8Array) {
          authData = extracted;
        }
      }
    } catch {
      return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
    }
  } else if (payload.authenticatorData) {
    try {
      authData = base64UrlDecode(payload.authenticatorData);
    } catch {
      return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
    }
  }

  if (!authData || authData.length < 37) {
    return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
  }

  const expectedRpHash = await sha256Bytes(new TextEncoder().encode(expectedRpId));
  if (!constantTimeEqualBytes(authData.subarray(0, 32), expectedRpHash)) {
    return { ok: false, error: 'WEBAUTHN_RP_MISMATCH' };
  }

  const flags = authData[32];
  if ((flags & 0x01) === 0) {
    return { ok: false, error: 'WEBAUTHN_USER_PRESENCE_REQUIRED' };
  }

  const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
  const signCount = view.getUint32(33, false);

  let verifiedCredentialId = payload.credentialId;
  let publicKeyJwk: JsonWebKey | null = null;
  let algorithm: number = payload.publicKeyAlgorithm ?? -7;

  // Extract attestedCredentialData from authData if AT flag (0x40) is set
  const hasAttestedCred = (flags & 0x40) !== 0 && authData.length > 55;
  if (hasAttestedCred) {
    const credIdLen = view.getUint16(53, false);
    const credIdStart = 55;
    const credIdEnd = credIdStart + credIdLen;
    if (credIdEnd > authData.length) {
      return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
    }
    const attestedCredId = base64UrlEncode(authData.subarray(credIdStart, credIdEnd));
    if (!constantTimeEqualString(attestedCredId, payload.credentialId)) {
      return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
    }
    verifiedCredentialId = attestedCredId;

    try {
      const cose = decodeCborAt(authData, credIdEnd).value;
      if (cose instanceof Map) {
        const converted = coseMapToJwk(cose);
        if (converted) {
          const validated = await importAndExportPublicKey(converted.jwk, converted.alg);
          if (validated) {
            publicKeyJwk = validated;
            algorithm = converted.alg;
          }
        }
      }
    } catch {
      // Fall through to SPKI extraction if provided
    }
  }

  if (!publicKeyJwk && payload.publicKeySpki) {
    const alg = payload.publicKeyAlgorithm === -257 ? -257 : -7;
    try {
      const spkiBytes = base64UrlDecode(payload.publicKeySpki);
      const converted = await spkiToJwk(spkiBytes, alg);
      if (converted) {
        publicKeyJwk = converted;
        algorithm = alg;
      }
    } catch {
      return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
    }
  }

  if (!publicKeyJwk) {
    return { ok: false, error: 'WEBAUTHN_UNSUPPORTED_ALGORITHM' };
  }

  return {
    ok: true,
    credentialId: verifiedCredentialId,
    publicKeyJwk,
    algorithm,
    signCount,
  };
}

export interface WebAuthnAssertionPayload {
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle?: string | null;
}

export async function verifyWebAuthnAssertion(params: {
  payload: WebAuthnAssertionPayload;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  storedPublicKeyJwk: JsonWebKey;
  storedSignCount: number;
}): Promise<{ ok: true; signCount: number } | WebAuthnVerifyFailure> {
  const {
    payload,
    expectedChallenge,
    expectedOrigin,
    expectedRpId,
    storedPublicKeyJwk,
    storedSignCount,
  } = params;

  if (
    !payload?.credentialId ||
    !payload?.clientDataJSON ||
    !payload?.authenticatorData ||
    !payload?.signature
  ) {
    return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
  }

  const clientData = parseClientDataJson(payload.clientDataJSON);
  if (!clientData || clientData.type !== 'webauthn.get') {
    return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
  }
  if (!clientData.challenge || !constantTimeEqualString(clientData.challenge, expectedChallenge)) {
    return { ok: false, error: 'WEBAUTHN_CHALLENGE_MISMATCH' };
  }
  if (clientData.origin !== expectedOrigin) {
    return { ok: false, error: 'WEBAUTHN_ORIGIN_MISMATCH' };
  }

  let authData: Uint8Array;
  let signatureBytes: Uint8Array;
  try {
    authData = base64UrlDecode(payload.authenticatorData);
    signatureBytes = base64UrlDecode(payload.signature);
  } catch {
    return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
  }

  if (authData.length < 37) {
    return { ok: false, error: 'INVALID_WEBAUTHN_PAYLOAD' };
  }

  const expectedRpHash = await sha256Bytes(new TextEncoder().encode(expectedRpId));
  if (!constantTimeEqualBytes(authData.subarray(0, 32), expectedRpHash)) {
    return { ok: false, error: 'WEBAUTHN_RP_MISMATCH' };
  }

  const flags = authData[32];
  if ((flags & 0x01) === 0) {
    return { ok: false, error: 'WEBAUTHN_USER_PRESENCE_REQUIRED' };
  }

  const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
  const newSignCount = view.getUint32(33, false);
  if (storedSignCount > 0 && newSignCount > 0 && newSignCount <= storedSignCount) {
    return { ok: false, error: 'WEBAUTHN_REPLAY_DETECTED' };
  }

  const clientDataHash = await sha256Bytes(clientData.raw);
  const signedData = new Uint8Array(authData.length + clientDataHash.length);
  signedData.set(authData, 0);
  signedData.set(clientDataHash, authData.length);

  try {
    if (storedPublicKeyJwk.kty === 'EC') {
      const rawSig = derEcdsaToP1363(signatureBytes, 32);
      if (!rawSig) return { ok: false, error: 'WEBAUTHN_SIGNATURE_INVALID' };
      const key = await crypto.subtle.importKey(
        'jwk',
        storedPublicKeyJwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      const valid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        toArrayBuffer(rawSig),
        toArrayBuffer(signedData)
      );
      return valid ? { ok: true, signCount: newSignCount } : { ok: false, error: 'WEBAUTHN_SIGNATURE_INVALID' };
    }

    if (storedPublicKeyJwk.kty === 'RSA') {
      const key = await crypto.subtle.importKey(
        'jwk',
        storedPublicKeyJwk,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify']
      );
      const valid = await crypto.subtle.verify(
        { name: 'RSASSA-PKCS1-v1_5' },
        key,
        toArrayBuffer(signatureBytes),
        toArrayBuffer(signedData)
      );
      return valid ? { ok: true, signCount: newSignCount } : { ok: false, error: 'WEBAUTHN_SIGNATURE_INVALID' };
    }

    return { ok: false, error: 'WEBAUTHN_UNSUPPORTED_ALGORITHM' };
  } catch {
    return { ok: false, error: 'WEBAUTHN_SIGNATURE_INVALID' };
  }
}

// ============================================================================
// Recovery Phrase Verification Challenge Helpers (Server & Client Shared)
// ============================================================================

export function pickRecoveryChallengeIndices(count = 3): number[] {
  const safeCount = Math.max(1, Math.min(12, count));
  const pool = Array.from({ length: 12 }, (_, i) => i);
  const randomBytes = crypto.getRandomValues(new Uint8Array(12));
  for (let i = pool.length - 1; i > 0; i -= 1) {
    const j = randomBytes[i] % (i + 1);
    const tmp = pool[i];
    pool[i] = pool[j];
    pool[j] = tmp;
  }
  return pool.slice(0, safeCount).sort((a, b) => a - b);
}

export async function hashRecoveryPhraseWords(words: string[]): Promise<string[]> {
  return Promise.all(
    words.map((word, idx) => sha256Hex(`vz-phrase-v1:${idx}:${word.trim().toLowerCase()}`))
  );
}

export async function verifyRecoveryPhraseWordHashes(
  wordHashes: string[],
  answers: Array<{ index: number; word: string }>,
  requiredIndices?: number[]
): Promise<boolean> {
  if (!Array.isArray(wordHashes) || wordHashes.length !== 12) return false;
  if (!Array.isArray(answers) || answers.length === 0) return false;

  const answerMap = new Map<number, string>();
  for (const ans of answers) {
    if (!Number.isInteger(ans.index) || ans.index < 0 || ans.index >= 12) return false;
    if (typeof ans.word !== 'string' || !ans.word.trim()) return false;
    answerMap.set(ans.index, ans.word.trim().toLowerCase());
  }

  const indicesToCheck =
    requiredIndices && requiredIndices.length > 0
      ? requiredIndices
      : Array.from(answerMap.keys());

  if (indicesToCheck.length === 0) return false;

  for (const idx of indicesToCheck) {
    const candidate = answerMap.get(idx);
    if (!candidate) return false;
    const expectedHash = wordHashes[idx];
    if (!expectedHash) return false;
    const candidateHash = await sha256Hex(`vz-phrase-v1:${idx}:${candidate}`);
    if (!constantTimeEqualString(candidateHash, expectedHash)) {
      return false;
    }
  }

  return true;
}

// ============================================================================
// Browser WebAuthn Client Helpers (Real FIDO2 / Passkeys)
// ============================================================================

export function isBrowserWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials !== 'undefined' &&
    typeof navigator.credentials.create === 'function' &&
    typeof navigator.credentials.get === 'function'
  );
}

export interface BrowserPasskeyRegisterOptions {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  excludeCredentialIds?: string[];
}

export async function createBrowserPasskey(
  options: BrowserPasskeyRegisterOptions
): Promise<
  | { ok: true; credential: WebAuthnRegistrationPayload }
  | { ok: false; error: 'WEBAUTHN_NOT_SUPPORTED' | 'WEBAUTHN_CANCELLED' | 'WEBAUTHN_FAILED' }
> {
  if (!isBrowserWebAuthnSupported()) {
    return { ok: false, error: 'WEBAUTHN_NOT_SUPPORTED' };
  }

  try {
    const publicKey: PublicKeyCredentialCreationOptions = {
      challenge: toArrayBuffer(base64UrlDecode(options.challenge)),
      rp: { id: options.rp.id, name: options.rp.name },
      user: {
        id: toArrayBuffer(new TextEncoder().encode(options.user.id)),
        name: options.user.name,
        displayName: options.user.displayName,
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'preferred',
      },
      timeout: 60_000,
      attestation: 'none',
      excludeCredentials: (options.excludeCredentialIds ?? []).map((id) => ({
        type: 'public-key' as const,
        id: toArrayBuffer(base64UrlDecode(id)),
      })),
    };

    const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
    if (!cred) return { ok: false, error: 'WEBAUTHN_CANCELLED' };

    const resp = cred.response as AuthenticatorAttestationResponse;
    const rawId = new Uint8Array(cred.rawId);
    const clientDataJSON = base64UrlEncode(new Uint8Array(resp.clientDataJSON));
    const attestationObject = base64UrlEncode(new Uint8Array(resp.attestationObject));

    let authenticatorData: string | undefined;
    if (typeof resp.getAuthenticatorData === 'function') {
      const ad = resp.getAuthenticatorData();
      if (ad) authenticatorData = base64UrlEncode(new Uint8Array(ad));
    }

    let publicKeySpki: string | undefined;
    let publicKeyAlgorithm: number | undefined;
    if (typeof resp.getPublicKey === 'function') {
      const pk = resp.getPublicKey();
      if (pk) publicKeySpki = base64UrlEncode(new Uint8Array(pk));
    }
    if (typeof resp.getPublicKeyAlgorithm === 'function') {
      publicKeyAlgorithm = resp.getPublicKeyAlgorithm();
    }

    return {
      ok: true,
      credential: {
        credentialId: base64UrlEncode(rawId),
        clientDataJSON,
        attestationObject,
        authenticatorData,
        publicKeySpki,
        publicKeyAlgorithm,
      },
    };
  } catch (err) {
    const name = err instanceof Error ? err.name : '';
    if (name === 'NotAllowedError' || name === 'AbortError') {
      return { ok: false, error: 'WEBAUTHN_CANCELLED' };
    }
    return { ok: false, error: 'WEBAUTHN_FAILED' };
  }
}

export interface BrowserPasskeyAssertOptions {
  challenge: string;
  rpId: string;
  allowCredentialIds?: string[];
}

export async function getBrowserPasskeyAssertion(
  options: BrowserPasskeyAssertOptions
): Promise<
  | { ok: true; assertion: WebAuthnAssertionPayload }
  | { ok: false; error: 'WEBAUTHN_NOT_SUPPORTED' | 'WEBAUTHN_CANCELLED' | 'WEBAUTHN_FAILED' }
> {
  if (!isBrowserWebAuthnSupported()) {
    return { ok: false, error: 'WEBAUTHN_NOT_SUPPORTED' };
  }

  try {
    const publicKey: PublicKeyCredentialRequestOptions = {
      challenge: toArrayBuffer(base64UrlDecode(options.challenge)),
      rpId: options.rpId,
      userVerification: 'preferred',
      timeout: 60_000,
      ...(options.allowCredentialIds && options.allowCredentialIds.length > 0
        ? {
            allowCredentials: options.allowCredentialIds.map((id) => ({
              type: 'public-key' as const,
              id: toArrayBuffer(base64UrlDecode(id)),
            })),
          }
        : {}),
    };

    const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
    if (!cred) return { ok: false, error: 'WEBAUTHN_CANCELLED' };

    const resp = cred.response as AuthenticatorAssertionResponse;
    return {
      ok: true,
      assertion: {
        credentialId: base64UrlEncode(new Uint8Array(cred.rawId)),
        clientDataJSON: base64UrlEncode(new Uint8Array(resp.clientDataJSON)),
        authenticatorData: base64UrlEncode(new Uint8Array(resp.authenticatorData)),
        signature: base64UrlEncode(new Uint8Array(resp.signature)),
        userHandle: resp.userHandle ? base64UrlEncode(new Uint8Array(resp.userHandle)) : null,
      },
    };
  } catch (err) {
    const name = err instanceof Error ? err.name : '';
    if (name === 'NotAllowedError' || name === 'AbortError') {
      return { ok: false, error: 'WEBAUTHN_CANCELLED' };
    }
    return { ok: false, error: 'WEBAUTHN_FAILED' };
  }
}
