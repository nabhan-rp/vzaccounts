import test from 'node:test';
import assert from 'node:assert/strict';
import { base64UrlEncode, generateRecoveryPhrase } from './authCore';
import {
  base64UrlDecode,
  derEcdsaToP1363,
  hashRecoveryPhraseWords,
  pickRecoveryChallengeIndices,
  verifyRecoveryPhraseWordHashes,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
} from './webauthn';

function p1363ToDer(rawSig: Uint8Array): Uint8Array {
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let slice = bytes;
    while (slice.length > 1 && slice[0] === 0x00) {
      slice = slice.subarray(1);
    }
    const needsPad = (slice[0] & 0x80) !== 0;
    const out = new Uint8Array(2 + slice.length + (needsPad ? 1 : 0));
    out[0] = 0x02;
    out[1] = slice.length + (needsPad ? 1 : 0);
    if (needsPad) {
      out[2] = 0x00;
      out.set(slice, 3);
    } else {
      out.set(slice, 2);
    }
    return out;
  };

  const r = encodeInt(rawSig.subarray(0, 32));
  const s = encodeInt(rawSig.subarray(32, 64));
  const der = new Uint8Array(2 + r.length + s.length);
  der[0] = 0x30;
  der[1] = r.length + s.length;
  der.set(r, 2);
  der.set(s, 2 + r.length);
  return der;
}

async function buildAuthenticatorData(rpId: string, flags: number, signCount: number, tail?: Uint8Array): Promise<Uint8Array> {
  const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));
  const out = new Uint8Array(37 + (tail ? tail.length : 0));
  out.set(rpHash, 0);
  out[32] = flags;
  new DataView(out.buffer).setUint32(33, signCount, false);
  if (tail) out.set(tail, 37);
  return out;
}

test('WebAuthn ES256 registration (SPKI) and assertion (ASN.1 DER) verify end-to-end', async () => {
  const rpId = 'accounts.vz.gay';
  const origin = 'https://accounts.vz.gay';
  const regChallenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const credIdBytes = crypto.getRandomValues(new Uint8Array(16));
  const credentialId = base64UrlEncode(credIdBytes);

  const keyPair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;

  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));
  const regClientData = base64UrlEncode(
    new TextEncoder().encode(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: regChallenge,
        origin,
      })
    )
  );
  const regAuthData = await buildAuthenticatorData(rpId, 0x05, 0);

  const regResult = await verifyWebAuthnRegistration({
    payload: {
      credentialId,
      clientDataJSON: regClientData,
      authenticatorData: base64UrlEncode(regAuthData),
      publicKeySpki: base64UrlEncode(spki),
      publicKeyAlgorithm: -7,
    },
    expectedChallenge: regChallenge,
    expectedOrigin: origin,
    expectedRpId: rpId,
  });

  assert.equal(regResult.ok, true);
  if (!regResult.ok) return;
  assert.equal(regResult.credentialId, credentialId);
  assert.equal(regResult.publicKeyJwk.kty, 'EC');
  assert.equal(regResult.publicKeyJwk.crv, 'P-256');

  // Now perform a real WebAuthn login assertion with ASN.1 DER signature
  const authChallenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const authClientDataBytes = new TextEncoder().encode(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: authChallenge,
      origin,
    })
  );
  const authData = await buildAuthenticatorData(rpId, 0x05, 1);
  const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', authClientDataBytes));
  const signedData = new Uint8Array(authData.length + clientDataHash.length);
  signedData.set(authData, 0);
  signedData.set(clientDataHash, authData.length);

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, signedData)
  );
  const derSig = p1363ToDer(rawSig);
  const roundTripped = derEcdsaToP1363(derSig, 32);
  assert.deepEqual(roundTripped, rawSig);

  const assertRes = await verifyWebAuthnAssertion({
    payload: {
      credentialId,
      clientDataJSON: base64UrlEncode(authClientDataBytes),
      authenticatorData: base64UrlEncode(authData),
      signature: base64UrlEncode(derSig),
    },
    expectedChallenge: authChallenge,
    expectedOrigin: origin,
    expectedRpId: rpId,
    storedPublicKeyJwk: regResult.publicKeyJwk,
    storedSignCount: 0,
  });
  assert.equal(assertRes.ok, true);
  if (assertRes.ok) {
    assert.equal(assertRes.signCount, 1);
  }

  // Tampered signature must fail
  const tamperedSig = new Uint8Array(derSig);
  tamperedSig[tamperedSig.length - 1] ^= 0xff;
  const badSigRes = await verifyWebAuthnAssertion({
    payload: {
      credentialId,
      clientDataJSON: base64UrlEncode(authClientDataBytes),
      authenticatorData: base64UrlEncode(authData),
      signature: base64UrlEncode(tamperedSig),
    },
    expectedChallenge: authChallenge,
    expectedOrigin: origin,
    expectedRpId: rpId,
    storedPublicKeyJwk: regResult.publicKeyJwk,
    storedSignCount: 0,
  });
  assert.equal(badSigRes.ok, false);

  // Replayed signCount must fail
  const replayRes = await verifyWebAuthnAssertion({
    payload: {
      credentialId,
      clientDataJSON: base64UrlEncode(authClientDataBytes),
      authenticatorData: base64UrlEncode(authData),
      signature: base64UrlEncode(derSig),
    },
    expectedChallenge: authChallenge,
    expectedOrigin: origin,
    expectedRpId: rpId,
    storedPublicKeyJwk: regResult.publicKeyJwk,
    storedSignCount: 1,
  });
  assert.equal(replayRes.ok, false);
  if (!replayRes.ok) assert.equal(replayRes.error, 'WEBAUTHN_REPLAY_DETECTED');

  // Wrong origin must fail
  const wrongOriginRes = await verifyWebAuthnAssertion({
    payload: {
      credentialId,
      clientDataJSON: base64UrlEncode(authClientDataBytes),
      authenticatorData: base64UrlEncode(authData),
      signature: base64UrlEncode(derSig),
    },
    expectedChallenge: authChallenge,
    expectedOrigin: 'https://evil.example.com',
    expectedRpId: rpId,
    storedPublicKeyJwk: regResult.publicKeyJwk,
    storedSignCount: 0,
  });
  assert.equal(wrongOriginRes.ok, false);
  if (!wrongOriginRes.ok) assert.equal(wrongOriginRes.error, 'WEBAUTHN_ORIGIN_MISMATCH');
});

test('recovery phrase challenge indices and per-word hash verification enforce exact match', async () => {
  const words = generateRecoveryPhrase();
  assert.equal(words.length, 12);

  const indices = pickRecoveryChallengeIndices(3);
  assert.equal(indices.length, 3);
  assert.equal(new Set(indices).size, 3);
  assert.ok(indices[0] < indices[1] && indices[1] < indices[2]);

  const hashes = await hashRecoveryPhraseWords(words);
  assert.equal(hashes.length, 12);

  // Exact answers pass (case-insensitive & trimmed)
  const valid = await verifyRecoveryPhraseWordHashes(
    hashes,
    indices.map((idx) => ({ index: idx, word: `  ${words[idx].toUpperCase()}  ` })),
    indices
  );
  assert.equal(valid, true);

  // Missing one required index fails
  const missingOne = await verifyRecoveryPhraseWordHashes(
    hashes,
    indices.slice(0, 2).map((idx) => ({ index: idx, word: words[idx] })),
    indices
  );
  assert.equal(missingOne, false);

  // Swapping two words fails because hashes are position-bound
  const swapped = await verifyRecoveryPhraseWordHashes(
    hashes,
    [
      { index: indices[0], word: words[indices[1]] },
      { index: indices[1], word: words[indices[0]] },
      { index: indices[2], word: words[indices[2]] },
    ],
    indices
  );
  assert.equal(swapped, false);
});

test('base64UrlDecode round-trips binary buffers cleanly', () => {
  const sample = new Uint8Array([0, 1, 2, 253, 254, 255, 62, 63]);
  const encoded = base64UrlEncode(sample);
  assert.deepEqual(base64UrlDecode(encoded), sample);
});
