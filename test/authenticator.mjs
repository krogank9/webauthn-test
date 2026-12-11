// A software authenticator, for exercising the API without a browser or a device. It builds the
// same structures a real authenticator and browser would send, and can be told to get specific
// things wrong.

import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'

export const FLAG = { userPresent: 0x01, userVerified: 0x04, backupEligible: 0x08, backedUp: 0x10, attested: 0x40 }

const base64url = (bytes) => Buffer.from(bytes).toString('base64url')
const sha256 = (data) => createHash('sha256').update(data).digest()

// How to make and use a key for each algorithm the site offers.
const KEYS = {
  es256: {
    generate: () => generateKeyPairSync('ec', { namedCurve: 'P-256' }),
    cose: (jwk) => new Map([[1, 2], [3, -7], [-1, 1], [-2, fromJwk(jwk.x)], [-3, fromJwk(jwk.y)]]),
    sign: (key, data) => sign('sha256', data, { key, dsaEncoding: 'der' }),
  },
  ed25519: {
    generate: () => generateKeyPairSync('ed25519'),
    cose: (jwk) => new Map([[1, 1], [3, -8], [-1, 6], [-2, fromJwk(jwk.x)]]),
    sign: (key, data) => sign(null, data, key),
  },
  rs256: {
    generate: () => generateKeyPairSync('rsa', { modulusLength: 2048 }),
    cose: (jwk) => new Map([[1, 3], [3, -257], [-1, fromJwk(jwk.n)], [-2, fromJwk(jwk.e)]]),
    sign: (key, data) => sign('sha256', data, key),
  },
  mldsa44: {
    generate: () => generateKeyPairSync('ml-dsa-44'),
    cose: (jwk) => new Map([[1, 7], [3, -48], [-1, fromJwk(jwk.pub)]]),
    sign: (key, data) => sign(null, data, key),
  },
}

const fromJwk = (text) => Buffer.from(text, 'base64url')

/** Whether this version of Node can make keys for the algorithm. */
export function canUse(algorithm) {
  try {
    KEYS[algorithm].generate()
    return true
  } catch {
    return false
  }
}

/**
 * Answer registration options the way an authenticator would.
 *
 * `origin` is where the "browser" says the page is. The remaining settings default to a
 * well-behaved platform passkey; override them to misbehave.
 */
export function createCredential(options, origin, settings = {}) {
  const {
    algorithm = 'es256',
    userVerified = true,
    synced = true,
    format = 'none',
    aaguid = 'd548826e-79b4-db40-a3d8-11116f7e8349',
    credentialId = randomBytes(32),
    rpId = options.rp.id,
    challenge = options.challenge,
    signCount = 0,
    discoverable = true,
    attestationCertificate,
  } = settings

  const kind = KEYS[algorithm]
  const { publicKey, privateKey } = kind.generate()
  const coseKey = kind.cose(publicKey.export({ format: 'jwk' }))

  let flags = FLAG.userPresent | FLAG.attested
  if (userVerified) flags |= FLAG.userVerified
  if (synced) flags |= FLAG.backupEligible | FLAG.backedUp

  const clientDataJSON = Buffer.from(
    JSON.stringify({ type: 'webauthn.create', challenge, origin, crossOrigin: false })
  )
  const authData = authenticatorData({
    rpId,
    flags,
    signCount,
    attested: { aaguid: Buffer.from(aaguid.replaceAll('-', ''), 'hex'), credentialId, coseKey },
  })

  let statement = new Map()
  if (format === 'packed') {
    const signedOver = Buffer.concat([authData, sha256(clientDataJSON)])
    if (attestationCertificate) {
      // Full attestation: signed by the authenticator's attestation key, with its certificate.
      statement = new Map([
        ['alg', -7],
        ['sig', sign('sha256', signedOver, { key: attestationCertificate.privateKey, dsaEncoding: 'der' })],
        ['x5c', [attestationCertificate.der]],
      ])
    } else {
      // Self attestation: signed by the new credential's own key.
      statement = new Map([
        ['alg', coseKey.get(3)],
        ['sig', kind.sign(privateKey, signedOver)],
      ])
    }
  }
  const attestationObject = cbor(new Map([['fmt', format], ['attStmt', statement], ['authData', authData]]))

  const id = base64url(credentialId)
  return {
    credential: { id, algorithm, privateKey, signCount, synced, userHandle: options.user.id, rpId: options.rp.id },
    response: {
      id,
      rawId: id,
      type: 'public-key',
      response: {
        clientDataJSON: base64url(clientDataJSON),
        attestationObject: base64url(attestationObject),
        transports: ['internal', 'hybrid'],
      },
      clientExtensionResults: { credProps: { rk: discoverable } },
      authenticatorAttachment: 'platform',
    },
  }
}

/** Answer authentication options with a credential made by createCredential(). */
export function getAssertion(options, origin, credential, settings = {}) {
  const {
    userVerified = true,
    rpId = credential.rpId,
    challenge = options.challenge,
    signCount = credential.signCount + 1,
    corruptSignature = false,
  } = settings

  let flags = FLAG.userPresent
  if (userVerified) flags |= FLAG.userVerified
  if (credential.synced) flags |= FLAG.backupEligible | FLAG.backedUp

  const clientDataJSON = Buffer.from(
    JSON.stringify({ type: 'webauthn.get', challenge, origin, crossOrigin: false })
  )
  const authData = authenticatorData({ rpId, flags, signCount })
  const signature = KEYS[credential.algorithm].sign(
    credential.privateKey,
    Buffer.concat([authData, sha256(clientDataJSON)])
  )
  if (corruptSignature) signature[signature.length - 1] ^= 0xff
  // Remember the highest counter used, so a deliberately low one does not stick.
  credential.signCount = Math.max(credential.signCount, signCount)

  return {
    id: credential.id,
    rawId: credential.id,
    type: 'public-key',
    response: {
      clientDataJSON: base64url(clientDataJSON),
      authenticatorData: base64url(authData),
      signature: base64url(signature),
      userHandle: credential.userHandle,
    },
    clientExtensionResults: {},
    authenticatorAttachment: 'platform',
  }
}

function authenticatorData({ rpId, flags, signCount, attested }) {
  const counter = Buffer.alloc(4)
  counter.writeUInt32BE(signCount)
  const parts = [sha256(rpId), Buffer.from([flags]), counter]
  if (attested) {
    const idLength = Buffer.alloc(2)
    idLength.writeUInt16BE(attested.credentialId.length)
    parts.push(attested.aaguid, idLength, attested.credentialId, cbor(attested.coseKey))
  }
  return Buffer.concat(parts)
}

/** Just enough CBOR to write attestation objects and COSE keys. */
function cbor(value) {
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value)
  if (value instanceof Uint8Array) return Buffer.concat([head(2, value.length), value])
  if (typeof value === 'string') {
    const text = Buffer.from(value, 'utf8')
    return Buffer.concat([head(3, text.length), text])
  }
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map(cbor)])
  if (value instanceof Map) {
    return Buffer.concat([head(5, value.size), ...[...value].flatMap(([key, item]) => [cbor(key), cbor(item)])])
  }
  throw new Error(`Cannot encode ${typeof value} as CBOR`)
}

function head(majorType, number) {
  const type = majorType << 5
  if (number < 24) return Buffer.from([type | number])
  if (number < 0x100) return Buffer.from([type | 24, number])
  if (number < 0x10000) return Buffer.from([type | 25, number >> 8, number & 0xff])
  const bytes = Buffer.alloc(5)
  bytes[0] = type | 26
  bytes.writeUInt32BE(number, 1)
  return bytes
}
