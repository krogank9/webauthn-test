// The API behind the pages. Each ceremony is two calls: one that hands the browser its options
// (and remembers the challenge in the caller's session), and one that verifies what the
// authenticator produced.

import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  SettingsService,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server'
import { decodeCredentialPublicKey, isoBase64URL } from '@simplewebauthn/server/helpers'

import { providerName } from './providers.js'
import {
  CREDENTIAL_LIFETIME,
  deleteCredential,
  deleteSession,
  findCredential,
  findSession,
  insertCredential,
  listCredentials,
  recordSignIn,
  savePending,
  takePending,
} from './store.js'

const RP_NAME = 'WebAuthn Test Bench'
const SESSION_COOKIE = 'sid'
const SESSION_COOKIE_PATTERN = new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([A-Za-z0-9_-]{20,100})(?:;|$)`)
const MAX_BODY_CHARS = 100_000
const MAX_USERNAME_CHARS = 64
// Browsers put every listed credential in the request they send to the authenticator, so cap it.
const MAX_ALLOWED_CREDENTIALS = 64

const MINUTE = 60 * 1000
const REGISTRATION_WINDOW = 5 * MINUTE
const AUTHENTICATION_WINDOW = 5 * MINUTE
// A passkey-autofill request stays open for as long as the page does, so its challenge has to
// outlive an ordinary one.
const AUTOFILL_WINDOW = 60 * MINUTE

const USER_VERIFICATION = ['discouraged', 'preferred', 'required']
const ATTESTATION = ['none', 'direct']
const ATTACHMENT = ['all', 'cross_platform', 'platform']
const DISCOVERABLE = ['discouraged', 'preferred', 'required']
const HINTS = ['security-key', 'client-device', 'hybrid']

// Names the pages use for public key algorithms, and their COSE identifiers.
const ALGORITHMS = {
  mldsa44: -48,
  mldsa65: -49,
  mldsa87: -50,
  ed25519: -8,
  es256: -7,
  rs256: -257,
}

const ALGORITHM_NAMES = {
  '-7': 'ES256',
  '-8': 'EdDSA',
  '-35': 'ES384',
  '-36': 'ES512',
  '-37': 'PS256',
  '-48': 'ML-DSA-44',
  '-49': 'ML-DSA-65',
  '-50': 'ML-DSA-87',
  '-257': 'RS256',
}
const KEY_TYPE_NAMES = { 1: 'OKP', 2: 'EC2', 3: 'RSA', 7: 'AKP' }

/** An error whose message is meant for the person using the site. */
class ApiError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

export async function handleApi(request, env, url) {
  try {
    return await route(request, env, url)
  } catch (err) {
    if (err instanceof ApiError) return json({ error: err.message }, err.status)
    console.error('Unhandled error', err)
    return json({ error: 'Something went wrong on the server.' }, 500)
  }
}

async function route(request, env, url) {
  const path = url.pathname.slice('/api'.length)
  const method = request.method

  if (method === 'POST') {
    // A page on another site must not be able to make a visitor's browser call these.
    const origin = request.headers.get('origin')
    if (origin && origin !== url.origin) throw new ApiError(403, 'Cross-site requests are not allowed.')

    if (path === '/registration/options') return registrationOptions(request, env, url)
    if (path === '/registration/verification') return registrationVerification(request, env, url)
    if (path === '/authentication/options') return authenticationOptions(request, env, url)
    if (path === '/authentication/verification') return authenticationVerification(request, env, url)
    if (path === '/logout') return logout(request, env, url)
    const deletion = path.match(/^\/credential\/([A-Za-z0-9_-]{1,2048})\/delete$/)
    if (deletion) return credentialDelete(request, env, url, deletion[1])
  }
  if (method === 'GET') {
    if (path === '/profile') return profile(request, env, url)
    if (path === '/info') return info(url)
  }
  throw new ApiError(404, 'No such endpoint.')
}

// ---------------------------------------------------------------------------------------------
// Registration

async function registrationOptions(request, env, url) {
  const body = await readJson(request)
  const username = readUsername(body.username, { required: true })
  const userVerification = readChoice(body.user_verification, USER_VERIFICATION, 'user_verification')
  const attestation = readChoice(body.attestation, ATTESTATION, 'attestation')
  const attachment = readChoice(body.attachment, ATTACHMENT, 'attachment')
  const discoverable = readChoice(body.discoverable_credential, DISCOVERABLE, 'discoverable_credential')
  const algorithms = readChoices(body.algorithms, Object.keys(ALGORITHMS), 'algorithms')
  // Offering an algorithm this runtime cannot verify would only fail later, at verification.
  if (algorithms.some((name) => name.startsWith('mldsa')) && !SettingsService.runtimeSupportsPQC()) {
    throw new ApiError(400, 'This server cannot verify ML-DSA signatures, so those algorithms are not available.')
  }
  const hints = readChoices(body.hints, HINTS, 'hints')

  const now = Date.now()
  const rpId = url.hostname
  const session = await openSession(request, env.DB, url, now)
  const existing = await listCredentials(env.DB, rpId, username, now)

  const authenticatorSelection = { userVerification, residentKey: discoverable }
  if (attachment !== 'all') {
    authenticatorSelection.authenticatorAttachment = attachment === 'platform' ? 'platform' : 'cross-platform'
  }
  const algorithmIds = algorithms.map((name) => ALGORITHMS[name])

  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: rpId,
    userName: username,
    userDisplayName: username,
    // The same username always gets the same user handle, so registering it again on one
    // authenticator replaces the earlier passkey instead of piling up duplicates.
    userID: await sha256(`${rpId}\n${username}`),
    attestationType: attestation,
    authenticatorSelection,
    // An empty list is passed through as it is: it is a legitimate thing to want to test.
    supportedAlgorithmIDs: algorithmIds,
    excludeCredentials: existing.map(asDescriptor),
  })
  options.hints = hints

  await savePending(
    env.DB,
    session.key,
    'registration',
    { challenge: options.challenge, username, userVerification, algorithmIds, discoverable },
    now + REGISTRATION_WINDOW,
    now
  )
  return json(options, 200, session.headers)
}

async function registrationVerification(request, env, url) {
  const body = await readJson(request)
  const username = readUsername(body.username, { required: true })
  const response = readWebAuthnResponse(body.response)

  const now = Date.now()
  const rpId = url.hostname
  const session = currentSession(request)
  const pending = session && (await takePending(env.DB, await session.key, 'registration', now))
  if (!pending || pending.username !== username) {
    throw new ApiError(400, 'No registration is in progress for that username. Please start again.')
  }

  const verification = await verified(() =>
    verifyRegistrationResponse({
      response,
      expectedChallenge: pending.challenge,
      expectedOrigin: url.origin,
      expectedRPID: rpId,
      requireUserVerification: pending.userVerification === 'required',
      // With no algorithms requested the browser picks its own defaults, so accept the library's.
      supportedAlgorithmIDs: pending.algorithmIds.length > 0 ? pending.algorithmIds : undefined,
    })
  )
  const info = verification.registrationInfo
  const publicKey = decodeCredentialPublicKey(info.credential.publicKey)

  // Was a discoverable credential (a passkey) made? The browser's credProps answer is the best
  // signal. Failing that, it must have been if one was required.
  let discoverable = null
  const reported = response.clientExtensionResults?.credProps?.rk
  if (typeof reported === 'boolean') discoverable = reported
  else if (pending.discoverable === 'required') discoverable = true

  const stored = await insertCredential(
    env.DB,
    {
      id: info.credential.id,
      rpId,
      username,
      publicKey: isoBase64URL.fromBuffer(info.credential.publicKey),
      keyType: Number(publicKey.get(1)),
      algorithm: Number(publicKey.get(3)),
      signCount: info.credential.counter,
      transports: readTransports(response.response.transports),
      discoverable,
      deviceType: info.credentialDeviceType,
      backedUp: info.credentialBackedUp,
      aaguid: info.aaguid,
      format: info.fmt,
    },
    now
  )
  if (!stored) throw new ApiError(400, 'That credential is already registered.')

  return json({ verified: true })
}

// ---------------------------------------------------------------------------------------------
// Authentication

async function authenticationOptions(request, env, url) {
  const body = await readJson(request)
  const username = readUsername(body.username, { required: false })
  const userVerification = readChoice(body.user_verification, USER_VERIFICATION, 'user_verification')
  const hints = readChoices(body.hints, HINTS, 'hints')
  const autofill = body.autofill === true

  const now = Date.now()
  const rpId = url.hostname

  // With a username, only that user's credentials may answer. Without one, the authenticator
  // offers whichever passkeys it holds for this site.
  let allowCredentials = []
  if (username) {
    const existing = await listCredentials(env.DB, rpId, username, now)
    if (existing.length === 0) throw new ApiError(400, 'That username has no registered credentials')
    allowCredentials = existing.slice(-MAX_ALLOWED_CREDENTIALS).map(asDescriptor)
  }

  const session = await openSession(request, env.DB, url, now)
  const options = await generateAuthenticationOptions({ rpID: rpId, userVerification, allowCredentials })
  options.hints = hints

  await savePending(
    env.DB,
    session.key,
    'authentication',
    { challenge: options.challenge, userVerification },
    now + (autofill ? AUTOFILL_WINDOW : AUTHENTICATION_WINDOW),
    now
  )
  return json(options, 200, session.headers)
}

async function authenticationVerification(request, env, url) {
  const body = await readJson(request)
  const username = readUsername(body.username, { required: false })
  const response = readWebAuthnResponse(body.response)

  const now = Date.now()
  const rpId = url.hostname
  const session = currentSession(request)
  const sessionKey = session && (await session.key)
  const pending = session && (await takePending(env.DB, sessionKey, 'authentication', now))
  if (!pending) throw new ApiError(400, 'No sign-in is in progress. Please start again.')

  const credential = await findCredential(env.DB, rpId, response.id, now)
  if (!credential) throw new ApiError(400, 'Unrecognized credential ID')
  if (username && credential.username !== username) {
    throw new ApiError(400, 'Credential does not belong to user')
  }

  const verification = await verified(() =>
    verifyAuthenticationResponse({
      response,
      expectedChallenge: pending.challenge,
      expectedOrigin: url.origin,
      expectedRPID: rpId,
      requireUserVerification: pending.userVerification === 'required',
      credential: {
        id: credential.id,
        publicKey: isoBase64URL.toBuffer(credential.public_key),
        counter: credential.sign_count,
        transports: credential.transports ? JSON.parse(credential.transports) : undefined,
      },
    })
  )

  // Signing in gets a brand new session ID, so one planted in the browser beforehand is useless.
  const newSession = createSession(url)
  await recordSignIn(
    env.DB,
    {
      credentialId: credential.id,
      signCount: verification.authenticationInfo.newCounter,
      username: credential.username,
      oldSessionKey: sessionKey,
      newSessionKey: await newSession.key,
    },
    now
  )
  return json({ verified: true }, 200, newSession.headers)
}

// ---------------------------------------------------------------------------------------------
// The signed-in page

async function profile(request, env, url) {
  const now = Date.now()
  const username = await signedInUsername(request, env.DB, now)
  const credentials = await listCredentials(env.DB, url.hostname, username, now)

  return json({
    username,
    rpId: url.hostname,
    credentialLifetimeHours: CREDENTIAL_LIFETIME / (60 * MINUTE),
    credentials: credentials.map((row) => ({
      id: row.id,
      discoverable: row.discoverable === null ? null : row.discoverable === 1,
      deviceType: row.device_type,
      backedUp: row.backed_up === 1,
      transports: row.transports ? JSON.parse(row.transports) : [],
      providerName: providerName(row.aaguid),
      aaguid: row.aaguid,
      keyType: describe(KEY_TYPE_NAMES, row.key_type),
      algorithm: describe(ALGORITHM_NAMES, row.algorithm),
      publicKey: row.public_key,
      signCount: row.sign_count,
      attestationFormat: row.format,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    })),
  })
}

async function credentialDelete(request, env, url, credentialId) {
  const username = await signedInUsername(request, env.DB, Date.now())
  const deleted = await deleteCredential(env.DB, url.hostname, username, credentialId)
  return json({ deleted })
}

async function logout(request, env, url) {
  const session = currentSession(request)
  if (session) await deleteSession(env.DB, await session.key)
  return json({ ok: true }, 200, { 'set-cookie': cookie(url, '', 'Max-Age=0') })
}

function info(url) {
  return json({
    rpId: url.hostname,
    rpName: RP_NAME,
    origin: url.origin,
    // Whether this runtime can verify the post-quantum (ML-DSA) algorithms.
    postQuantum: SettingsService.runtimeSupportsPQC(),
  })
}

// ---------------------------------------------------------------------------------------------
// Sessions. The cookie holds a random ID; the database holds only its hash.

function currentSession(request) {
  const match = SESSION_COOKIE_PATTERN.exec(request.headers.get('cookie') ?? '')
  return match ? { key: sha256Hex(match[1]) } : null
}

function createSession(url) {
  const id = isoBase64URL.fromBuffer(crypto.getRandomValues(new Uint8Array(32)))
  return { key: sha256Hex(id), headers: { 'set-cookie': cookie(url, id) } }
}

/** The caller's session if it has a live one, otherwise a new one together with the cookie that starts it. */
async function openSession(request, db, url, now) {
  const existing = currentSession(request)
  if (existing) {
    const key = await existing.key
    if (await findSession(db, key, now)) return { key, headers: {} }
  }
  const created = createSession(url)
  return { key: await created.key, headers: created.headers }
}

async function signedInUsername(request, db, now) {
  const session = currentSession(request)
  const row = session && (await findSession(db, await session.key, now))
  if (!row || !row.username) throw new ApiError(401, 'Not signed in.')
  return row.username
}

function cookie(url, value, extra) {
  const parts = [`${SESSION_COOKIE}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Lax']
  if (url.protocol === 'https:') parts.push('Secure')
  if (extra) parts.push(extra)
  return parts.join('; ')
}

// ---------------------------------------------------------------------------------------------
// Reading requests

async function readJson(request) {
  const text = await request.text()
  if (text.length > MAX_BODY_CHARS) throw new ApiError(413, 'Request is too large.')
  let body
  try {
    body = JSON.parse(text)
  } catch {
    throw new ApiError(400, 'Could not parse request: the body is not valid JSON.')
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(400, 'Could not parse request: expected a JSON object.')
  }
  return body
}

function readUsername(value, { required }) {
  if (value === undefined || value === null) value = ''
  if (typeof value !== 'string') throw new ApiError(400, 'username must be text.')
  const username = value.trim()
  if (required && username === '') throw new ApiError(400, 'A username is required.')
  if (username.length > MAX_USERNAME_CHARS) {
    throw new ApiError(400, `A username can be at most ${MAX_USERNAME_CHARS} characters.`)
  }
  return username
}

function readChoice(value, allowed, name) {
  if (!allowed.includes(value)) throw new ApiError(400, `${name} must be one of: ${allowed.join(', ')}.`)
  return value
}

/** A list of allowed values with repeats dropped. The order is kept: it is the order of preference. */
function readChoices(value, allowed, name) {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value) || value.some((item) => !allowed.includes(item))) {
    throw new ApiError(400, `${name} must be a list of: ${allowed.join(', ')}.`)
  }
  return [...new Set(value)]
}

function readWebAuthnResponse(value) {
  const ok =
    value !== null &&
    typeof value === 'object' &&
    typeof value.id === 'string' &&
    value.response !== null &&
    typeof value.response === 'object'
  if (!ok) throw new ApiError(400, 'response must be the credential returned by the browser.')
  return value
}

/** The transports the browser reported, kept only if they look like transports. */
function readTransports(value) {
  if (!Array.isArray(value)) return null
  const transports = value.filter((item) => typeof item === 'string' && /^[a-z-]{1,32}$/.test(item))
  return transports.slice(0, 10)
}

// ---------------------------------------------------------------------------------------------
// Small helpers

/** Run a verification, turning both ways it can fail into an error for the person testing. */
async function verified(verify) {
  let verification
  try {
    verification = await verify()
  } catch (err) {
    throw new ApiError(400, err instanceof Error ? err.message : String(err))
  }
  if (!verification.verified) throw new ApiError(400, 'The response could not be verified.')
  return verification
}

function asDescriptor(row) {
  return { id: row.id, transports: row.transports ? JSON.parse(row.transports) : undefined }
}

function describe(names, code) {
  return names[code] ? `${names[code]} (${code})` : `Unknown (${code})`
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))
}

async function sha256Hex(text) {
  return Array.from(await sha256(text), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...headers,
    },
  })
}
