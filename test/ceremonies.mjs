// Runs registration and sign-in against a running copy of the site, with a software
// authenticator, and checks that the things that must be refused are refused.
//
//   node test/ceremonies.mjs                      against http://localhost:8788 ("npm run dev")
//   node test/ceremonies.mjs https://example.com  against a deployed copy
//
// It registers throwaway usernames and deletes what it registered before it finishes.

import { randomBytes } from 'node:crypto'

import { canUse, createCredential, getAssertion } from './authenticator.mjs'
import { makeAttestationCertificate } from './certificate.mjs'

const base = new URL(process.argv[2] ?? 'http://localhost:8788')
const origin = base.origin
const run = randomBytes(4).toString('hex')

const REGISTRATION_DEFAULTS = {
  user_verification: 'preferred',
  attestation: 'none',
  attachment: 'all',
  discoverable_credential: 'preferred',
  algorithms: ['ed25519', 'es256', 'rs256'],
  hints: [],
}
const AUTHENTICATION_DEFAULTS = { user_verification: 'preferred', hints: [] }

let passed = 0
const failures = []

function check(name, condition, detail) {
  if (condition) {
    passed += 1
    return
  }
  failures.push(name)
  console.log(`FAIL  ${name}${detail === undefined ? '' : `\n      ${JSON.stringify(detail)}`}`)
}

/** One browser: it remembers the session cookie between requests. */
class Browser {
  cookie = null

  async request(method, path, body, headers = {}) {
    const response = await fetch(new URL(path, base), {
      method,
      headers: {
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        ...(method === 'POST' ? { origin } : {}),
        ...(this.cookie ? { cookie: this.cookie } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    })
    for (const setCookie of response.headers.getSetCookie()) {
      const [pair] = setCookie.split(';')
      this.cookie = pair.endsWith('=') ? null : pair
    }
    let data = null
    try {
      data = await response.json()
    } catch {
      // Not JSON; the status is all the caller gets.
    }
    return { status: response.status, data }
  }

  post(path, body, headers) {
    return this.request('POST', path, body ?? {}, headers)
  }

  get(path) {
    return this.request('GET', path)
  }

  /** Register a credential. `settings` go to the server, `authenticator` to the fake authenticator. */
  async register(username, settings = {}, authenticator = {}) {
    const options = await this.post('/api/registration/options', { username, ...REGISTRATION_DEFAULTS, ...settings })
    if (options.status !== 200) return { options, result: options }
    const { credential, response } = createCredential(options.data, authenticator.origin ?? origin, authenticator)
    const result = await this.post('/api/registration/verification', {
      username: authenticator.verifyAs ?? username,
      response,
    })
    return { options, result, credential, response }
  }

  /** Sign in with a credential. Pass `username: undefined` for a usernameless sign-in. */
  async authenticate(credential, { username, settings = {}, authenticator = {} } = {}) {
    const options = await this.post('/api/authentication/options', { username, ...AUTHENTICATION_DEFAULTS, ...settings })
    if (options.status !== 200) return { options, result: options }
    const response = getAssertion(options.data, authenticator.origin ?? origin, credential, authenticator)
    const result = await this.post('/api/authentication/verification', {
      username: 'verifyAs' in authenticator ? authenticator.verifyAs : username,
      response,
    })
    return { options, result, response }
  }
}

const refused = (outcome, text) =>
  outcome.result.status === 400 &&
  typeof outcome.result.data?.error === 'string' &&
  (text === undefined || outcome.result.data.error.toLowerCase().includes(text.toLowerCase()))

const info = (await new Browser().get('/api/info')).data
console.log(`Testing ${origin} (RP ID ${info?.rpId}, post-quantum ${info?.postQuantum ? 'yes' : 'no'})`)
check('info reports the RP ID of the hostname', info?.rpId === base.hostname, info)

// Everything registered here is listed so it can be deleted at the end: [username, credential].
const registered = []

// --- Each algorithm: register, sign in, and see it on the profile ------------------------------

const algorithms = [
  ['es256', 'ES256 (-7)', 'EC2 (2)'],
  ['ed25519', 'EdDSA (-8)', 'OKP (1)'],
  ['rs256', 'RS256 (-257)', 'RSA (3)'],
]
if (info?.postQuantum && canUse('mldsa44')) algorithms.push(['mldsa44', 'ML-DSA-44 (-48)', 'AKP (7)'])
else console.log('Skipping ML-DSA: the server or this version of Node cannot use it.')

for (const [algorithm, algorithmLabel, keyTypeLabel] of algorithms) {
  const browser = new Browser()
  const username = `${algorithm}-${run}`
  const allAlgorithms = [...(info?.postQuantum ? ['mldsa44'] : []), 'ed25519', 'es256', 'rs256']

  const registration = await browser.register(username, { algorithms: allAlgorithms }, { algorithm })
  check(`${algorithm}: registers`, registration.result.status === 200 && registration.result.data.verified === true, registration.result)
  if (registration.result.status !== 200) continue
  registered.push([username, registration.credential])

  const before = browser.cookie
  const signIn = await browser.authenticate(registration.credential, { username })
  check(`${algorithm}: signs in`, signIn.result.status === 200 && signIn.result.data.verified === true, signIn.result)
  check(`${algorithm}: signing in replaces the session cookie`, browser.cookie !== null && browser.cookie !== before)
  check(
    `${algorithm}: sign-in options list the credential`,
    signIn.options.data.allowCredentials?.length === 1 && signIn.options.data.allowCredentials[0].id === registration.credential.id,
    signIn.options.data
  )

  const profile = await browser.get('/api/profile')
  const shown = profile.data?.credentials?.[0]
  check(`${algorithm}: profile shows the user`, profile.status === 200 && profile.data.username === username, profile)
  check(
    `${algorithm}: profile describes the credential`,
    shown?.id === registration.credential.id &&
      shown.algorithm === algorithmLabel &&
      shown.keyType === keyTypeLabel &&
      shown.signCount === 1 &&
      shown.discoverable === true &&
      shown.deviceType === 'multiDevice' &&
      shown.backedUp === true &&
      shown.providerName === 'Bitwarden' &&
      shown.attestationFormat === 'none' &&
      JSON.stringify(shown.transports) === '["internal","hybrid"]',
    shown
  )
}

// --- The options reflect the settings ----------------------------------------------------------

{
  const browser = new Browser()
  const username = `options-${run}`
  const first = await browser.register(username)
  registered.push([username, first.credential])

  const options = await browser.post('/api/registration/options', {
    username,
    user_verification: 'required',
    attestation: 'direct',
    attachment: 'cross_platform',
    discoverable_credential: 'required',
    algorithms: ['rs256', 'es256'],
    hints: ['hybrid', 'security-key'],
  })
  const data = options.data
  check('registration options: relying party', data.rp?.id === base.hostname && typeof data.rp?.name === 'string', data.rp)
  check('registration options: user', data.user?.name === username && data.user?.id === first.options.data.user.id, data.user)
  check('registration options: attestation', data.attestation === 'direct', data.attestation)
  check(
    'registration options: authenticator selection',
    data.authenticatorSelection?.userVerification === 'required' &&
      data.authenticatorSelection.residentKey === 'required' &&
      data.authenticatorSelection.requireResidentKey === true &&
      data.authenticatorSelection.authenticatorAttachment === 'cross-platform',
    data.authenticatorSelection
  )
  check(
    'registration options: algorithms in the order asked',
    JSON.stringify(data.pubKeyCredParams?.map((param) => param.alg)) === '[-257,-7]',
    data.pubKeyCredParams
  )
  check('registration options: hints in the order asked', JSON.stringify(data.hints) === '["hybrid","security-key"]', data.hints)
  check('registration options: asks for credProps', data.extensions?.credProps === true, data.extensions)
  check(
    'registration options: excludes the credential already registered',
    data.excludeCredentials?.length === 1 && data.excludeCredentials[0].id === first.credential.id,
    data.excludeCredentials
  )

  const noAttachment = await browser.post('/api/registration/options', { username, ...REGISTRATION_DEFAULTS, algorithms: [] })
  check(
    'registration options: no attachment when all are allowed',
    !('authenticatorAttachment' in (noAttachment.data.authenticatorSelection ?? {})),
    noAttachment.data.authenticatorSelection
  )
  check('registration options: an empty algorithm list stays empty', noAttachment.data.pubKeyCredParams?.length === 0, noAttachment.data.pubKeyCredParams)

  const authentication = await browser.post('/api/authentication/options', {
    username,
    user_verification: 'discouraged',
    hints: ['client-device'],
  })
  check(
    'authentication options: settings',
    authentication.data.rpId === base.hostname &&
      authentication.data.userVerification === 'discouraged' &&
      JSON.stringify(authentication.data.hints) === '["client-device"]',
    authentication.data
  )

  const usernameless = await browser.post('/api/authentication/options', { ...AUTHENTICATION_DEFAULTS, autofill: true })
  check(
    'authentication options: no credential list without a username',
    usernameless.status === 200 && (usernameless.data.allowCredentials ?? []).length === 0,
    usernameless.data
  )
}

// --- Other ways in ------------------------------------------------------------------------------

{
  const browser = new Browser()
  const username = `usernameless-${run}`
  const registration = await browser.register(username)
  registered.push([username, registration.credential])

  const signIn = await new Browser().authenticate(registration.credential, { username: undefined })
  check('usernameless sign-in works', signIn.result.status === 200 && signIn.result.data.verified === true, signIn.result)

  // An empty algorithm list makes the browser fall back to its own defaults.
  const defaults = await browser.register(`defaults-${run}`, { algorithms: [] }, { algorithm: 'es256' })
  check('registers when no algorithms were listed', defaults.result.status === 200, defaults.result)
  if (defaults.credential && defaults.result.status === 200) registered.push([`defaults-${run}`, defaults.credential])

  const selfAttested = await browser.register(`packed-${run}`, { attestation: 'direct' }, { format: 'packed' })
  check('registers with packed self attestation', selfAttested.result.status === 200, selfAttested.result)
  if (selfAttested.result.status === 200) {
    registered.push([`packed-${run}`, selfAttested.credential])
    const reader = new Browser()
    await reader.authenticate(selfAttested.credential, { username: `packed-${run}` })
    const profile = await reader.get('/api/profile')
    check('profile shows the attestation format', profile.data?.credentials?.[0]?.attestationFormat === 'packed', profile.data)
  }

  const attestationCertificate = await makeAttestationCertificate()
  const fullyAttested = await browser.register(`attested-${run}`, { attestation: 'direct' }, { format: 'packed', attestationCertificate })
  check('registers with packed full attestation (a certificate)', fullyAttested.result.status === 200, fullyAttested.result)
  if (fullyAttested.result.status === 200) registered.push([`attested-${run}`, fullyAttested.credential])

  const forged = await browser.register(`forged-${run}`, { attestation: 'direct' }, {
    format: 'packed',
    attestationCertificate: { der: attestationCertificate.der, privateKey: (await makeAttestationCertificate()).privateKey },
  })
  check('refuses an attestation not signed by its certificate', refused(forged), forged.result)

  const deviceBound = await browser.register(`bound-${run}`, { discoverable_credential: 'discouraged' }, {
    synced: false,
    discoverable: false,
    aaguid: '00000000-0000-0000-0000-000000000000',
  })
  check('registers a device-bound, non-discoverable credential', deviceBound.result.status === 200, deviceBound.result)
  if (deviceBound.result.status === 200) {
    registered.push([`bound-${run}`, deviceBound.credential])
    const reader = new Browser()
    await reader.authenticate(deviceBound.credential, { username: `bound-${run}` })
    const shown = (await reader.get('/api/profile')).data?.credentials?.[0]
    check(
      'profile describes the device-bound credential',
      shown?.deviceType === 'singleDevice' && shown.backedUp === false && shown.discoverable === false && shown.providerName === null,
      shown
    )
  }
}

// --- Registrations that must be refused --------------------------------------------------------

{
  const browser = new Browser()
  const username = `refused-${run}`

  check('refuses a registration from another origin', refused(await browser.register(username, {}, { origin: 'https://evil.example' }), 'origin'))
  check('refuses a registration for another RP ID', refused(await browser.register(username, {}, { rpId: 'evil.example' })))
  check('refuses a registration answering another challenge', refused(await browser.register(username, {}, { challenge: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }), 'challenge'))
  check(
    'refuses a registration without user verification when it is required',
    refused(await browser.register(username, { user_verification: 'required' }, { userVerified: false }), 'verif')
  )
  check(
    'refuses a key in an algorithm that was not offered',
    refused(await browser.register(username, { algorithms: ['es256'] }, { algorithm: 'rs256' }), 'alg')
  )
  check(
    'refuses a registration finished under a different username',
    refused(await browser.register(username, {}, { verifyAs: `someone-else-${run}` }), 'no registration is in progress')
  )

  const good = await browser.register(username)
  check('registers after the refusals', good.result.status === 200, good.result)
  registered.push([username, good.credential])

  const replay = await browser.post('/api/registration/verification', { username, response: good.response })
  check('refuses a replayed registration', replay.status === 400 && replay.data.error.includes('No registration is in progress'), replay)

  const duplicate = await browser.register(username, {}, { credentialId: Buffer.from(good.credential.id, 'base64url') })
  check('refuses a credential ID that is already registered', refused(duplicate, 'already registered'))

  const noSession = await new Browser().post('/api/registration/verification', { username, response: good.response })
  check('refuses a registration with no session', noSession.status === 400, noSession)
}

// --- Sign-ins that must be refused --------------------------------------------------------------

{
  const browser = new Browser()
  const username = `signin-${run}`
  const other = `other-${run}`
  const { credential } = await browser.register(username)
  const { credential: otherCredential } = await browser.register(other)
  registered.push([username, credential], [other, otherCredential])

  const unknownUser = await browser.post('/api/authentication/options', { username: `nobody-${run}`, ...AUTHENTICATION_DEFAULTS })
  check('refuses sign-in options for a username with no credentials', unknownUser.status === 400 && unknownUser.data.error === 'That username has no registered credentials', unknownUser)

  check('refuses a sign-in from another origin', refused(await browser.authenticate(credential, { username, authenticator: { origin: 'https://evil.example' } }), 'origin'))
  check('refuses a sign-in for another RP ID', refused(await browser.authenticate(credential, { username, authenticator: { rpId: 'evil.example' } })))
  check('refuses a sign-in with a bad signature', refused(await browser.authenticate(credential, { username, authenticator: { corruptSignature: true } })))
  check('refuses a sign-in answering another challenge', refused(await browser.authenticate(credential, { username, authenticator: { challenge: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' } }), 'challenge'))
  check(
    'refuses a sign-in without user verification when it is required',
    refused(await browser.authenticate(credential, { username, settings: { user_verification: 'required' }, authenticator: { userVerified: false } }), 'verif')
  )
  check(
    "refuses another user's credential",
    refused(await browser.authenticate(otherCredential, { username, authenticator: { verifyAs: username } }), 'does not belong')
  )
  const stranger = { ...credential, id: randomBytes(32).toString('base64url') }
  check('refuses an unknown credential', refused(await browser.authenticate(stranger, { username: undefined }), 'Unrecognized credential ID'))

  const profileBefore = await browser.get('/api/profile')
  check('none of those refusals signed anyone in', profileBefore.status === 401, profileBefore)

  const good = await browser.authenticate(credential, { username, authenticator: { signCount: 10 } })
  check('signs in after the refusals', good.result.status === 200, good.result)

  const replay = await browser.post('/api/authentication/verification', { username, response: good.response })
  check('refuses a replayed sign-in', replay.status === 400 && replay.data.error.includes('No sign-in is in progress'), replay)

  check(
    'refuses a signature counter that went backwards',
    refused(await browser.authenticate(credential, { username, authenticator: { signCount: 5 } }), 'counter')
  )
  const stored = (await browser.get('/api/profile')).data?.credentials?.[0]?.signCount
  check('the stored counter did not go backwards', stored === 10, stored)
}

// --- Who may do what ----------------------------------------------------------------------------

{
  const alice = new Browser()
  const mallory = new Browser()
  const aliceName = `alice-${run}`
  const malloryName = `mallory-${run}`
  const { credential: aliceCredential } = await alice.register(aliceName)
  const { credential: malloryCredential } = await mallory.register(malloryName)
  registered.push([aliceName, aliceCredential], [malloryName, malloryCredential])

  const anonymous = await new Browser().get('/api/profile')
  check('profile needs a sign-in', anonymous.status === 401, anonymous)
  const anonymousDelete = await new Browser().post(`/api/credential/${aliceCredential.id}/delete`)
  check('deleting needs a sign-in', anonymousDelete.status === 401, anonymousDelete)

  await alice.authenticate(aliceCredential, { username: aliceName })
  await mallory.authenticate(malloryCredential, { username: malloryName })

  const theft = await mallory.post(`/api/credential/${aliceCredential.id}/delete`)
  check("cannot delete someone else's credential", theft.status === 200 && theft.data.deleted === false, theft)
  const still = await alice.get('/api/profile')
  check("the other user's credential is still there", still.data?.credentials?.length === 1, still.data)
  check("a profile shows only its own user's credentials", still.data?.credentials?.every((item) => item.id === aliceCredential.id), still.data)

  const crossSite = await alice.post('/api/logout', {}, { origin: 'https://evil.example' })
  check('refuses a request sent from another site', crossSite.status === 403, crossSite)
  check('...and it had no effect', (await alice.get('/api/profile')).status === 200)

  const own = await alice.post(`/api/credential/${aliceCredential.id}/delete`)
  check('can delete your own credential', own.data?.deleted === true, own)
  check('it is gone from the profile', (await alice.get('/api/profile')).data?.credentials?.length === 0)
  registered.splice(registered.findIndex(([name]) => name === aliceName), 1)

  const signedOut = await alice.post('/api/logout')
  check('signs out', signedOut.status === 200 && alice.cookie === null, signedOut)
  check('profile is closed after signing out', (await alice.get('/api/profile')).status === 401)
}

// --- Bad requests -------------------------------------------------------------------------------

{
  const browser = new Browser()
  const notJson = await browser.post('/api/registration/options', '{not json')
  check('refuses a body that is not JSON', notJson.status === 400, notJson)
  const badChoice = await browser.post('/api/registration/options', { username: 'x', ...REGISTRATION_DEFAULTS, attestation: 'enterprise' })
  check('refuses an unknown setting', badChoice.status === 400 && badChoice.data.error.includes('attestation'), badChoice)
  const badAlgorithm = await browser.post('/api/registration/options', { username: 'x', ...REGISTRATION_DEFAULTS, algorithms: ['md5'] })
  check('refuses an unknown algorithm', badAlgorithm.status === 400, badAlgorithm)
  if (!info?.postQuantum) {
    const noMlDsa = await browser.post('/api/registration/options', { username: 'x', ...REGISTRATION_DEFAULTS, algorithms: ['mldsa44', 'es256'] })
    check('ML-DSA is refused when the server cannot verify it', noMlDsa.status === 400 && /ML-DSA/.test(noMlDsa.data?.error ?? ''), noMlDsa)
  }
  const noUsername = await browser.post('/api/registration/options', { ...REGISTRATION_DEFAULTS, username: '   ' })
  check('refuses registration without a username', noUsername.status === 400, noUsername)
  const longUsername = await browser.post('/api/registration/options', { ...REGISTRATION_DEFAULTS, username: 'x'.repeat(65) })
  check('refuses a username over 64 characters', longUsername.status === 400, longUsername)
  const maxUsername = await browser.post('/api/registration/options', { ...REGISTRATION_DEFAULTS, username: 'ü'.repeat(64) })
  check('accepts a 64-character username', maxUsername.status === 200 && Buffer.from(maxUsername.data.user.id, 'base64url').length <= 64, maxUsername)
  const huge = await browser.post('/api/registration/verification', { username: 'x', response: { id: 'x', response: {}, padding: 'x'.repeat(200_000) } })
  check('refuses an oversized request', huge.status === 413, huge)
  const wrongMethod = await browser.get('/api/registration/options')
  check('refuses GET where POST is expected', wrongMethod.status === 404, wrongMethod)
  const unknown = await browser.get('/api/nope')
  check('unknown endpoints are 404', unknown.status === 404, unknown)
}

// --- Clean up -----------------------------------------------------------------------------------

let leftBehind = 0
for (const [username, credential] of registered) {
  const browser = new Browser()
  const signIn = await browser.authenticate(credential, { username })
  const removed = signIn.result.status === 200 && (await browser.post(`/api/credential/${credential.id}/delete`)).data?.deleted === true
  if (!removed) leftBehind += 1
  await browser.post('/api/logout')
}
check('cleaned up everything it registered', leftBehind === 0, { leftBehind })

console.log(`\n${passed} passed, ${failures.length} failed`)
process.exit(failures.length === 0 ? 0 : 1)
