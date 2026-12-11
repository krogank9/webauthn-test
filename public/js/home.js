// The home page: the Register and Authenticate buttons, the advanced settings, and passkey
// autofill. Every request and response is also written to the browser console.

import { demos, libraries } from './links.js'
import { orderedList } from './ordered-list.js'

const { browserSupportsWebAuthn, browserSupportsWebAuthnAutofill, startAuthentication, startRegistration } =
  window.SimpleWebAuthnBrowser

const THREE_LEVELS = [
  ['discouraged', 'Discouraged'],
  ['preferred', 'Preferred'],
  ['required', 'Required'],
]

// Every value each setting can take, as [value sent to the server, label shown].
const CHOICES = {
  userVerification: THREE_LEVELS,
  discoverableCredential: THREE_LEVELS,
  attestation: [
    ['none', 'None'],
    ['direct', 'Direct'],
  ],
  attachment: [
    ['all', 'All Supported'],
    ['cross_platform', 'Cross-Platform'],
    ['platform', 'Platform'],
  ],
  pubKeyAlgs: [
    ['ed25519', 'Ed25519'],
    ['es256', 'ES256'],
    ['rs256', 'RS256'],
  ],
  hints: [
    ['security-key', 'Security Key'],
    ['client-device', 'Client Device'],
    ['hybrid', 'Hybrid'],
  ],
}

// The settings. Each key is also the id of its control and its name in the address bar.
const DEFAULTS = {
  regUserVerification: 'preferred',
  attestation: 'none',
  attachment: 'all',
  discoverableCredential: 'preferred',
  regPubKeyAlgs: ['ed25519', 'es256', 'rs256'],
  regHints: [],
  authUserVerification: 'preferred',
  authHints: [],
}

const SAVED_USERNAME = 'savedUsername'
const DEBUG_FLAG = 'debug'

const usernameInput = document.getElementById('input-username')
const alertHolder = document.getElementById('alert-holder')
const drawer = document.getElementById('settings-drawer')
const drawerToggle = document.getElementById('advanced-toggle')
const tips = document.getElementById('tips')

const options = structuredClone(DEFAULTS)

// Whether an autofill request is sitting in the background, waiting for a passkey to be picked.
let autofillWaiting = false
// Counts autofill requests, so that one that has been replaced can tell it is no longer current.
let autofillRound = 0

renderLinks(document.getElementById('libraries'), libraries)
renderLinks(document.getElementById('demos'), demos)
document.getElementById('rp-id').textContent = location.hostname
rememberDebugMode()

if (browserSupportsWebAuthn()) {
  document.getElementById('webauthn').hidden = false
  start()
} else {
  document.getElementById('unsupported').hidden = false
}

function start() {
  const openDrawer = readOptionsFromAddress()
  setDrawer(openDrawer)

  // Settings
  for (const [name, value] of Object.entries(options)) {
    const control = document.getElementById(name)
    const choices = CHOICES[control.dataset.choices]
    if (Array.isArray(value)) {
      const order = document.querySelector(`[data-order-of="${name}"]`)
      const showOrder = (list) => (order.textContent = JSON.stringify(list).replace(/,/g, ', '))
      showOrder(value)
      orderedList(control, choices, value, (list) => {
        options[name] = list
        showOrder(list)
        writeOptionsToAddress()
      })
    } else {
      control.replaceChildren(...choices.map(([choice, label]) => new Option(label, choice, false, choice === value)))
      control.addEventListener('change', () => {
        options[name] = control.value
        writeOptionsToAddress()
        // Autofill was started with the old setting, so start it again with the new one.
        if (name === 'authUserVerification') startAutofill()
      })
    }
  }

  drawerToggle.addEventListener('click', () => setDrawer(drawer.hidden))
  document.getElementById('reset-settings').addEventListener('click', () => {
    localStorage.removeItem(SAVED_USERNAME)
    location.href = '/'
  })
  document.getElementById('tips-open').addEventListener('click', () => tips.showModal())
  document.getElementById('tips-close').addEventListener('click', () => tips.close())

  // Username: remembered between visits
  usernameInput.value = localStorage.getItem(SAVED_USERNAME) ?? ''
  let saving
  usernameInput.addEventListener('input', () => {
    clearTimeout(saving)
    saving = setTimeout(() => localStorage.setItem(SAVED_USERNAME, usernameInput.value), 250)
  })

  // The two buttons. Pressing Enter in the username box counts as the first one, Register.
  document.getElementById('webauthn-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    hideAlert()
    const authenticating = event.submitter?.id === 'login-button'
    let outcome
    try {
      outcome = authenticating ? await authenticate({ autofill: false }) : await register()
    } catch (err) {
      showAlert('danger', err.message)
    }
    // Starting either ceremony cancels the autofill request that was waiting, so set it up again
    // (unless the page is on its way to the signed-in one).
    if (!autofillWaiting && outcome !== 'signed-in') startAutofill()
  })

  startAutofill()
}

// -----------------------------------------------------------------------------------------------
// The ceremonies

async function register() {
  const username = usernameInput.value.trim()
  if (!username) {
    showAlert('danger', 'Please enter a username to register')
    return
  }

  const optionsJSON = await post('/api/registration/options', {
    username,
    user_verification: options.regUserVerification,
    attestation: options.attestation,
    attachment: options.attachment,
    algorithms: options.regPubKeyAlgs,
    discoverable_credential: options.discoverableCredential,
    hints: options.regHints,
  })
  log('REGISTRATION OPTIONS', optionsJSON)
  if (optionsJSON.error) {
    showAlert('danger', optionsJSON.error)
    return
  }

  autofillWaiting = false
  const response = await startRegistration({ optionsJSON })
  log('REGISTRATION RESPONSE', response)

  const verification = await post('/api/registration/verification', { username, response })
  if (verification.verified === true) showAlert('success', 'Success! Now try to authenticate...')
  else showAlert('danger', `Registration failed: ${verification.error}`)
}

/**
 * Sign in. With `autofill`, the request waits in the background until a passkey is picked from
 * the username box's autofill menu, and no username is involved.
 *
 * Returns 'signed-in', 'refused' (the server turned the response down) or 'not-started' (the
 * server gave no options to start with).
 */
async function authenticate({ autofill }) {
  const username = autofill ? undefined : usernameInput.value.trim() || undefined

  const optionsJSON = await post('/api/authentication/options', {
    username,
    user_verification: options.authUserVerification,
    hints: options.authHints,
    autofill,
  })
  log('AUTHENTICATION OPTIONS', optionsJSON)
  if (optionsJSON.error) {
    if (!autofill) showAlert('danger', optionsJSON.error)
    return 'not-started'
  }

  autofillWaiting = autofill
  const response = await startAuthentication({ optionsJSON, useBrowserAutofill: autofill })
  log('AUTHENTICATION RESPONSE', response)

  const verification = await post('/api/authentication/verification', { username, response })
  if (verification.verified === true) {
    location.href = '/profile'
    return 'signed-in'
  }
  showAlert('danger', `Authentication failed: ${verification.error}`)
  return 'refused'
}

async function startAutofill() {
  if (!(await browserSupportsWebAuthnAutofill())) return
  const round = ++autofillRound
  console.log('Setting up passkey autofill')
  let outcome
  try {
    outcome = await authenticate({ autofill: true })
  } catch (err) {
    if (err.name === 'AbortError') console.log('Passkey autofill request was replaced or cancelled')
    else console.error('Passkey autofill error:', err)
  }
  if (round !== autofillRound) return
  autofillWaiting = false
  // If the server refused the passkey that was picked, offer autofill again.
  if (outcome === 'refused') startAutofill()
}

// -----------------------------------------------------------------------------------------------
// Settings in the address bar, so a configuration can be shared as a link

/** Apply any settings found in the address. Returns whether there were any. */
function readOptionsFromAddress() {
  const params = new URLSearchParams(location.search)
  let found = false
  for (const [name, fallback] of Object.entries(DEFAULTS)) {
    if (!params.has(name)) continue
    found = true
    const allowed = CHOICES[document.getElementById(name).dataset.choices].map(([choice]) => choice)
    if (Array.isArray(fallback)) {
      const list = params.get(name).split(',').filter((item) => allowed.includes(item))
      options[name] = [...new Set(list)]
    } else if (allowed.includes(params.get(name))) {
      options[name] = params.get(name)
    }
  }
  return found
}

function writeOptionsToAddress() {
  history.replaceState({}, '', `${location.pathname}?${new URLSearchParams(options)}`)
}

/** "?debug=true" turns on extra detail on the signed-in page; "?debug=false" turns it off. */
function rememberDebugMode() {
  const debug = new URLSearchParams(location.search).get('debug')
  if (debug === 'true') localStorage.setItem(DEBUG_FLAG, 'true')
  else if (debug === 'false') localStorage.removeItem(DEBUG_FLAG)
}

// -----------------------------------------------------------------------------------------------
// Small pieces

function setDrawer(open) {
  drawer.hidden = !open
  drawerToggle.setAttribute('aria-expanded', String(open))
  drawerToggle.classList.toggle('btn-light', open)
}

function showAlert(kind, text) {
  const alert = document.createElement('div')
  alert.className = `alert alert-${kind}`
  alert.textContent = text
  alertHolder.replaceChildren(alert)
}

function hideAlert() {
  alertHolder.replaceChildren()
}

function log(title, value) {
  console.log(title)
  console.log(JSON.stringify(value, null, 2))
}

async function post(path, body) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  try {
    return await response.json()
  } catch {
    return { error: `The server answered with an error (${response.status}). Please try again shortly.` }
  }
}

function renderLinks(container, entries) {
  container.replaceChildren(
    ...entries.map((entry) => {
      const link = document.createElement('a')
      link.className = 'library'
      link.href = entry.url
      link.target = '_blank'
      link.rel = 'noopener noreferrer'

      const heading = document.createElement('h5')
      heading.textContent = entry.language
      link.append(
        heading,
        iconLine('/images/icon-repo.svg', entry.title),
        iconLine('/images/icon-author.svg', entry.author),
        iconLine('/images/icon-code.svg', entry.type)
      )

      const column = document.createElement('div')
      column.className = 'mt-3 col-sm-12 col-md-6 col-lg-4 d-flex flex-column'
      column.append(link)
      return column
    })
  )
}

function iconLine(icon, text) {
  const image = document.createElement('img')
  image.className = 'icon'
  image.src = icon
  image.alt = ''
  image.width = 20
  image.height = 20

  const label = document.createElement('span')
  label.className = 'ml-2'
  label.textContent = text

  const line = document.createElement('p')
  line.className = 'mb-1'
  line.append(image, label)
  return line
}
