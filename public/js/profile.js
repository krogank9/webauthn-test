// The signed-in page: lists the user's credentials and lets them delete one or sign out.

const DEBUG_FLAG = 'debug'

const list = document.getElementById('credentials')
const alertHolder = document.getElementById('profile-alert')

rememberDebugMode()
document.getElementById('try-again').addEventListener('click', signOut)
load()

async function load() {
  let profile
  try {
    const response = await fetch('/api/profile')
    if (response.status === 401) {
      // Not signed in (or the session ran out): back to the start.
      location.replace('/')
      return
    }
    profile = await response.json()
    if (!response.ok) throw new Error(profile.error)
  } catch (err) {
    showError(`Could not load your credentials. ${err.message ?? ''}`)
    return
  }

  document.getElementById('username').textContent = profile.username
  const debug = localStorage.getItem(DEBUG_FLAG) === 'true'
  list.replaceChildren(...profile.credentials.map((credential) => credentialCard(credential, debug)))
  if (profile.credentials.length === 0) {
    const empty = document.createElement('p')
    empty.className = 'col-12'
    empty.textContent = 'No credentials are registered for this username any more.'
    list.append(empty)
  }
}

function credentialCard(credential, debug) {
  const card = document.createElement('ul')
  card.className = 'card credential'

  const title = document.createElement('li')
  title.className = 'bg-primary text-light credential-title'
  const heading = document.createElement('h4')
  heading.textContent = shorten(credential.id)
  heading.title = credential.id
  title.append(heading)

  card.append(
    title,
    item('Description:', [describe(credential)]),
    item('Transports:', [JSON.stringify(credential.transports).replace(/,/g, ', ')]),
    item('Provider Information:', [
      ['Name:', credential.providerName ?? '(Unavailable)'],
      ['AAGUID:', credential.aaguid || '(Unavailable)'],
    ])
  )
  if (debug) {
    card.append(
      item('Debug Information:', [
        ['Public Key Type:', credential.keyType],
        ['Public Key Algorithm:', credential.algorithm],
        ['Signature Counter:', String(credential.signCount)],
        ['Attestation Format:', credential.attestationFormat],
        ['Backed Up:', credential.backedUp ? 'yes' : 'no'],
        ['Registered:', new Date(credential.createdAt).toLocaleString()],
        ['Expires:', new Date(credential.expiresAt).toLocaleString()],
        ['Credential ID:', credential.id],
        ['Public Key (COSE, base64url):', credential.publicKey],
      ])
    )
  }

  const remove = document.createElement('button')
  remove.type = 'button'
  remove.className = 'btn btn-outline-danger'
  remove.textContent = 'Delete'
  remove.addEventListener('click', () => deleteCredential(credential.id, remove))
  const footer = document.createElement('li')
  footer.className = 'credential-delete'
  footer.append(remove)
  card.append(footer)

  const column = document.createElement('div')
  column.className = 'col-lg-6 mb-3'
  column.append(card)
  return column
}

/** One block of a card: a bold heading, then lines that are either plain text or [label, value]. */
function item(headingText, lines) {
  const element = document.createElement('li')
  element.append(bold(headingText))
  for (const line of lines) {
    element.append(document.createElement('br'))
    if (Array.isArray(line)) element.append(bold(line[0]), ` ${line[1]}`)
    else element.append(line)
  }
  return element
}

function bold(text) {
  const element = document.createElement('strong')
  element.textContent = text
  return element
}

function describe(credential) {
  const kept = credential.deviceType === 'singleDevice' ? 'device-bound' : 'synced'
  if (credential.discoverable === null) return `${kept} credential of unknown discoverability`
  return credential.discoverable ? `${kept} passkey` : `${kept} non-discoverable credential`
}

/** Long credential IDs are shown as their first and last twelve characters. */
function shorten(id) {
  const keep = 12
  return id.length <= keep * 2 + 3 ? id : `${id.slice(0, keep)}...${id.slice(-keep)}`
}

async function deleteCredential(id, button) {
  button.disabled = true
  try {
    const response = await fetch(`/api/credential/${encodeURIComponent(id)}/delete`, { method: 'POST' })
    if (!response.ok) throw new Error()
    // Load the list again rather than reloading the page, so the browser's history stays clean.
    await load()
  } catch {
    button.disabled = false
    showError('Could not delete that credential. Please try again.')
  }
}

async function signOut() {
  try {
    await fetch('/api/logout', { method: 'POST' })
  } finally {
    location.href = '/'
  }
}

function showError(text) {
  const alert = document.createElement('div')
  alert.className = 'alert alert-danger'
  alert.textContent = text
  alertHolder.replaceChildren(alert)
}

/** "?debug=true" turns on extra detail here; "?debug=false" turns it off. See the home page's tips. */
function rememberDebugMode() {
  const debug = new URLSearchParams(location.search).get('debug')
  if (debug === 'true') localStorage.setItem(DEBUG_FLAG, 'true')
  else if (debug === 'false') localStorage.removeItem(DEBUG_FLAG)
}
