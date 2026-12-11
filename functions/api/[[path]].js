// The one Pages Function: every request under /api/ comes here. Pages and files are served by
// Cloudflare directly and never reach this code.

import { handleApi } from '../../src/api.js'
import { deleteExpired } from '../../src/store.js'

// Pages has no scheduled jobs, so expired rows are deleted in passing: after a request, at most
// once every ten minutes for each running copy of this code. Expired rows are already ignored by
// every query, so this only keeps the database small.
const CLEANUP_INTERVAL = 10 * 60 * 1000
let lastCleanup = 0

export async function onRequest({ request, env, waitUntil }) {
  const now = Date.now()
  if (now - lastCleanup >= CLEANUP_INTERVAL) {
    lastCleanup = now
    waitUntil(deleteExpired(env.DB, now).catch((err) => console.error('Cleanup failed', err)))
  }
  return handleApi(request, env, new URL(request.url))
}
