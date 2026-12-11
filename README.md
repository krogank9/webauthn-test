# WebAuthn Test Bench

A small site for trying out WebAuthn and passkeys: register a credential under any username, sign
in with it, and change every option along the way. It runs on Cloudflare's free plan.

Live at <https://webauthn-test.pages.dev>. The code is at
<https://github.com/krogank9/webauthn-test>.

It is an unofficial stand-in for [webauthn.io](https://webauthn.io), written from scratch to behave
the same way. It is not affiliated with webauthn.io or its creators, and it uses none of their code,
text or artwork.

## What it does

- **Register** and **Authenticate** with a username, or authenticate with the username box empty
  (a usernameless sign-in with a passkey).
- **Passkey autofill**: on browsers that support it, saved passkeys appear in the username box's
  autofill menu.
- **Advanced settings** for registration (user verification, attachment, discoverable credential,
  attestation, public key algorithms in order of preference, hints) and for authentication (user
  verification, hints).
- Every setting is written into the address bar, using the same names as webauthn.io, so a URL can
  be shared and opens with the same settings. For example:
  `/?regUserVerification=required&attestation=direct&regPubKeyAlgs=es256,rs256`
- After signing in, a page lists the username's credentials: whether each is synced or device-bound,
  a passkey or not, its transports, and its provider when the AAGUID is a known one. Any of them can
  be deleted.
- Add `?debug=true` to the address for more detail on that page: key type, algorithm, signature
  counter, attestation format, the credential ID and the public key.

Credentials are kept for 24 hours after they were last used and then deleted. Anybody can register
a credential under any username, and usernames are not private. It is a test bed, not a model of how
to build sign-in.

## How it is built

| Part | What |
| --- | --- |
| `public/` | The pages, served by Cloudflare Pages as static files. Plain HTML, CSS and JavaScript modules; no framework and no build step of their own. |
| `functions/` | The one Pages Function, which answers everything under `/api/`. |
| `src/` | The code behind it: `api.js` holds the WebAuthn ceremonies, `store.js` the database queries, `providers.js` the AAGUID names. |
| `migrations/` | The D1 (SQLite) schema: one table of credentials, one of sessions. |
| `scripts/build.mjs` | Copies Bootstrap's stylesheet, two fonts and the browser half of SimpleWebAuthn from `node_modules` into `public/vendor/`. |
| `test/` | A software authenticator and a test run that drives every endpoint with it. |

The server side uses [SimpleWebAuthn](https://simplewebauthn.dev), the JavaScript library by the
author of [py_webauthn](https://github.com/duo-labs/py_webauthn), which webauthn.io itself runs on.
py_webauthn is Python and Cloudflare runs JavaScript, so this is the closest equivalent rather than
the same code.

The relying party ID and the expected origin are taken from the address the site is opened at, so
the same code works on `localhost`, on `pages.dev` and on a custom domain with nothing to
configure. Passkeys belong to one of those addresses and do not carry over to another.

### Differences from webauthn.io

- Deleting a credential requires being signed in as its owner.
- ML-DSA (post-quantum) algorithms are not offered, because Cloudflare's runtime cannot verify their
  signatures yet. `GET /api/info` reports `postQuantum: false`; when that changes, they can be added
  to `CHOICES` in `public/js/home.js`.
- The user handle is a hash of the username, so long usernames stay inside WebAuthn's 64-byte limit.

Sessions are a random cookie whose hash is stored; it is replaced when you sign in, and each
challenge can be used once.

## Run it locally

Needs Node.js 20 or newer.

```sh
git clone https://github.com/krogank9/webauthn-test.git
cd webauthn-test
npm install
npx wrangler d1 migrations apply webauthn-test --local
npm run dev
```

Then open <http://localhost:8788>. Use `localhost`, not `127.0.0.1`: a relying party ID has to be
a domain name, so WebAuthn does not work at an IP address. `localhost` is the one name browsers
allow without HTTPS.

## Test it

```sh
npm test                                    # against http://localhost:8788
npm test -- https://webauthn-test.pages.dev
```

The test run registers and signs in with ES256, Ed25519 and RS256 keys, with and without
attestation, and checks that tampered responses are refused (wrong origin, wrong RP ID, replayed
challenge, bad signature, a counter that went backwards, somebody else's credential, and so on). It
uses throwaway usernames and deletes what it registered.

A software authenticator is not a real one. The tests show the server is right; they cannot show
how a given phone, laptop or security key behaves. That is what the site is for.

## Deploy your own

Clone the repository and run `npm install` as above, then:

1. `npx wrangler login`
2. Create a Pages project: `npx wrangler pages project create <name> --production-branch main`.
   The site will be at `<name>.pages.dev` if that name is free. Put the name in `wrangler.jsonc`.
3. Create a database: `npx wrangler d1 create webauthn-test`, and put its `database_id` in
   `wrangler.jsonc`.
4. `npx wrangler d1 migrations apply webauthn-test --remote`
5. `npm run deploy`

If your Cloudflare login has more than one account, set `CLOUDFLARE_ACCOUNT_ID` to the one to use
before running these.

To use a custom domain, add it to the project in the Cloudflare dashboard (Workers & Pages > the
project > Custom domains). Nothing in the code needs to change.

### Staying inside the free plan

- **CPU time** is limited to 10 ms per request. Measured on Cloudflare, every endpoint used 0 to
  5 ms, and verifying a registration that carries an attestation certificate used 6 to 7 ms.
  Attestation from a TPM (some Windows Hello devices, with Attestation set to Direct) carries a
  longer certificate chain and has not been measured; if it ever fails with an error from Cloudflare
  rather than from this site, that limit is the likely reason. With Attestation left on None this
  does not arise.
- **Requests**: 100,000 a day to `/api/`; pages and files do not count. A registration or a sign-in
  takes two.
- **Database**: 100,000 rows written a day and 5 GB stored. Each step of a registration or sign-in
  writes a row or two, and so does opening the home page in a browser with passkey autofill.
  Expired credentials and sessions are deleted in passing, at most every ten minutes, whenever the
  API is used (Pages has no scheduled jobs).

## Licences

This project is under the MIT licence; see `LICENSE`. The files the site serves from
`public/vendor/` belong to their authors: SimpleWebAuthn (MIT), Bootstrap (MIT), the Quicksand font
(SIL Open Font License 1.1) and the Roboto Slab font (Apache License 2.0). The build writes their
licence texts to `public/vendor/licenses.txt`, which the site links to from its footer.

The artwork in `public/images/` was drawn for this project.
