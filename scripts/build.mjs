// Copies the third-party files the pages load (the browser half of SimpleWebAuthn, Bootstrap's
// stylesheet and two fonts) out of node_modules into public/vendor, so the site serves everything
// itself, along with their licences. Wrangler runs this before "dev" and "deploy" (see "build" in wrangler.jsonc).

import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const modules = join(root, 'node_modules')
const vendor = join(root, 'public/vendor')

mkdirSync(join(vendor, 'fonts'), { recursive: true })

copyFileSync(
  join(modules, '@simplewebauthn/browser/dist/bundle/index.umd.min.js'),
  join(vendor, 'simplewebauthn-browser.umd.min.js')
)

// Without its last line, which points at a source map that is not served.
const bootstrap = readFileSync(join(modules, 'bootstrap/dist/css/bootstrap.min.css'), 'utf8')
writeFileSync(join(vendor, 'bootstrap.min.css'), bootstrap.replace(/\n?\/\*# sourceMappingURL=.*?\*\/\s*$/, '\n'))

const fonts = [
  '@fontsource/quicksand/files/quicksand-latin-300-normal.woff2',
  '@fontsource/quicksand/files/quicksand-latin-400-normal.woff2',
  '@fontsource/quicksand/files/quicksand-latin-500-normal.woff2',
  '@fontsource/quicksand/files/quicksand-latin-700-normal.woff2',
  '@fontsource/roboto-slab/files/roboto-slab-latin-400-normal.woff2',
  '@fontsource/roboto-slab/files/roboto-slab-latin-700-normal.woff2',
]
for (const font of fonts) {
  copyFileSync(join(modules, font), join(vendor, 'fonts', font.split('/').at(-1)))
}

// The licences of those files, served alongside them.
const licences = [
  ['SimpleWebAuthn (the script that talks to the browser, and the server library)', '@simplewebauthn/browser/LICENSE.md'],
  ['Bootstrap (stylesheet)', 'bootstrap/LICENSE'],
  ['Quicksand (font)', '@fontsource/quicksand/LICENSE'],
  ['Roboto Slab (font)', '@fontsource/roboto-slab/LICENSE'],
]
const rule = '='.repeat(78)
const notices = licences
  .map(([title, file]) => `${rule}\n${title}\n${rule}\n\n${readFileSync(join(modules, file), 'utf8').trim()}\n`)
  .join('\n')
writeFileSync(
  join(vendor, 'licenses.txt'),
  `This site includes the open-source software and fonts listed below.\n\n${notices}`
)

console.log('Copied SimpleWebAuthn, Bootstrap, fonts and their licences to public/vendor/')
