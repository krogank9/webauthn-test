// The libraries and demos listed at the bottom of the home page.

export const libraries = [
  { language: 'Python', title: 'duo-labs/py_webauthn', author: 'Duo Labs', url: 'https://github.com/duo-labs/py_webauthn' },
  { language: 'TypeScript', title: 'SimpleWebAuthn', author: 'Matthew Miller', url: 'https://github.com/MasterKale/SimpleWebAuthn' },
  { language: 'TypeScript', title: 'passwordless-id/webauthn', author: 'Arnaud Dagnelies', url: 'https://github.com/passwordless-id/webauthn' },
  { language: 'Go', title: 'go-webauthn/webauthn', author: 'go-webauthn', url: 'https://github.com/go-webauthn/webauthn' },
  { language: 'Ruby', title: 'cedarcode/webauthn-ruby', author: 'Cedarcode', url: 'https://github.com/cedarcode/webauthn-ruby' },
  { language: 'Java', title: 'webauthn4j/webauthn4j', author: 'Yoshikazu Nojima', url: 'https://github.com/webauthn4j/webauthn4j' },
  { language: 'Java', title: 'java-webauthn-server', author: 'Yubico', url: 'https://github.com/Yubico/java-webauthn-server' },
  { language: '.NET', title: 'fido2-net-lib', author: 'passwordless-lib', url: 'https://github.com/passwordless-lib/fido2-net-lib' },
  { language: 'Swift', title: 'swift-server/webauthn-swift', author: 'Swift Server Working Group', url: 'https://github.com/swift-server/webauthn-swift' },
].map((entry) => ({ ...entry, type: 'Library' }))

export const demos = [
  { language: 'Python', title: 'duo-labs/webauthn.io', author: 'Duo Labs', url: 'https://github.com/duo-labs/webauthn.io' },
  { language: 'TypeScript', title: 'google/webauthndemo', author: 'Google', url: 'https://github.com/google/webauthndemo' },
  { language: 'TypeScript', title: 'SimpleWebAuthn example', author: 'Matthew Miller', url: 'https://github.com/MasterKale/SimpleWebAuthn/tree/master/example' },
].map((entry) => ({ ...entry, type: 'Demo' }))
