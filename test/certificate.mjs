// Makes the kind of certificate a security key carries for "full" packed attestation, so that
// path through the server can be tested too. It is self-signed: the server has no list of
// manufacturers' roots to check it against, and does not need one to verify the statement.

import 'reflect-metadata'
import { createPrivateKey, webcrypto } from 'node:crypto'

import * as x509 from '@peculiar/x509'

const DAY = 24 * 60 * 60 * 1000

export async function makeAttestationCertificate() {
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' }
  const keys = await webcrypto.subtle.generateKey(algorithm, true, ['sign', 'verify'])
  const certificate = await x509.X509CertificateGenerator.createSelfSigned(
    {
      serialNumber: '01',
      // The subject fields the packed attestation format requires.
      name: 'CN=Test Authenticator, OU=Authenticator Attestation, O=WebAuthn Test Bench, C=US',
      notBefore: new Date(Date.now() - DAY),
      notAfter: new Date(Date.now() + DAY),
      signingAlgorithm: algorithm,
      keys,
      extensions: [new x509.BasicConstraintsExtension(false, undefined, true)],
    },
    webcrypto
  )
  const privateKey = await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)
  return {
    der: Buffer.from(certificate.rawData),
    privateKey: createPrivateKey({ key: Buffer.from(privateKey), format: 'der', type: 'pkcs8' }),
  }
}
