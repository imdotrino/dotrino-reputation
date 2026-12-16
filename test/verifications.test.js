// Verificaciones en el registro: el verificador da fe (op:'verify') y el verificado o el
// verificador lo deshacen (op:'unverify'). El handle NUNCA viaja.
import { test } from 'node:test'
import assert from 'node:assert'
import { createReputationClient } from '../src/index.js'

const REP = 'https://rep.dotrino.com'
const pk = (name) => JSON.stringify({ kty: 'EC', crv: 'P-256', x: name, y: 'Y' })

function makeClient (me) {
  const sent = []
  const client = createReputationClient({
    baseUrl: REP,
    getPublicKeyJwk: async () => pk(me),
    signData: async () => ({ signature: 'firma', publickey: pk(me + '-aparato'), chain: [{ seq: 1 }] }),
    fetch: async (url, opts) => {
      sent.push({ url, method: opts?.method || 'GET', body: opts?.body ? JSON.parse(opts.body) : null })
      return { ok: true, status: 200, json: async () => ({ ok: true, removed: 1, verifications: [] }) }
    }
  })
  return { client, sent }
}

test('verify: lo firma el verificador, dice para quién es y no lleva el handle', async () => {
  const { client, sent } = makeClient('agente')
  await client.verify({ subject: pk('ana'), channel: 'tiktok' })
  const [e] = sent
  assert.equal(e.method, 'PUT')
  assert.equal(e.url, REP + '/verifications')
  assert.deepEqual(Object.keys(e.body.data).sort(), ['aud', 'channel', 'claim', 'issuer', 'op', 'subject', 'ts'])
  assert.equal(e.body.data.op, 'verify')
  assert.equal(e.body.data.issuer, pk('agente'))
  assert.equal(e.body.data.claim, 'controls')
  assert.deepEqual(e.body.chain, [{ seq: 1 }])
})

test('unverify: dice qué verificador y qué servicio, firmado por quien lo pide', async () => {
  const { client, sent } = makeClient('ana')
  await client.unverify({ subject: pk('ana'), verifier: pk('agente'), channel: 'tiktok' })
  const [e] = sent
  assert.equal(e.method, 'DELETE')
  assert.equal(e.body.data.op, 'unverify')
  assert.equal(e.body.data.issuer, pk('ana'))
  assert.equal(e.body.data.verifier, pk('agente'))
  assert.equal(e.body.data.aud, REP)
})

test('getVerifications pide por sujeto; un canal que no es slug no sale', async () => {
  const { client, sent } = makeClient('ana')
  await client.getVerifications(pk('ana'))
  assert.match(sent[0].url, /\/verifications\?subject=/)
  await assert.rejects(client.verify({ subject: pk('ana'), channel: 'Tik Tok' }), /slug/)
  await assert.rejects(client.unverify({ subject: pk('ana'), channel: 'tiktok' }), /verifier required/)
})
