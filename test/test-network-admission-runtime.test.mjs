// Flow contract: Local Network and Test Network ICA verifies scoped requests, stores provider evidence and resolves an exact verified organization separately for each sector and jurisdiction, and can serve domain lookup without exposing host admission.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import test from 'node:test'
import * as ica from '../dist/index.js'

const { createIcaTestNetworkAdmissionServer } = ica

const env = {
  ANTIFRAUD_DEPLOYMENT_STAGE: 'test-network',
  ANTIFRAUD_ICA_ADMISSION_HOST_DID: 'did:web:gateway.example',
  ANTIFRAUD_ICA_ADMISSION_GATEWAY_TOKEN: 'example-gateway-bearer',
  ANTIFRAUD_ICA_ADMISSION_PROVIDER_URL: 'https://provider.example/admission/',
  ANTIFRAUD_ICA_ADMISSION_PROVIDER_TOKEN: 'example-provider-bearer',
  ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON: JSON.stringify([
    { jurisdiction: 'ES-MD', sector: 'health-tech', method: 'pdf-certificate', acceptedTemplateVersion: 'revision-2', signaturePolicyId: 'test-signature-policy' },
  ]),
}
const request = {
  network: 'test-network', jurisdiction: 'ES-MD', sector: 'health-tech',
  identifier: { scheme: 'NIF', value: 'B00000001' }, proofReference: `urn:sha256:${'a'.repeat(64)}`,
}
const auth = {
  authorization: 'Bearer example-gateway-bearer',
  'x-admission-application-id': 'example-application',
  'x-admission-actor': 'did:web:controller.example',
}

function certificateValidation(input, overrides = {}) {
  return {
    indication: 'TOTAL_PASSED', documentSha256: input.proofReference.slice('urn:sha256:'.length),
    policyId: input.signaturePolicyId, completeDocumentCovered: true, organizationAuthorityVerified: true,
    ...input.admissionBinding, actorReference: input.actorReference, network: input.network,
    jurisdiction: input.jurisdiction, sector: input.sector, reportReference: 'urn:example:report',
    ...overrides,
  }
}

async function listening(t, transport, settings = env, createServer = createIcaTestNetworkAdmissionServer) {
  const server = createServer(settings, transport)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const base = `http://127.0.0.1:${server.address().port}`
  return {
    verify: (body, headers = auth) => fetch(`${base}/organization-verifications`, {
      method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body),
    }),
    resolveDomain: (body, bearer) => fetch(`${base}/organization-domains/resolve`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${bearer}` }, body: JSON.stringify(body),
    }),
    health: () => fetch(`${base}/healthz`),
  }
}

test('starts only with a complete Test Network profile and an HTTPS provider', () => {
  assert.throws(() => createIcaTestNetworkAdmissionServer({ ...env, ANTIFRAUD_DEPLOYMENT_STAGE: 'network' }))
  assert.throws(() => createIcaTestNetworkAdmissionServer({ ...env, ANTIFRAUD_ICA_ADMISSION_PROVIDER_URL: 'http://provider.example/' }))
  assert.throws(() => createIcaTestNetworkAdmissionServer({ ...env, ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON: '[]' }))
  assert.throws(() => createIcaTestNetworkAdmissionServer({
    ...env,
    ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON: JSON.stringify([{ jurisdiction: 'ES-MD', sector: 'health-tech', method: 'pdf-certificate' }]),
  }))
})

test('Local Network verifies and persists only evidence scoped to its own network', async t => {
  const settings = { ...env, ANTIFRAUD_DEPLOYMENT_STAGE: 'local-network', ANTIFRAUD_NETWORK_KIND: 'local-network' }
  assert.equal(typeof ica.createIcaLocalNetworkAdmissionServer, 'function')
  assert.throws(() => createIcaTestNetworkAdmissionServer(settings), /provider configuration/)
  assert.throws(() => ica.createIcaLocalNetworkAdmissionServer(env), /provider configuration/)
  assert.throws(() => ica.createIcaLocalNetworkAdmissionServer({ ...settings, ANTIFRAUD_NETWORK_KIND: 'test-network' }), /provider configuration/)
  assert.throws(() => ica.createIcaLocalNetworkAdmissionServer({
    ...settings, ANTIFRAUD_ICA_ADMISSION_PROVIDER_URL: 'http://provider.example/',
  }), /provider configuration/)

  const thumbprint = value => `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${createHash('sha256').update(value).digest('base64url')}`
  const verifiedKey = thumbprint('reviewed controller')
  const otherKey = thumbprint('unrelated controller')
  const localAuth = { ...auth, 'x-admission-controller-key': verifiedKey }
  const calls = []
  const api = await listening(t, async (url, init) => {
    assert.equal(init.headers.authorization, 'Bearer example-provider-bearer')
    const operation = new URL(url).pathname.split('/').at(-1)
    const body = JSON.parse(init.body)
    calls.push({ operation, body })
    assert.equal(body.network, 'local-network')
    switch (operation) {
      case 'registry':
        return Response.json({ identifier: request.identifier, active: true, sourceUrl: 'https://registry.example/org', checkedAt: '2026-01-01T00:00:00Z' })
      case 'proof':
        return Response.json({
          identifier: request.identifier, proofReference: body.proofReference, reference: 'urn:example:local-evidence',
          controllerKeyThumbprint: verifiedKey,
          certificateValidation: certificateValidation(body, { controllerKeyThumbprint: verifiedKey }),
          verifiedTemplate: { version: 'revision-2', requiredFieldsVerified: true, documentSha256: body.proofReference.slice('urn:sha256:'.length) },
        })
      case 'evidence':
        return new Response(null, { status: 201 })
      default:
        return new Response(null, { status: 404 })
    }
  }, settings, ica.createIcaLocalNetworkAdmissionServer)

  const localRequest = { ...request, network: 'local-network' }
  assert.equal((await api.verify(localRequest, {})).status, 401)
  assert.equal((await api.verify(localRequest, auth)).status, 401)
  assert.equal((await api.verify(request, localAuth)).status, 422)
  assert.equal((await api.verify({ ...localRequest, network: 'network' }, localAuth)).status, 422)
  assert.deepEqual(calls, [])

  const mismatched = await api.verify(localRequest, { ...localAuth, 'x-admission-controller-key': otherKey })
  assert.equal(mismatched.status, 422)
  assert.deepEqual(calls.map(call => call.operation), ['registry', 'proof'])
  calls.length = 0

  const response = await api.verify(localRequest, localAuth)
  assert.equal(response.status, 200)
  const evidence = await response.json()
  assert.equal(evidence.network, 'local-network')
  assert.equal(evidence.actorReference, auth['x-admission-actor'])
  assert.equal(evidence.proof.submittedReference, localRequest.proofReference)
  assert.equal(evidence.admissionBinding.controllerKeyThumbprint, verifiedKey)
  assert.equal(evidence.admissionBinding.hostDid, settings.ANTIFRAUD_ICA_ADMISSION_HOST_DID)
  assert.equal(evidence.admissionBinding.applicationId, auth['x-admission-application-id'])
  assert.deepEqual(calls.map(call => call.operation), ['registry', 'proof', 'directory', 'evidence'])
  assert.deepEqual(calls.at(-1).body, evidence)
})

test('provides the exact private PDF to the verifier and does not persist a document with a different digest', async t => {
  const pdf = Buffer.from('%PDF-1.7\napplication bytes\n%%EOF')
  const actual = createHash('sha256').update(pdf).digest('hex')
  const documentUrl = 'https://portal.example/api/internal/admission-document'
  const settings = {
    ...env, ANTIFRAUD_ICA_ADMISSION_DOCUMENT_URL: documentUrl,
    ANTIFRAUD_ICA_ADMISSION_DOCUMENT_TOKEN: 'example-document-token',
  }
  assert.throws(() => createIcaTestNetworkAdmissionServer({ ...settings, ANTIFRAUD_ICA_ADMISSION_DOCUMENT_TOKEN: '' }))
  const actions = []
  const api = await listening(t, async (url, init) => {
    const body = JSON.parse(init.body)
    const method = new URL(url).pathname.split('/').at(-1)
    actions.push(method)
    if (method === 'registry') return Response.json({
      identifier: request.identifier, active: true, sourceUrl: 'https://registry.example/org', checkedAt: '2026-01-01T00:00:00Z',
    })
    if (method === 'admission-document') {
      assert.equal(String(url), documentUrl)
      assert.equal(init.headers.authorization, 'Bearer example-document-token')
      assert.equal(init.redirect, 'error')
      assert.equal(body.applicationId, auth['x-admission-application-id'])
      assert.equal(body.actorReference, auth['x-admission-actor'])
      assert.equal(body.hostDid, env.ANTIFRAUD_ICA_ADMISSION_HOST_DID)
      assert.equal(body.jurisdiction, request.jurisdiction)
      return new Response(pdf, { headers: { 'content-type': 'application/pdf' } })
    }
    if (method === 'proof') {
      assert.deepEqual(Buffer.from(body.pdfBase64, 'base64'), pdf)
      return Response.json({
        proofReference: body.proofReference, identifier: request.identifier, reference: 'urn:example:verified-upload',
        certificateValidation: certificateValidation(body),
      })
    }
    if (method === 'evidence') {
      assert.equal('pdfBase64' in body, false)
      return new Response(null, { status: 201 })
    }
    return new Response(null, { status: 404 })
  }, settings)
  assert.equal((await api.verify({ ...request, proofReference: `urn:sha256:${'b'.repeat(64)}` })).status, 422)
  assert.deepEqual(actions, ['registry', 'admission-document'])
  actions.length = 0
  assert.equal((await api.verify({ ...request, proofReference: `urn:sha256:${actual}` })).status, 200)
  assert.deepEqual(actions, ['registry', 'admission-document', 'proof', 'directory', 'evidence'])
})

test('authorizes, verifies and stores only a scoped application supplied through the Gateway', async t => {
  const calls = []
  const api = await listening(t, async (url, init) => {
    assert.equal(init.redirect, 'error')
    assert.equal(init.headers.authorization, 'Bearer example-provider-bearer')
    const method = new URL(url).pathname.split('/').at(-1)
    const body = JSON.parse(init.body)
    calls.push({ method, body })
    if (method === 'registry') return Response.json({
      identifier: request.identifier, active: true, sourceUrl: 'https://registry.example/org', checkedAt: '2026-01-01T00:00:00Z',
    })
    if (method === 'proof') return Response.json({
      proofReference: body.proofReference, identifier: { scheme: 'VAT', value: 'VATES-B00000001' },
      reference: 'urn:example:immutable-evidence',
      verifiedTemplate: { version: 'revision-2', requiredFieldsVerified: true, documentSha256: 'a'.repeat(64) },
      certificateValidation: certificateValidation(body),
    })
    if (method === 'evidence') return new Response(null, { status: 201 })
    if (method === 'directory') return new Response(null, { status: 503 })
    return new Response(null, { status: 404 })
  })
  assert.equal((await api.health()).status, 200)
  assert.equal((await api.verify(request, {})).status, 401)
  assert.equal((await api.verify({ ...request, network: 'network' })).status, 422)
  assert.equal((await api.verify({ ...request, admissionBinding: { hostDid: 'did:web:other.example' } })).status, 400)
  assert.deepEqual(calls, [])
  const response = await api.verify(request)
  assert.equal(response.status, 200)
  const evidence = await response.json()
  assert.deepEqual(evidence.admissionBinding, { hostDid: env.ANTIFRAUD_ICA_ADMISSION_HOST_DID, applicationId: 'example-application' })
  assert.deepEqual(evidence.checks, ['legal-identifier-match', 'official-registry-active', 'signed-application-template'])
  assert.deepEqual(evidence.proof.certificate, {
    reportReference: 'urn:example:report', documentSha256: 'a'.repeat(64), policyId: 'test-signature-policy',
  })
  assert.deepEqual(calls.map(call => call.method), ['registry', 'proof', 'directory', 'evidence'])
  assert.deepEqual(calls.at(-1).body, evidence)
})

test('withholds approval evidence when the provider has not saved the result', async t => {
  const api = await listening(t, async (url, init) => {
    const body = JSON.parse(init.body)
    switch (new URL(url).pathname.split('/').at(-1)) {
      case 'registry': return Response.json({ identifier: request.identifier, active: true, sourceUrl: 'https://registry.example/org', checkedAt: '2026-01-01T00:00:00Z' })
      case 'proof': return Response.json({
        proofReference: body.proofReference, identifier: request.identifier, reference: 'urn:example:proof',
        certificateValidation: certificateValidation(body),
      })
      case 'evidence': return new Response(null, { status: 503 })
      default: return new Response(null, { status: 404 })
    }
  })
  const response = await api.verify(request)
  assert.equal(response.status, 503)
  assert.deepEqual(await response.json(), { error: 'organization_admission_provider_unavailable' })
})

test('withholds PDF certificate verification when the provider returns only an identifier and reference', async t => {
  const stages = []
  const api = await listening(t, async (url, init) => {
    const body = JSON.parse(init.body)
    const stage = new URL(url).pathname.split('/').at(-1)
    stages.push(stage)
    if (stage === 'registry') return Response.json({
      identifier: request.identifier, active: true, sourceUrl: 'https://registry.example/org', checkedAt: '2026-01-01T00:00:00Z',
    })
    if (stage === 'proof') return Response.json({ proofReference: body.proofReference, identifier: request.identifier, reference: 'urn:example:proof' })
    if (stage === 'evidence') return new Response(null, { status: 201 })
    return new Response(null, { status: 404 })
  })
  const response = await api.verify({ ...request, proofReference: `urn:sha256:${'a'.repeat(64)}` })
  assert.equal(response.status, 422)
  assert.deepEqual(await response.json(), { error: 'organization_proof_unverified' })
  assert.deepEqual(stages, ['registry', 'proof'])
})

test('rejects failed, partial, unbound or differently scoped certificate reports', async t => {
  const variants = [
    { indication: 'INDETERMINATE' },
    { indication: 'TOTAL_FAILED' },
    { completeDocumentCovered: false },
    { organizationAuthorityVerified: false },
    { documentSha256: 'b'.repeat(64) },
    { policyId: 'another-policy' },
    { hostDid: 'did:web:other.example' },
    { applicationId: 'other-application' },
    { actorReference: 'did:web:other.example' },
    { network: 'network' },
    { jurisdiction: 'ES-CL' },
    { sector: 'animal-tech' },
  ]
  const stages = []
  const api = await listening(t, async (url, init) => {
    const body = JSON.parse(init.body)
    const stage = new URL(url).pathname.split('/').at(-1)
    stages.push(stage)
    if (stage === 'registry') return Response.json({
      identifier: request.identifier, active: true, sourceUrl: 'https://registry.example/org', checkedAt: '2026-01-01T00:00:00Z',
    })
    return Response.json({
      proofReference: body.proofReference, identifier: request.identifier, reference: 'urn:example:proof',
      certificateValidation: certificateValidation(body, variants.shift()),
    })
  })
  while (variants.length) assert.equal((await api.verify(request)).status, 422)
  assert.equal(stages.some(stage => stage === 'evidence' || stage === 'directory'), false)
})

test('verifies an official-contact profile without requesting a certificate or PDF', async t => {
  const regional = { ...request, jurisdiction: 'CA-BC', identifier: { scheme: 'BN', value: '123456789' }, proofReference: 'urn:example:registry-phone' }
  const settings = {
    ...env,
    ANTIFRAUD_ICA_ADMISSION_DOCUMENT_URL: 'https://portal.example/api/internal/admission-document',
    ANTIFRAUD_ICA_ADMISSION_DOCUMENT_TOKEN: 'example-document-token',
    ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON: JSON.stringify([{ jurisdiction: regional.jurisdiction, sector: regional.sector, method: 'official-contact' }]),
  }
  const calls = []
  const api = await listening(t, async (url, init) => {
    const stage = new URL(url).pathname.split('/').at(-1)
    const payload = JSON.parse(init.body)
    calls.push(stage)
    if (stage === 'registry') return Response.json({
      identifier: regional.identifier, active: true, sourceUrl: 'https://registry.example/org', checkedAt: '2026-01-01T00:00:00Z',
    })
    if (stage === 'proof') {
      assert.equal(payload.method, 'official-contact')
      assert.equal(payload.pdfBase64, undefined)
      return Response.json({ proofReference: payload.proofReference, identifier: regional.identifier, reference: 'urn:example:confirmed-contact' })
    }
    if (stage === 'evidence') return new Response(null, { status: 201 })
    return new Response(null, { status: 404 })
  }, settings)
  const response = await api.verify(regional)
  assert.equal(response.status, 200)
  const result = await response.json()
  assert.deepEqual(result.checks, ['legal-identifier-match', 'official-registry-active'])
  assert.equal(result.proof.certificate, undefined)
  assert.deepEqual(calls, ['registry', 'proof', 'directory', 'evidence'])
})

const domainOnly = {
  ANTIFRAUD_DEPLOYMENT_STAGE: 'test-network',
  ANTIFRAUD_ICA_TEST_NETWORK_MODE: 'domain-lookup',
  ANTIFRAUD_ICA_ADMISSION_PROVIDER_URL: env.ANTIFRAUD_ICA_ADMISSION_PROVIDER_URL,
  ANTIFRAUD_ICA_ADMISSION_PROVIDER_TOKEN: env.ANTIFRAUD_ICA_ADMISSION_PROVIDER_TOKEN,
  ANTIFRAUD_ICA_DOMAIN_LOOKUP_GATEWAY_TOKEN: 'example-domain-only-token',
  ANTIFRAUD_ICA_DOMAIN_LOOKUP_SCOPES_JSON: JSON.stringify([{ jurisdiction: 'CA-BC', sector: 'animal-care' }]),
}

test('starts a lookup-only Test Network ICA and checks the current registry without host admission credentials', async t => {
  const query = { jurisdiction: 'CA-BC', sector: 'animal-care', domain: 'clinic.example.test' }
  const scope = { network: 'test-network', jurisdiction: query.jurisdiction, sector: query.sector }
  const identifier = { scheme: 'BN', value: '987654321' }
  const verifiedUntil = new Date(Date.now() + 60_000).toISOString()
  const calls = []
  let registryActive = true
  const api = await listening(t, async (url, init) => {
    const operation = new URL(url).pathname.split('/').at(-1)
    calls.push(operation)
    assert.equal(init.headers.authorization, 'Bearer ' + domainOnly.ANTIFRAUD_ICA_ADMISSION_PROVIDER_TOKEN)
    if (operation === 'verified-organization-by-domain') {
      assert.deepEqual(JSON.parse(init.body), { ...scope, domain: query.domain })
      return Response.json({
        ...scope, domain: query.domain, identifier, active: true, domainControlVerified: true,
        organizationDid: 'did:web:clinic.example.test', verifiedAt: new Date().toISOString(), verifiedUntil,
      })
    }
    assert.equal(operation, 'registry')
    assert.deepEqual(JSON.parse(init.body), { ...scope, identifier })
    return Response.json({ identifier, active: registryActive, sourceUrl: 'https://registry.example/organization', checkedAt: new Date().toISOString() })
  }, domainOnly)
  const token = domainOnly.ANTIFRAUD_ICA_DOMAIN_LOOKUP_GATEWAY_TOKEN
  assert.equal((await api.health()).status, 200)
  assert.equal((await api.verify(request, { ...auth, authorization: 'Bearer ' + token })).status, 401)
  assert.equal((await api.resolveDomain(query, env.ANTIFRAUD_ICA_ADMISSION_PROVIDER_TOKEN)).status, 401)
  assert.equal((await api.resolveDomain({ ...query, sector: 'health-care' }, token)).status, 404)
  assert.equal((await api.resolveDomain({ ...query, jurisdiction: 'CA-AB' }, token)).status, 404)
  assert.deepEqual(calls, [])
  const resolved = await api.resolveDomain(query, token)
  assert.equal(resolved.status, 200)
  assert.equal(resolved.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await resolved.json(), { ...query, network: 'test-network', organizationDid: 'did:web:clinic.example.test', verifiedUntil })
  assert.deepEqual(calls.splice(0), ['verified-organization-by-domain', 'registry'])
  const constrained = await api.resolveDomain({ ...query, identifier }, token)
  assert.equal(constrained.status, 200)
  assert.deepEqual(await constrained.json(), {
    ...query, identifier, network: 'test-network', organizationDid: 'did:web:clinic.example.test', verifiedUntil,
  })
  assert.deepEqual(calls.splice(0), ['verified-organization-by-domain', 'registry'])

  assert.equal((await api.resolveDomain({ ...query, identifier: { ...identifier, value: '123456789' } }, token)).status, 404)
  assert.deepEqual(calls.splice(0), ['verified-organization-by-domain'])
  assert.equal((await api.resolveDomain({ ...query, identifier: { ...identifier, issuer: 'untrusted' } }, token)).status, 400)
  assert.deepEqual(calls, [])
  registryActive = false
  assert.equal((await api.resolveDomain(query, token)).status, 404)
  assert.deepEqual(calls, ['verified-organization-by-domain', 'registry'])
})

test('rejects missing lookup authorization, invalid scopes and mixed admission settings in lookup-only mode', () => {
  for (const override of [
    { ANTIFRAUD_DEPLOYMENT_STAGE: 'network' },
    { ANTIFRAUD_ICA_DOMAIN_LOOKUP_GATEWAY_TOKEN: '' },
    { ANTIFRAUD_ICA_DOMAIN_LOOKUP_GATEWAY_TOKEN: domainOnly.ANTIFRAUD_ICA_ADMISSION_PROVIDER_TOKEN },
    { ANTIFRAUD_ICA_DOMAIN_LOOKUP_SCOPES_JSON: '[]' },
    { ANTIFRAUD_ICA_DOMAIN_LOOKUP_SCOPES_JSON: '[{"jurisdiction":"CA-BC","sector":"animal-care","method":"official-contact"}]' },
    { ANTIFRAUD_ICA_DOMAIN_LOOKUP_SCOPES_JSON: '[{"jurisdiction":"CA-BC","sector":"animal-care"},{"jurisdiction":"CA-BC","sector":"animal-care"}]' },
    { ANTIFRAUD_ICA_ADMISSION_GATEWAY_TOKEN: env.ANTIFRAUD_ICA_ADMISSION_GATEWAY_TOKEN },
    { ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON: env.ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON },
  ]) {
    assert.throws(() => createIcaTestNetworkAdmissionServer({ ...domainOnly, ...override }))
  }
  assert.throws(() => createIcaTestNetworkAdmissionServer({ ...env, ANTIFRAUD_ICA_TEST_NETWORK_MODE: 'other' }))
})

test('resolves current organization domain evidence for an authorized index without an admission application', async t => {
  const settings = {
    ...env,
    ANTIFRAUD_ICA_DOMAIN_LOOKUP_GATEWAY_TOKEN: 'example-domain-lookup-token',
    ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON: JSON.stringify([
      { jurisdiction: 'CA-BC', sector: 'health-care', method: 'official-contact' },
    ]),
  }
  const organization = { scheme: 'BN', value: '123456789' }
  const scope = { network: 'test-network', jurisdiction: 'CA-BC', sector: 'health-care' }
  const domain = 'hospital.example'
  const confirmation = {
    ...scope, domain, active: true, domainControlVerified: true, identifier: organization,
    organizationDid: 'did:web:hospital.example',
    verifiedAt: new Date(Date.now() - 60_000).toISOString(), verifiedUntil: new Date(Date.now() + 60_000).toISOString(),
  }
  let domainRecord = confirmation
  let registryActive = true
  let registryUnavailable = false
  const calls = []
  const server = createIcaTestNetworkAdmissionServer(settings, async (url, init) => {
    const op = new URL(url).pathname.split('/').at(-1)
    assert.equal(init.headers.authorization, 'Bearer example-provider-bearer')
    assert.equal(init.redirect, 'error')
    calls.push(op)
    if (op === 'verified-organization-by-domain') return Response.json(domainRecord)
    assert.equal(op, 'registry')
    assert.deepEqual(JSON.parse(init.body), { ...scope, identifier: organization })
    if (registryUnavailable) return new Response(null, { status: 503 })
    await new Promise(resolve => setTimeout(resolve, 5))
    return Response.json({ identifier: organization, active: registryActive, sourceUrl: 'https://registry.example/org', checkedAt: new Date().toISOString() })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const lookup = (body, token = 'example-domain-lookup-token') => fetch(
    `http://127.0.0.1:${server.address().port}/organization-domains/resolve`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify(body),
    },
  )
  const query = { jurisdiction: scope.jurisdiction, sector: scope.sector, domain }

  assert.equal((await lookup(query, 'example-gateway-bearer')).status, 401)
  assert.equal((await lookup({ ...query, domain: 'doctor@hospital.example' })).status, 400)
  assert.equal((await lookup({ ...query, jurisdiction: 'CA-ON' })).status, 404)
  assert.equal((await lookup({ ...query, hostedTenant: 'some-tenant' })).status, 400)
  assert.deepEqual(calls, [])

  const resolved = await lookup(query)
  assert.equal(resolved.status, 200)
  assert.equal(resolved.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await resolved.json(), { ...scope, domain, organizationDid: confirmation.organizationDid, verifiedUntil: confirmation.verifiedUntil })
  assert.deepEqual(calls.splice(0), ['verified-organization-by-domain', 'registry'])

  for (const record of [
    { ...confirmation, domain: 'sub.hospital.example' },
    { ...confirmation, jurisdiction: 'CA-ON' },
    { ...confirmation, sector: 'animal-care' },
    { ...confirmation, network: 'network' },
    { ...confirmation, active: false },
    { ...confirmation, domainControlVerified: false },
    { ...confirmation, verifiedUntil: confirmation.verifiedAt },
  ]) {
    domainRecord = record
    assert.equal((await lookup(query)).status, 404)
    assert.deepEqual(calls.splice(0), ['verified-organization-by-domain'])
  }

  domainRecord = confirmation
  registryActive = false
  assert.equal((await lookup(query)).status, 404)
  assert.deepEqual(calls.splice(0), ['verified-organization-by-domain', 'registry'])
  registryUnavailable = true
  assert.equal((await lookup(query)).status, 503)
  assert.deepEqual(calls, ['verified-organization-by-domain', 'registry'])
})

test('reads completed verification per sector without granting a host or tenant', async t => {
  const jurisdiction = 'CA-BC'
  const network = 'test-network'
  const domain = 'clinic.example.test'
  const domainToken = 'example-domain-lookup-token'
  const sectorRecords = new Map([
    ['health-care', { identifier: { scheme: 'BN', value: '123456789' }, did: 'did:web:health.clinic.example.test' }],
    ['animal-care', { identifier: { scheme: 'BN', value: '987654321' }, did: 'did:web:vet.clinic.example.test' }],
  ])
  const recordedEvidence = new Map()
  const verifiedUntil = new Date(Date.now() + 60_000).toISOString()
  const api = await listening(t, async (url, init) => {
    const operation = new URL(url).pathname.split('/').at(-1)
    const input = JSON.parse(init.body)
    const record = sectorRecords.get(input.sector)
    const scope = { jurisdiction, sector: input.sector, network }
    assert.ok(record)
    assert.deepEqual({ jurisdiction: input.jurisdiction, sector: input.sector, network: input.network }, scope)
    if (operation === 'verified-organization-by-domain') {
      assert.equal(input.domain, domain)
      if (!recordedEvidence.has(input.sector)) return new Response(null, { status: 404 })
      return Response.json({ ...scope, domain, identifier: record.identifier, organizationDid: record.did,
        active: true, domainControlVerified: true, verifiedAt: new Date(Date.now() - 1000).toISOString(), verifiedUntil })
    }
    assert.deepEqual(input.identifier, record.identifier)
    const observation = { identifier: record.identifier, active: true,
      sourceUrl: 'https://registry.example.test/entry', checkedAt: new Date().toISOString() }
    if (operation === 'registry') return Response.json(observation)
    if (operation === 'directory') return Response.json({ ...scope, ...observation })
    if (operation === 'proof') {
      assert.equal(input.method, 'official-contact')
      if (input.proofReference !== `urn:example:confirmed-official-contact:${input.sector}`) return new Response(null, { status: 404 })
      return Response.json({ identifier: record.identifier, proofReference: input.proofReference, reference: `urn:example:verified:${input.sector}` })
    }
    assert.equal(operation, 'evidence')
    assert.ok(input.checks.includes('regional-marketplace-entry'))
    recordedEvidence.set(input.sector, input)
    return new Response(null, { status: 201 })
  }, {
    ...env,
    ANTIFRAUD_ICA_DOMAIN_LOOKUP_GATEWAY_TOKEN: domainToken,
    ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON: JSON.stringify([...sectorRecords.keys()].map(sector => ({ jurisdiction, sector, method: 'official-contact' }))),
  })
  const resolve = (sector, region = jurisdiction) => api.resolveDomain({ domain, sector, jurisdiction: region }, domainToken)
  for (const [sector, record] of sectorRecords) {
    assert.equal((await resolve(sector)).status, 404)
    const candidate = { network, jurisdiction, sector, identifier: record.identifier }
    assert.equal((await api.verify({ ...candidate, proofReference: 'urn:example:pending-contact' })).status, 422)
    assert.equal((await resolve(sector)).status, 404)
    const verified = await api.verify({ ...candidate, proofReference: `urn:example:confirmed-official-contact:${sector}` })
    assert.equal(verified.status, 200)
    const resolved = await resolve(sector)
    assert.equal(resolved.status, 200)
    assert.deepEqual(await resolved.json(), { jurisdiction, network, sector, domain, organizationDid: record.did, verifiedUntil })
    assert.equal((await resolve(sector, 'CA-ON')).status, 404)
  }
})
