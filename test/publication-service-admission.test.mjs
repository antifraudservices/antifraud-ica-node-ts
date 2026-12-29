// Flow contract: an authorized host resolves a current publication service by DID and network scope; ICA checks the legal operator and exact origin, endpoint, DID keys, JWKS and DCAT capability before disclosure. A verified source provides the uniquely bound public key used to authenticate lifecycle events.
import assert from 'node:assert/strict'
import {generateKeyPairSync, sign} from 'node:crypto'
import {verifyPinnedDetachedJws} from 'antifraud-data-utils-ts/clearing-house'
import {once} from 'node:events'
import test from 'node:test'
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints'
import {createIcaLocalNetworkAdmissionServer, createIcaTestNetworkAdmissionServer} from '../dist/index.js'

const receiverDid = 'did:web:receiver.example.invalid:notice-bff'
const origin = 'https://receiver.example.invalid'
const endpoint = origin + '/events'
const catalogUrl = origin + '/catalog.jsonld'
const jwksUrl = origin + '/jwks.json'
const capability = 'urn:antifraud:service:publication-event-receiver:v1'
const serviceId = receiverDid + '#events'
const methodId = receiverDid + '#signing'
const identifier = {scheme:'BN', value:'synthetic-receiver'}
const keyPair = generateKeyPairSync('ec', {namedCurve:'P-256'})
const key = {...keyPair.publicKey.export({format:'jwk'}), kid:'signing', alg:'ES256', use:'sig'}
const approvedKey = {id:methodId, thumbprint:computeRfc7638JwkThumbprint(key)}
const lookupSecret = 'synthetic-service-lookup-token'
const providerSecret = 'synthetic-admission-provider-token'
const verifiedFrom = new Date(Date.now() - 60_000).toISOString()
const verifiedUntil = new Date(Date.now() + 3600_000).toISOString()

async function start(t, network, mutate = () => {}, approvedCapability = capability) {
  const query = {network, jurisdiction:'CA-BC', sector:'health-care', serviceDid:receiverDid, capability:approvedCapability}
  const approval = {
    ...query, active:true, originVerified:true, credentialReference:'urn:example:approved-service',
    identifier, origin, endpoint, catalogUrl, serviceId, jwksUrl, signingKeys:[approvedKey], verifiedFrom, verifiedUntil,
  }
  const observation = {
    didDocumentUrl:origin + '/notice-bff/did.json', catalogUrl, jwksUrl,
    didDocument:{
      id:receiverDid,
      verificationMethod:[{id:methodId, controller:receiverDid, type:'JsonWebKey2020', publicKeyJwk:key}],
      assertionMethod:[methodId],
      service:[{id:serviceId, type:approvedCapability === capability ? 'PublicationEventReceiver' : 'PublicationSource', serviceEndpoint:endpoint}],
    },
    jwks:{keys:[key]},
    catalog:{
      '@id':catalogUrl, '@type':'dcat:Catalog',
      'dcat:service':[{'@id':serviceId, '@type':'dcat:DataService', 'dcat:endpointURL':endpoint,
        'dcterms:publisher':{'@id':receiverDid}, 'dcterms:conformsTo':{'@id':approvedCapability}}],
    },
  }
  const calls = []
  let operatorActive = true
  const settings = {
    ANTIFRAUD_DEPLOYMENT_STAGE:network,
    ...(network === 'local-network' ? {ANTIFRAUD_NETWORK_KIND:network} : {}),
    ANTIFRAUD_ICA_ADMISSION_HOST_DID:'did:web:host.example.invalid',
    ANTIFRAUD_ICA_ADMISSION_GATEWAY_TOKEN:'synthetic-organization-admission-token',
    ANTIFRAUD_ICA_ADMISSION_PROVIDER_URL:'https://approval.example.invalid/ica/',
    ANTIFRAUD_ICA_ADMISSION_PROVIDER_TOKEN:providerSecret,
    ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON:JSON.stringify([{jurisdiction:query.jurisdiction, sector:query.sector, method:'official-contact'}]),
    ANTIFRAUD_ICA_SERVICE_ADMISSION_LOOKUP_TOKEN:lookupSecret,
  }
  const server = (network === 'local-network' ? createIcaLocalNetworkAdmissionServer : createIcaTestNetworkAdmissionServer)(
    settings, async (url, init) => {
      assert.equal(new URL(url).origin, 'https://approval.example.invalid')
      assert.equal(init.redirect, 'error')
      assert.equal(init.headers.authorization, `Bearer ${providerSecret}`)
      const path = new URL(url).pathname
      calls.push({path, body:JSON.parse(init.body)})
      if (path.endsWith('/verified-publication-service')) {
        const facts = structuredClone({approval, observation})
        mutate(facts)
        return Response.json(facts)
      }
      assert.equal(path, '/ica/registry')
      return Response.json({identifier, active:operatorActive, sourceUrl:'https://registry.example.invalid/', checkedAt:verifiedFrom})
    },
  )
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const resolve = (body = query, token = lookupSecret) => fetch(
    `http://127.0.0.1:${server.address().port}/publication-services/resolve`, {
      method:'POST', headers:{authorization:`Bearer ${token}`, 'content-type':'application/json'},
      body:JSON.stringify(body),
    },
  )
  return {query, resolve, calls, revokeOperator() { operatorActive = false }}
}

test('ICA resolves an active exact receiver in both verified network profiles', async t => {
  for (const network of ['local-network', 'test-network']) {
    const {query, resolve, calls} = await start(t, network)
    assert.equal((await resolve(query, 'untrusted')).status, 401)
    assert.equal((await resolve({...query, network:network === 'local-network' ? 'test-network' : 'local-network'})).status, 404)
    assert.equal((await resolve({...query, endpoint:'https://untrusted.example.invalid/'})).status, 400)
    assert.equal(calls.length, 0)
    const response = await resolve()
    assert.equal(response.status, 200)
    assert.equal(response.headers.get('cache-control'), 'no-store')
    assert.deepEqual(await response.json(), {
      ...query, origin, endpoint, catalogUrl, didDocumentUrl:origin + '/notice-bff/did.json', jwksUrl,
      signingKeys:[approvedKey], credentialReference:'urn:example:approved-service', identifier, verifiedUntil,
    })
    assert.deepEqual(calls.map(call => call.path), ['/ica/verified-publication-service','/ica/registry'])
  }
})

test('ICA distinguishes a publication host from a receiver and rechecks the legal operator', async t => {
  const {query, resolve, revokeOperator} = await start(t, 'test-network', undefined, 'urn:antifraud:service:publication-source:v1')
  assert.equal((await resolve({...query, capability})).status, 404)
  const response = await resolve()
  assert.equal(response.status, 200)
  const trustedSource = await response.json()
  assert.deepEqual(trustedSource.signingKeys, [{...approvedKey, publicJwk:key}])
  const eventBytes = Buffer.from(JSON.stringify({jsonapi:{version:'1.1'},data:[{type:'publication-event',id:'example'}]}))
  const protectedHeader = Buffer.from(JSON.stringify({alg:'ES256',kid:key.kid,b64:false,crit:['b64']})).toString('base64url')
  const detachedProof = protectedHeader + '..' + sign('sha256',
    Buffer.concat([Buffer.from(protectedHeader + '.'), eventBytes]),
    {key:keyPair.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')
  await verifyPinnedDetachedJws(eventBytes, detachedProof, trustedSource.signingKeys[0].publicJwk)
  await assert.rejects(() => verifyPinnedDetachedJws(Buffer.concat([eventBytes, Buffer.from(' ')]), detachedProof,
    trustedSource.signingKeys[0].publicJwk))
  revokeOperator()
  assert.equal((await resolve()).status, 404)
})

test('ICA rejects oversized evidence from the service approval provider', async t => {
  const {resolve, calls} = await start(t, 'test-network', facts => { facts.padding = 'x'.repeat(524_289) })
  const response = await resolve()
  assert.equal(response.status, 502)
  assert.equal(calls.length, 1)
})

test('ICA withholds altered or revoked service credentials and inconsistent public artifacts', async t => {
  for (const mutate of [
    ({approval}) => { approval.active = false },
    ({approval}) => { approval.verifiedUntil = verifiedFrom },
    ({approval}) => { approval.endpoint = 'https://elsewhere.example.invalid/events' },
    ({approval}) => { approval.signingKeys[0].thumbprint = 'A'.repeat(43) },
    ({observation}) => { observation.didDocument.id = 'did:web:other.example.invalid' },
    ({observation}) => { observation.didDocument.verificationMethod[0].publicKeyJwk.d = 'private-material' },
    ({observation}) => { observation.didDocument.assertionMethod = [] },
    ({observation}) => { observation.jwks.keys = [{...key,kid:'different'}] },
    ({observation}) => { observation.jwks.keys = [{...key,use:'enc'}] },
    ({observation}) => { observation.catalog['dcat:service'][0]['dcat:endpointURL'] = origin + '/different' },
    ({observation}) => { observation.catalog['dcat:service'][0]['dcterms:conformsTo'] = {'@id':'urn:example:foreign-protocol'} },
  ]) {
    const {resolve, calls} = await start(t, 'test-network', mutate)
    const response = await resolve()
    assert.equal(response.status, 404)
    assert.deepEqual(await response.json(), {error:'not-found'})
    assert.equal(calls.length, 1)
  }
})


test('ICA rejects an ambiguous protected key identifier even when both approved DID methods have public keys', async t => {
  const {resolve, calls} = await start(t, 'test-network', ({approval, observation}) => {
    delete approval.jwksUrl
    delete observation.jwksUrl
    delete observation.jwks
    const otherMethodId = receiverDid + '#another-signing-method'
    const otherKey = {...key, ...generateKeyPairSync('ec', {namedCurve:'P-256'}).publicKey.export({format:'jwk'})}
    approval.signingKeys.push({id:otherMethodId, thumbprint:computeRfc7638JwkThumbprint(otherKey)})
    observation.didDocument.verificationMethod.push({id:otherMethodId, controller:receiverDid, publicKeyJwk:otherKey})
    observation.didDocument.assertionMethod.push(otherMethodId)
  }, 'urn:antifraud:service:publication-source:v1')
  assert.equal((await resolve()).status, 404)
  assert.equal(calls.length, 1)
})
