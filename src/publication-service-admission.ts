import { buildAuthorityDidWeb } from 'antifraud-data-utils-ts/organization-identity'
import { computeRfc7638JwkThumbprint } from 'antifraud-data-utils-ts/jwk-thumbprints'
import type { OrganizationLegalIdentifier } from './organization-admission-verifier.js'
import { ICA_NETWORK_KINDS, type IcaNetworkKind } from './portable/network-kind.js'

const publicationSource = 'urn:antifraud:service:publication-source:v1'
const publicationReceiver = 'urn:antifraud:service:publication-event-receiver:v1'
const capabilities = [publicationSource, publicationReceiver] as const
const didWeb = /^did:web:[a-z0-9.-]+(?:%3A[0-9]{1,5})?(?::[A-Za-z0-9._-]+)*$/u
const fragment = /^[A-Za-z0-9._-]{1,96}$/u
const publicKeyFields = new Set(['alg', 'crv', 'e', 'key_ops', 'kid', 'kty', 'n', 'pub', 'use', 'x', 'y'])

export type PublicationServiceQuery = Readonly<{
  network: IcaNetworkKind
  jurisdiction: string
  sector: string
  serviceDid: string
  capability: typeof capabilities[number]
}>

type RecordValue = Record<string, unknown>
const object = (value: unknown): RecordValue | undefined =>
  value && typeof value === 'object' && !Array.isArray(value) ? value as RecordValue : undefined

export function parsePublicationServiceQuery(body: RecordValue): PublicationServiceQuery {
  const {network, jurisdiction, sector, serviceDid, capability} = body
  if (Object.keys(body).length !== 5 || !ICA_NETWORK_KINDS.includes(network as IcaNetworkKind)
    || typeof jurisdiction !== 'string' || !/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(jurisdiction)
    || typeof sector !== 'string' || sector.length > 80 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(sector)
    || typeof serviceDid !== 'string' || serviceDid.length > 256 || !didWeb.test(serviceDid)
    || !capabilities.includes(capability as PublicationServiceQuery['capability'])) {
    throw new TypeError('Invalid publication service selector')
  }
  return {network:network as IcaNetworkKind, jurisdiction, sector, serviceDid, capability:capability as PublicationServiceQuery['capability']}
}

function httpsUrl(value: unknown): URL | undefined {
  if (typeof value !== 'string' || value !== value.trim() || value.length > 1024) return undefined
  const url = URL.parse(value)
  return url?.protocol === 'https:' && url.href === value && !url.username && !url.password
    && !url.search && !url.hash ? url : undefined
}

function bindingId(id: unknown, serviceDid: string): id is string {
  return typeof id === 'string' && id.startsWith(serviceDid + '#')
    && fragment.test(id.slice(serviceDid.length + 1))
}

function publicKey(input: unknown): RecordValue | undefined {
  const value = object(input)
  return value && Object.keys(value).every(field => publicKeyFields.has(field)) ? value : undefined
}

function signingKey(input: unknown): RecordValue | undefined {
  const value = publicKey(input)
  if (!value || Object.entries(value).some(([field, member]) => field !== 'key_ops'
      && (typeof member !== 'string' || !member.length || member.length > 8192))
    || (value.use !== undefined && value.use !== 'sig')
    || (value.key_ops !== undefined && (!Array.isArray(value.key_ops)
      || value.key_ops.length !== 1 || value.key_ops[0] !== 'verify'))) return undefined
  const {kty, crv, alg} = value
  const supported = (candidate: readonly string[]) => alg === undefined || (typeof alg === 'string' && candidate.includes(alg))
  if (kty === 'EC') {
    if (crv === 'P-256' && supported(['ES256']) || crv === 'P-384' && supported(['ES384'])
      || crv === 'P-521' && supported(['ES512'])) return value
  }
  if (kty === 'OKP' && ((crv === 'Ed25519' && supported(['EdDSA', 'Ed25519']))
    || (crv === 'Ed448' && supported(['EdDSA', 'Ed448'])))) return value
  if (kty === 'RSA' && supported(['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'])) return value
  if (kty === 'AKP' && typeof alg === 'string' && ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'].includes(alg)) return value
  return undefined
}

function stamp(value: unknown): number {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(value)) return NaN
  const date = new Date(value)
  return Number.isFinite(date.getTime()) && date.toISOString() === value ? date.getTime() : NaN
}

/** Validates the current approval and its hosted artifacts returned by the trusted authority adapter. */
export function readVerifiedPublicationService(
  facts: unknown, query: PublicationServiceQuery, now: number,
) {
  const body = object(facts)
  const approval = object(body?.approval)
  const observation = object(body?.observation)
  if (!approval || !observation || Object.entries(query).some(([name, value]) => approval[name] !== value)
    || approval.active !== true || approval.originVerified !== true
    || typeof approval.credentialReference !== 'string'
    || !/^(?:urn|did):[^\s]{1,500}$/u.test(approval.credentialReference)
    || !(stamp(approval.verifiedFrom) <= now && now < stamp(approval.verifiedUntil))) return undefined

  const origin = typeof approval.origin === 'string' ? httpsUrl(approval.origin + '/') : undefined
  const endpoint = httpsUrl(approval.endpoint)
  const catalogUrl = httpsUrl(approval.catalogUrl)
  const jwksUrl = httpsUrl(approval.jwksUrl)
  if (!origin || origin.pathname !== '/' || !endpoint || !catalogUrl || !bindingId(approval.serviceId, query.serviceDid)
    || endpoint.origin !== origin.origin || catalogUrl.origin !== origin.origin
    || observation.catalogUrl !== catalogUrl.href
    || ((approval.jwksUrl !== undefined || observation.jwks !== undefined || observation.jwksUrl !== undefined)
      && (!jwksUrl || jwksUrl.origin !== origin.origin || observation.jwksUrl !== jwksUrl.href))) return undefined

  const authority = buildAuthorityDidWeb({authority:origin.origin})
  const {serviceDid} = query
  if (serviceDid !== authority && !serviceDid.startsWith(authority + ':')) return undefined
  const path = serviceDid.slice(authority.length + 1).split(':')
  if (path.some(part => part === '.' || part === '..')) return undefined
  const didDocumentUrl = origin.origin + (serviceDid === authority ? '/.well-known' : '/' + path.join('/')) + '/did.json'
  const document = object(observation.didDocument)
  if (observation.didDocumentUrl !== didDocumentUrl || document?.id !== serviceDid || !Array.isArray(document.service)) return undefined
  const didServices = document.service.map(object).filter(service => service?.id === approval.serviceId)
  const serviceType = query.capability === publicationSource ? 'PublicationSource' : 'PublicationEventReceiver'
  if (didServices.length !== 1 || didServices[0]?.type !== serviceType || didServices[0]?.serviceEndpoint !== endpoint.href) return undefined
  const catalog = object(observation.catalog)
  if (catalog?.['@id'] !== catalogUrl.href || catalog['@type'] !== 'dcat:Catalog' || !Array.isArray(catalog['dcat:service'])) return undefined
  const services = catalog['dcat:service'].map(object).filter(service => service?.['@id'] === approval.serviceId)
  const service = services[0]
  if (services.length !== 1 || service?.['@type'] !== 'dcat:DataService'
    || object(service['dcterms:publisher'])?.['@id'] !== serviceDid
    || object(service['dcterms:conformsTo'])?.['@id'] !== query.capability
    || service['dcat:endpointURL'] !== endpoint.href) return undefined

  const signingKeys = readSigningKeys(approval.signingKeys, document, object(observation.jwks), Boolean(jwksUrl), serviceDid)
  const keys = query.capability === publicationSource ? signingKeys
    : signingKeys?.map(({id, thumbprint}) => ({id, thumbprint}))
  const identifier = object(approval.identifier)
  if (!keys || typeof identifier?.scheme !== 'string' || !identifier.scheme.trim()
    || typeof identifier.value !== 'string' || !identifier.value.trim()) return undefined
  return {
    ...query, origin:origin.origin, endpoint:endpoint.href, catalogUrl:catalogUrl.href, didDocumentUrl,
    ...(jwksUrl ? {jwksUrl:jwksUrl.href} : {}), signingKeys:keys, credentialReference:approval.credentialReference,
    identifier:{scheme:identifier.scheme, value:identifier.value} satisfies OrganizationLegalIdentifier,
    verifiedUntil:new Date(stamp(approval.verifiedUntil)).toISOString(),
  }
}

function readSigningKeys(approved: unknown, document: RecordValue, jwks: RecordValue | undefined, requireJwks: boolean, serviceDid: string) {
  if (!Array.isArray(approved) || !approved.length || approved.length > 16
    || !Array.isArray(document.verificationMethod) || !Array.isArray(document.assertionMethod)) return undefined
  if (requireJwks && (!Array.isArray(jwks?.keys) || !jwks.keys.every(publicKey))) return undefined
  const methods = document.verificationMethod.map(object)
  const advertisedKeys = Array.isArray(jwks?.keys) ? jwks.keys.map(object) : []
  const ids = new Set<string>()
  const kids = new Set<string>()
  const result = []
  for (const raw of approved) {
    const key = object(raw)
    const id = key?.id
    const thumbprint = key?.thumbprint
    if (!bindingId(id, serviceDid) || ids.has(id) || typeof thumbprint !== 'string'
      || !/^[A-Za-z0-9_-]{43}$/u.test(thumbprint) || !document.assertionMethod.includes(id)) return undefined
    const matches = methods.filter(method => method?.id === id)
    const method = matches[0]
    const jwk = signingKey(method?.publicKeyJwk)
    if (matches.length !== 1 || method?.controller !== serviceDid || !jwk) return undefined
    const kid = jwk.kid ?? id.slice(serviceDid.length + 1)
    if (typeof kid !== 'string' || !/^[^\s\p{Cc}\p{Bidi_Control}]{1,256}$/u.test(kid) || kids.has(kid)) return undefined
    let algorithm = jwk.alg
    try {
      if (computeRfc7638JwkThumbprint(jwk) !== thumbprint) return undefined
      if (requireJwks) {
        const matching = advertisedKeys.filter(value => value?.kid === kid)
        const published = signingKey(matching[0])
        if (matching.length !== 1 || !published || (published.alg && algorithm && published.alg !== algorithm)
          || computeRfc7638JwkThumbprint(published) !== thumbprint) return undefined
        algorithm ??= published.alg
      }
    } catch { return undefined }
    ids.add(id)
    kids.add(kid)
    result.push({id, thumbprint, publicJwk:{...jwk, kid, ...(algorithm === undefined ? {} : {alg:algorithm})}})
  }
  return result
}
