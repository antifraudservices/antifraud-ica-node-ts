import { createHash, timingSafeEqual } from 'node:crypto'
import { createIcaHttpServer, type OrganizationDomainLookup, type PublicationServiceLookup } from './credential-issuance-http.js'
import { OrganizationAdmissionError, OrganizationAdmissionVerifier, type OrganizationAdmissionCommand, type OrganizationAdmissionProfile } from './organization-admission-verifier.js'
import { normalizeSpanishOrganizationIdentifier } from './portable/spanish-organization-identifier.js'
import { readVerifiedPublicationService } from './publication-service-admission.js'


type Environment = Readonly<Record<string, string | undefined>>
type Scope = Readonly<{ jurisdiction: string; sector: string }>
type RegistryProfile = Pick<OrganizationAdmissionProfile, 'network' | 'jurisdiction' | 'sector' | 'normalizeIdentifier' | 'lookup'>
type ProviderProfile = Scope & Readonly<{
  method: OrganizationAdmissionProfile['method']
  acceptedTemplateVersion?: string
  signaturePolicyId?: string
}>

const methods: readonly string[] = ['pdf-certificate', 'organization-controller-vp', 'official-contact']
const digest = (value: string) => createHash('sha256').update(value).digest()
const unavailable = () => new OrganizationAdmissionError('organization_admission_provider_unavailable', 503)
const invalidResponse = () => new OrganizationAdmissionError('organization_admission_provider_invalid_response', 502)
const maximumAdmissionPdfBytes = 1024 * 1024

function isScope(value: unknown): value is Scope {
  if (!value || typeof value !== 'object') return false
  const { jurisdiction, sector } = value as Partial<Scope>
  return typeof jurisdiction === 'string' && /^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/.test(jurisdiction)
    && typeof sector === 'string' && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(sector)
}

function readDomainScopes(value: string | undefined): Scope[] {
  const parsed: unknown = JSON.parse(value || '[]')
  if (!Array.isArray(parsed) || !parsed.length || !parsed.every(row => isScope(row) && Object.keys(row).length === 2)
    || new Set(parsed.map(row => `${row.jurisdiction}/${row.sector}`)).size !== parsed.length) {
    throw new Error('Invalid ICA Test Network domain lookup scopes')
  }
  return parsed
}

function readProfiles(value: string | undefined): ProviderProfile[] {
  const parsed: unknown = JSON.parse(value || '[]')
  if (!Array.isArray(parsed) || !parsed.length || !parsed.every((row: ProviderProfile) =>
    isScope(row)
    && methods.includes(row.method)
    && (row.method !== 'pdf-certificate' || (typeof row.signaturePolicyId === 'string' && row.signaturePolicyId.trim()))
    && (row.acceptedTemplateVersion === undefined
      || (row.method === 'pdf-certificate' && typeof row.acceptedTemplateVersion === 'string' && row.acceptedTemplateVersion.trim() === row.acceptedTemplateVersion && row.acceptedTemplateVersion)),
  )) throw new Error('Invalid ICA Test Network admission profiles')
  return parsed
}

function readIdentifier(value: unknown): { scheme: string; value: string } | undefined {
  if (!value || typeof value !== 'object') return undefined
  const record = value as Record<string, unknown>
  return typeof record.scheme === 'string' && typeof record.value === 'string'
    ? { scheme: record.scheme, value: record.value } : undefined
}

function readObservation(value: Record<string, unknown> | undefined) {
  if (!value) return undefined
  const identifier = readIdentifier(value.identifier)
  if (!identifier || typeof value.active !== 'boolean' || typeof value.sourceUrl !== 'string' || typeof value.checkedAt !== 'string') {
    throw invalidResponse()
  }
  return { identifier, active: value.active, sourceUrl: value.sourceUrl, checkedAt: value.checkedAt }
}

async function readProviderBytes(response: Response, mediaType: string, maximumBytes: number) {
  const reader = response.body?.getReader()
  if (!reader || response.headers.get('content-type')?.split(';')[0]?.trim() !== mediaType) throw invalidResponse()
  const chunks: Uint8Array[] = []
  let length = 0
  try {
    for (;;) {
      const next = await reader.read()
      if (next.done) return Buffer.concat(chunks, length)
      length += next.value.byteLength
      if (length > maximumBytes) {
        await reader.cancel()
        throw invalidResponse()
      }
      chunks.push(next.value)
    }
  } finally {
    reader.releaseLock()
  }
}

export function createIcaTestNetworkAdmissionServer(environment: Environment, transport: typeof fetch = fetch) {
  return createIcaAdmissionServer(environment, transport, 'test-network', environment.ANTIFRAUD_ICA_TEST_NETWORK_MODE ?? 'admission')
}

export function createIcaLocalNetworkAdmissionServer(environment: Environment, transport: typeof fetch = fetch) {
  if (environment.ANTIFRAUD_NETWORK_KIND !== 'local-network' || environment.ANTIFRAUD_ICA_TEST_NETWORK_MODE !== undefined) {
    throw new Error('Invalid ICA Local Network provider configuration')
  }
  return createIcaAdmissionServer(environment, transport, 'local-network', 'admission')
}

function createIcaAdmissionServer(
  environment: Environment,
  transport: typeof fetch,
  network: 'test-network' | 'local-network',
  mode: string,
) {
  if (mode !== 'admission' && mode !== 'domain-lookup') throw new Error('Invalid ICA Test Network mode')
  const hostDid = environment.ANTIFRAUD_ICA_ADMISSION_HOST_DID?.trim()
  const gatewayToken = environment.ANTIFRAUD_ICA_ADMISSION_GATEWAY_TOKEN?.trim()
  const providerToken = environment.ANTIFRAUD_ICA_ADMISSION_PROVIDER_TOKEN?.trim()
  const domainLookupToken = environment.ANTIFRAUD_ICA_DOMAIN_LOOKUP_GATEWAY_TOKEN?.trim()
  if (domainLookupToken && (/\s/u.test(domainLookupToken) || domainLookupToken === gatewayToken || domainLookupToken === providerToken)) {
    throw new Error('Invalid ICA organization domain lookup credential')
  }
  const provider = URL.parse(environment.ANTIFRAUD_ICA_ADMISSION_PROVIDER_URL || '')
  const documentUrl = environment.ANTIFRAUD_ICA_ADMISSION_DOCUMENT_URL?.trim()
  const documentToken = environment.ANTIFRAUD_ICA_ADMISSION_DOCUMENT_TOKEN?.trim()
  const publicationLookupToken = environment.ANTIFRAUD_ICA_SERVICE_ADMISSION_LOOKUP_TOKEN?.trim()
  if (publicationLookupToken && (/\s/u.test(publicationLookupToken)
    || [gatewayToken, providerToken, domainLookupToken, documentToken].includes(publicationLookupToken))) {
    throw new Error('Invalid ICA publication service lookup credential')
  }
  const documentEndpoint = URL.parse(documentUrl || '')
  if (environment.ANTIFRAUD_DEPLOYMENT_STAGE !== network || !providerToken || /\s/.test(providerToken)
    || provider?.protocol !== 'https:' || provider.username || provider.password || provider.search || provider.hash) {
    throw new Error(`Invalid ICA ${network} provider configuration`)
  }
  if ((documentUrl || documentToken) && (!documentToken || /\s/.test(documentToken) || documentEndpoint?.protocol !== 'https:'
    || documentEndpoint.username || documentEndpoint.password || documentEndpoint.search || documentEndpoint.hash)) {
    throw new Error('Invalid ICA admission document source configuration')
  }
  provider.pathname = `${provider.pathname.replace(/\/+$/, '')}/`
  const providerBase = provider.href

  async function call(operation: string, payload: unknown): Promise<Record<string, unknown> | undefined> {
    let response: Response
    try {
      response = await transport(new URL(operation, providerBase), {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
        headers: { authorization: `Bearer ${providerToken}`, 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      })
    } catch {
      throw unavailable()
    }
    if (operation !== 'evidence' && response.status === 404) return undefined
    if (operation === 'evidence' && [200, 201, 204].includes(response.status)) return undefined
    if (response.status === 429 || response.status >= 500) throw unavailable()
    if (response.status !== 200) throw invalidResponse()
    let data: unknown
    try {
      data = operation === 'verified-publication-service'
        ? JSON.parse((await readProviderBytes(response, 'application/json', 512 * 1024)).toString('utf8'))
        : await response.json()
    } catch { throw invalidResponse() }
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw invalidResponse()
    return data as Record<string, unknown>
  }

  async function fetchApplicationPdf(input: OrganizationAdmissionCommand): Promise<Buffer | undefined> {
    const expectedHash = /^urn:sha256:([a-f0-9]{64})$/.exec(input.proofReference)?.[1]
    if (!documentEndpoint || !documentToken || !input.admissionBinding || !expectedHash) return undefined
    let response: Response
    try {
      response = await transport(documentEndpoint, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
        headers: { authorization: `Bearer ${documentToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          ...input.admissionBinding, actorReference: input.actorReference, network: input.network,
          jurisdiction: input.jurisdiction, sector: input.sector, proofReference: input.proofReference,
        }),
      })
    } catch {
      throw unavailable()
    }
    if (response.status === 404) return undefined
    if (response.status !== 200) throw unavailable()
    const pdf = await readProviderBytes(response, 'application/pdf', maximumAdmissionPdfBytes)
    return createHash('sha256').update(pdf).digest('hex') === expectedHash ? pdf : undefined
  }

  function registryProfile({ jurisdiction, sector }: Scope): RegistryProfile {
    const scope = { network, jurisdiction, sector }
    return {
      ...scope,
      normalizeIdentifier: identifier => {
        if (jurisdiction.split('-')[0] === 'ES') return normalizeSpanishOrganizationIdentifier(identifier)
        const scheme = identifier.scheme.trim().toUpperCase()
        const value = identifier.value.trim()
        return scheme && value ? { scheme, value } : undefined
      },
      async lookup(identifier) {
        try { return readObservation(await call('registry', { ...scope, identifier })) }
        catch (error) { if (error instanceof OrganizationAdmissionError && error.status === 503) return 'unavailable'; throw error }
      },
    }
  }

  if (mode === 'domain-lookup') {
    if (!domainLookupToken || hostDid || gatewayToken || documentUrl || documentToken
      || environment.ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON) {
      throw new Error('Invalid ICA Test Network domain lookup configuration')
    }
    const profiles = readDomainScopes(environment.ANTIFRAUD_ICA_DOMAIN_LOOKUP_SCOPES_JSON).map(registryProfile)
    return createIcaHttpServer({
      organizationDomainLookup: organizationDomainLookup(domainLookupToken, profiles),
      ...(publicationLookupToken ? {publicationServiceLookup:publicationServiceLookup(publicationLookupToken, profiles)} : {}),
      async resolveActor() { return undefined },
    })
  }

  if (!hostDid || !/^did:web:[^\s]+$/.test(hostDid) || !gatewayToken || /\s/.test(gatewayToken)
    || environment.ANTIFRAUD_ICA_DOMAIN_LOOKUP_SCOPES_JSON) {
    throw new Error(`Invalid ICA ${network} admission configuration`)
  }
  const gatewayDigest = digest(gatewayToken)
  const profiles: OrganizationAdmissionProfile[] = readProfiles(environment.ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON).map(profile => {
    const registry = registryProfile(profile)
    const { network, jurisdiction, sector } = registry
    const scope = { network, jurisdiction, sector }
    return {
      ...profile, ...registry,
      async lookupCached(identifier) {
        try { return readObservation(await call('registry-cache', { ...scope, identifier })) }
        catch (error) { if (error instanceof OrganizationAdmissionError && error.status === 503) return undefined; throw error }
      },
      async verifyProof(input) {
        let pdf: Buffer | undefined
        if (documentEndpoint && profile.method === 'pdf-certificate') {
          pdf = await fetchApplicationPdf(input)
          if (!pdf) return undefined
        }
        const result = await call('proof', {
          ...input, method: profile.method, acceptedTemplateVersion: profile.acceptedTemplateVersion, signaturePolicyId: profile.signaturePolicyId,
          ...(pdf ? { pdfBase64: pdf.toString('base64') } : {}),
        })
        if (!result) return undefined
        const identifier = readIdentifier(result.identifier)
        if (result.proofReference !== input.proofReference || !identifier || typeof result.reference !== 'string' || !result.reference.trim()) return undefined
        const template = result.verifiedTemplate as Record<string, unknown> | undefined
        const verifiedTemplate = typeof template?.version === 'string' && template.requiredFieldsVerified === true
          && typeof template.documentSha256 === 'string'
          ? { version: template.version, requiredFieldsVerified: true as const, documentSha256: template.documentSha256 }
          : undefined
        return {
          identifier, reference: result.reference,
          ...(result.certificateValidation ? { certificateValidation: result.certificateValidation } : {}),
          ...(typeof result.controllerKeyThumbprint === 'string' ? { controllerKeyThumbprint: result.controllerKeyThumbprint } : {}),
          ...(verifiedTemplate ? { verifiedTemplate } : {}),
        }
      },
      async lookupSectorDirectory(identifier) {
        let result: Record<string, unknown> | undefined
        try { result = await call('directory', { ...scope, identifier }) }
        catch (error) { if (error instanceof OrganizationAdmissionError && error.status === 503) return 'unavailable'; throw error }
        const observation = readObservation(result)
        if (!result || !observation || typeof result.jurisdiction !== 'string' || typeof result.sector !== 'string') return undefined
        return { ...observation, jurisdiction: result.jurisdiction, sector: result.sector }
      },
    }
  })

  function organizationDomainLookup(token: string, profiles: readonly RegistryProfile[]): OrganizationDomainLookup {
    const lookupDigest = digest(token)
    return {
      authorize(request) {
        const bearer = /^Bearer ([^\s]+)$/iu.exec(request.headers.authorization || '')?.[1]
        return Boolean(bearer && timingSafeEqual(digest(bearer), lookupDigest))
      },
      async resolve(query) {
        const profile = profiles.find(candidate => candidate.jurisdiction === query.jurisdiction && candidate.sector === query.sector)
        if (!profile) return undefined
        const scope = { network: profile.network, jurisdiction: profile.jurisdiction, sector: profile.sector }
        const record = await call('verified-organization-by-domain', { ...scope, domain: query.domain })
        if (!record || record.active !== true || record.domainControlVerified !== true
          || record.domain !== query.domain || record.network !== scope.network
          || record.jurisdiction !== scope.jurisdiction || record.sector !== scope.sector
          || typeof record.organizationDid !== 'string' || !/^did:web:[a-z0-9.:%_-]{1,240}$/iu.test(record.organizationDid)
          || typeof record.verifiedAt !== 'string' || typeof record.verifiedUntil !== 'string') return undefined
        const now = Date.now()
        const start = Date.parse(record.verifiedAt)
        const end = Date.parse(record.verifiedUntil)
        if (!Number.isFinite(start) || !Number.isFinite(end) || start > now || now >= end) return undefined
        const verified = readIdentifier(record.identifier)
        const identifier = verified && profile.normalizeIdentifier(verified)
        if (!identifier) return undefined
        if (query.identifier) {
          const expected = profile.normalizeIdentifier(query.identifier)
          if (expected?.scheme !== identifier.scheme || expected.value !== identifier.value) return undefined
        }
        const observation = await profile.lookup(identifier)
        if (observation === 'unavailable') throw unavailable()
        if (observation?.active !== true) return undefined
        const observed = profile.normalizeIdentifier(observation.identifier)
        const source = URL.parse(observation.sourceUrl)
        const checkedAt = Date.parse(observation.checkedAt)
        const checkedNow = Date.now()
        if (observed?.scheme !== identifier.scheme || observed.value !== identifier.value
          || source?.protocol !== 'https:' || source.username || source.password
          || !Number.isFinite(checkedAt) || checkedAt > checkedNow || checkedNow >= end) return undefined
        return { ...query, network: scope.network, organizationDid: record.organizationDid, verifiedUntil: new Date(end).toISOString() }
      },
    }
  }

  function publicationServiceLookup(token: string, profiles: readonly RegistryProfile[]): PublicationServiceLookup {
    const lookupDigest = digest(token)
    return {
      authorize(request) {
        const bearer = /^Bearer ([^\s]+)$/iu.exec(request.headers.authorization || '')?.[1]
        return Boolean(bearer && timingSafeEqual(digest(bearer), lookupDigest))
      },
      async resolve(query) {
        const profile = profiles.find(candidate => candidate.network === query.network
          && candidate.jurisdiction === query.jurisdiction && candidate.sector === query.sector)
        if (!profile) return undefined
        const facts = await call('verified-publication-service', query)
        const approval = readVerifiedPublicationService(facts, query, Date.now())
        if (!approval) return undefined
        const identifier = profile.normalizeIdentifier(approval.identifier)
        if (!identifier) return undefined
        const observation = await profile.lookup(identifier)
        if (observation === 'unavailable') throw unavailable()
        if (!observation?.active) return undefined
        const observed = profile.normalizeIdentifier(observation.identifier)
        const source = URL.parse(observation.sourceUrl)
        const checkedAt = Date.parse(observation.checkedAt)
        const now = Date.now()
        if (observed?.scheme !== identifier.scheme || observed.value !== identifier.value
          || source?.protocol !== 'https:' || source.username || source.password
          || !Number.isFinite(checkedAt) || checkedAt > now || now >= Date.parse(approval.verifiedUntil)) return undefined
        return {...approval, identifier}
      },
    }
  }

  return createIcaHttpServer({
    ...(domainLookupToken ? { organizationDomainLookup: organizationDomainLookup(domainLookupToken, profiles) } : {}),
    ...(publicationLookupToken ? {publicationServiceLookup:publicationServiceLookup(publicationLookupToken, profiles)} : {}),
    organizationAdmissionVerifier: new OrganizationAdmissionVerifier({
      profiles,
      authorize: async command => command.admissionBinding?.hostDid === hostDid,
      saveEvidence: async evidence => { await call('evidence', evidence) },
    }, environment),
    async resolveActor(request) {
      const bearer = /^Bearer ([^\s]+)$/i.exec(request.headers.authorization || '')?.[1]
      const applicationId = request.headers['x-admission-application-id']
      const actorReference = request.headers['x-admission-actor']
      const controllerKey = request.headers['x-admission-controller-key']
      if (!bearer || !timingSafeEqual(digest(bearer), gatewayDigest)
        || typeof applicationId !== 'string' || !/^[a-zA-Z0-9._:-]{1,200}$/.test(applicationId)
        || typeof actorReference !== 'string' || !/^(?:did|urn):[^\s]{1,500}$/.test(actorReference)) return undefined
      if (network === 'local-network') {
        if (typeof controllerKey !== 'string'
          || !/^urn:ietf:params:oauth:jwk-thumbprint:sha-256:[A-Za-z0-9_-]{43}$/.test(controllerKey)) return undefined
        return { actorReference, admissionBinding: { hostDid, applicationId, controllerKeyThumbprint: controllerKey } }
      }
      return { actorReference, admissionBinding: { hostDid, applicationId } }
    },
  })
}
