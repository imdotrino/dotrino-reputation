import type { ReputationClientOptions, ReputationClient, VaultReputation, VaultIdentity, Attestation } from './types.js'

export type {
  SignDataResult, ReputationClientOptions, Receipt, Attestation, Indicators, PublishRatingInput, IndicatorScore, AggregateConfig, AggregateResult, Question, Answer, RankedQuestion, CoSignedEvent, ReportEventResult, ReputationClient, SignedVerification, DerivedEntry, EloEntry, VaultReputation, VaultIdentity
} from './types.js'

export function createReputationClient (opts: ReputationClientOptions): ReputationClient
export function createVaultReputation (identity: VaultIdentity, opts?: { baseUrl?: string; fetch?: typeof fetch }): VaultReputation
export function samePubkey (a: string, b: string): boolean
export function pubkeyId (jwkString: string): string
/**
 * MIS indicadores sobre un sujeto, fusionados desde sus atestaciones. El
 * registro guarda UNA atestación por eje, así que `attestations.find(...)`
 * devuelve un solo eje y pierde el resto. Compara emisores con `samePubkey`.
 */
export function myIndicators (attestations: Attestation[], me: string): Record<string, number>
/** Nombre de indicador válido: slug [a-z][a-z0-9_]{0,23}. */
export function isSlug (s: unknown): boolean
export function canonicalStringify (value: unknown): string

// ── Sujetos canónicos ──────────────────────────────────────────────
/** Tipos de sujeto único que se pueden calificar/preguntar. */
export type SubjectType = 'profile' | 'domain' | 'x' | 'github' | 'linkedin' | 'email'
export const SUBJECT_TYPES: SubjectType[]
/** Codifica un sujeto a su referencia canónica estable (async por el hash de email). */
export function subjectRef (type: SubjectType, value: string): Promise<string>
/** Descompone una referencia canónica para render (email es `opaque`: es un hash). */
export function parseSubjectRef (ref: string): { type: SubjectType | 'unknown'; value: string; opaque?: boolean }
/** Adivina el tipo de sujeto desde texto pegado por el usuario (o null). */
export function detectSubjectType (input: string): SubjectType | null
/** sha256 hex con WebCrypto. */
export function sha256hex (str: string): Promise<string>
/** ¿Parece un JWK P-256? (un perfil como sujeto es su JWK tal cual). */
export function isJwk (s: string): boolean
