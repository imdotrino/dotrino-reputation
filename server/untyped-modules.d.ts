// Módulos que el servidor usa y no traen tipos: dos subrutas de `@dotrino/identity` (su
// `index.d.ts` solo cubre la raíz) y `@dotrino/update/deps`. Se declara lo que se usa, con la
// firma que tiene su código.
declare module '@dotrino/identity/assertion' {
  /** ¿Lo firmó esa identidad Y para este destinatario? */
  export function verifySignedFor (args?: {
    data?: any; signature?: string; publickey?: string; chain?: any[]; audience?: string
    expectedProfileId?: string | null; now?: number; maxSkewMs?: number
  }): Promise<{ ok: boolean; reason?: string; profileId?: string }>
}
declare module '@dotrino/identity/acta' {
  /** ¿Lo firmó esa identidad? (sin destinatario) */
  export function verifySignedBy (args?: {
    data?: any; signature?: string; publickey?: string; chain?: any[]; expectedProfileId?: string | null
  }): Promise<{ ok: boolean; reason?: string; profileId?: string }>
}
declare module '@dotrino/update/deps' {
  /** Mira una vez al día si hay versión nueva de cada `@dotrino/*` del `package.json`. Devuelve cómo pararlo. */
  export function watchDependencies (opts: { dir: string; name?: string; log?: (line: string) => void }): () => void
}
