/**
 * Serialización JSON canónica (claves ordenadas recursivamente).
 * Necesaria para que las firmas coincidan entre cliente y servidor.
 * Idéntica a la del proxy-client / proxy-server del ecosistema.
 *
 * @param {unknown} value
 * @returns {string}  (con `undefined` suelto, `JSON.stringify` da `undefined`, como siempre)
 */
export function canonicalStringify (value) {
  if (value === null || typeof value !== 'object') {
    return /** @type {string} */ (JSON.stringify(value))
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalStringify).join(',') + ']'
  }
  const obj = /** @type {Record<string, unknown>} */ (value)
  const keys = Object.keys(obj).sort()
  const parts = keys.map(k => JSON.stringify(k) + ':' + canonicalStringify(obj[k]))
  return '{' + parts.join(',') + '}'
}
