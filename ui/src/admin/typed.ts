// Typed confirmation (TypedConfirmDialog). No imports, so the tests run this as it is.

/**
 * Whether what was typed confirms the target: the same text exactly (case matters, as IDs
 * differ by case), ignoring spaces around it. An empty target never matches.
 */
export function typedMatches(typed: string, expected: string): boolean {
  const want = expected.normalize("NFC").trim();
  return want !== "" && typed.normalize("NFC").trim() === want;
}
