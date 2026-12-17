/**
 * Errors from the browser's passkey prompt (navigator.credentials.get / create), kept apart
 * from Gatehouse's own API errors so a closed prompt never reads as "Gatehouse hit an error".
 *
 * Errors are matched by name and message, never with instanceof: password managers such as
 * Bitwarden replace navigator.credentials from a page script, and their rejections can be a
 * plain Error (Bitwarden sends NotAllowedError across a message channel, which loses its name
 * but keeps the message), an object, or an error from another realm.
 */
export class PasskeyError extends Error {
  readonly reason: string;
  readonly original: { name: string; message: string };
  constructor(reason: string, original: { name: string; message: string }) {
    super(original.message);
    this.name = "PasskeyError";
    this.reason = reason;
    this.original = original;
  }
}

const cancelled = /not allowed|timed out|cancel|abort|denied|closed|dismiss/i;

/** What a rejection from the passkey prompt means, as an error.* string key suffix. */
export function passkeyReason(e: unknown, ceremony: "get" | "create"): string {
  const name = String((e as { name?: unknown } | null)?.name ?? "");
  const message = String((e as { message?: unknown } | null)?.message ?? "");
  if (name === "NotAllowedError" || name === "AbortError") return "passkey_cancelled";
  if (name === "InvalidStateError" && ceremony === "create") return "passkey_exists";
  if ((name === "" || name === "Error") && cancelled.test(message)) return "passkey_cancelled";
  return "passkey_failed";
}

/** Runs one passkey prompt; a rejection becomes a PasskeyError saying what went wrong. */
export async function passkeyStep<T>(ceremony: "get" | "create", prompt: () => Promise<T>): Promise<T> {
  try {
    return await prompt();
  } catch (e) {
    const original = {
      name: String((e as { name?: unknown } | null)?.name ?? typeof e),
      message: String((e as { message?: unknown } | null)?.message ?? e),
    };
    // For diagnosing prompts that fail in unusual ways (extensions, platforms). No secrets here.
    console.warn(`passkey ${ceremony} failed:`, original.name, original.message);
    throw new PasskeyError(passkeyReason(e, ceremony), original);
  }
}

/** The error.* key for a PasskeyError, or undefined for anything else. */
export function passkeyErrorCode(e: unknown): string | undefined {
  return e instanceof PasskeyError ? e.reason : undefined;
}
