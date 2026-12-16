import { startAuthentication, startRegistration } from "@simplewebauthn/browser";

/** Gatehouse answers with {publicKey: options} (the shape navigator.credentials takes). */
export async function passkeyGet(options: any) {
  return startAuthentication({ optionsJSON: options.publicKey });
}

export async function passkeyCreate(options: any) {
  return startRegistration({ optionsJSON: options.publicKey });
}

export const passkeysSupported = () => typeof window.PublicKeyCredential !== "undefined";
