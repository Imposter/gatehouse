import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { passkeyStep } from "./passkeyError";

/** Gatehouse answers with {publicKey: options} (the shape navigator.credentials takes). */
export async function passkeyGet(options: any) {
  return passkeyStep("get", () => startAuthentication({ optionsJSON: options.publicKey }));
}

export async function passkeyCreate(options: any) {
  return passkeyStep("create", () => startRegistration({ optionsJSON: options.publicKey }));
}

export const passkeysSupported = () => typeof window.PublicKeyCredential !== "undefined";
