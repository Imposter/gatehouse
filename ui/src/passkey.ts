import {
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";
import { passkeyStep } from "./passkeyError";

/** Gatehouse answers with {publicKey: options} (the shape navigator.credentials takes). */
export interface PasskeyOptions<T> {
  publicKey: T;
}
export type PasskeyRequest = PasskeyOptions<PublicKeyCredentialRequestOptionsJSON>;
export type PasskeyCreation = PasskeyOptions<PublicKeyCredentialCreationOptionsJSON>;

export async function passkeyGet(options: PasskeyRequest) {
  return passkeyStep("get", () => startAuthentication({ optionsJSON: options.publicKey }));
}

export async function passkeyCreate(options: PasskeyCreation) {
  return passkeyStep("create", () => startRegistration({ optionsJSON: options.publicKey }));
}

export const passkeysSupported = () => typeof window.PublicKeyCredential !== "undefined";
