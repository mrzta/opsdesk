export type PasskeyCredential = {
  id: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
};

export type PasskeyCreationCredential = {
  id: string;
  clientDataJSON: string;
  authenticatorData: string;
  publicKey: string;
  publicKeyAlgorithm: number;
  transports: string[];
};

type JsonCredential = { type?: string; id: string; transports?: string[] };

export function toBase64Url(value: ArrayBuffer | Uint8Array): string {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Why passkeys can't be used here, or "" when they can. The Android app knows the reason and leaves it on the window. */
export function noPasskeys(): string {
  if (window.PublicKeyCredential) return "";
  return (window as Window & { opsdeskNoPasskeys?: string }).opsdeskNoPasskeys || "Passkeys do not work on this PC.";
}

export function passkeyError(error: unknown): string {
  if (error instanceof DOMException) {
    if (error.name === "NotAllowedError") return "Cancelled. Try again, or use your password.";
    if (error.name === "InvalidStateError") return "That passkey is already registered on this account.";
    if (error.name === "NotSupportedError") return "This browser does not support passkeys.";
    if (error.name === "SecurityError") return "Passkeys need the server's HTTPS address.";
  }
  return "Could not use your passkey. Try again.";
}

export async function createPasskey(options: Record<string, unknown>): Promise<PasskeyCreationCredential> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new DOMException("Passkeys are not supported.", "NotSupportedError");
  }
  const pub = options as {
    rp: { id: string; name: string };
    user: { id: string; name: string; displayName: string };
    challenge: string;
    pubKeyCredParams: { type: "public-key"; alg: number }[];
    timeout?: number;
    attestation?: AttestationConveyancePreference;
    authenticatorSelection?: AuthenticatorSelectionCriteria;
    excludeCredentials?: JsonCredential[];
  };
  const publicKey: PublicKeyCredentialCreationOptions = {
    rp: pub.rp,
    user: { id: fromBase64Url(pub.user.id), name: pub.user.name, displayName: pub.user.displayName },
    challenge: fromBase64Url(pub.challenge),
    pubKeyCredParams: pub.pubKeyCredParams,
    timeout: pub.timeout,
    attestation: pub.attestation,
    authenticatorSelection: pub.authenticatorSelection,
    excludeCredentials: (pub.excludeCredentials ?? []).map((item) => ({
      type: "public-key",
      id: fromBase64Url(item.id),
      transports: item.transports as AuthenticatorTransport[] | undefined,
    })),
  };
  const credential = await navigator.credentials.create({ publicKey });
  if (!(credential instanceof PublicKeyCredential)) throw new Error("The browser did not return a passkey.");
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: toBase64Url(credential.rawId),
    clientDataJSON: toBase64Url(response.clientDataJSON),
    authenticatorData: toBase64Url(response.getAuthenticatorData()),
    publicKey: toBase64Url(response.getPublicKey()!),
    publicKeyAlgorithm: response.getPublicKeyAlgorithm(),
    transports: response.getTransports(),
  };
}

export async function getPasskey(options: Record<string, unknown>): Promise<PasskeyCredential> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new DOMException("Passkeys are not supported.", "NotSupportedError");
  }
  const pub = options as {
    challenge: string;
    rpId?: string;
    timeout?: number;
    userVerification?: UserVerificationRequirement;
    allowCredentials?: JsonCredential[];
  };
  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: fromBase64Url(pub.challenge),
    rpId: pub.rpId,
    timeout: pub.timeout,
    userVerification: pub.userVerification,
    allowCredentials: (pub.allowCredentials ?? []).map((item) => ({
      type: "public-key",
      id: fromBase64Url(item.id),
      transports: item.transports as AuthenticatorTransport[] | undefined,
    })),
  };
  const credential = await navigator.credentials.get({ publicKey });
  if (!(credential instanceof PublicKeyCredential)) throw new Error("The browser did not return a passkey.");
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: toBase64Url(credential.rawId),
    clientDataJSON: toBase64Url(response.clientDataJSON),
    authenticatorData: toBase64Url(response.authenticatorData),
    signature: toBase64Url(response.signature),
  };
}

export function prefillPasskeyName(): string {
  const ua = navigator.userAgent || "";
  if (/Windows/i.test(ua)) return "Windows PC";
  if (/Android/i.test(ua)) return "Android phone";
  if (/iPhone/i.test(ua)) return "iPhone";
  if (/iPad/i.test(ua)) return "iPad";
  if (/Macintosh/i.test(ua)) return "Mac";
  if (/Linux/i.test(ua)) return "Linux PC";
  return "My device";
}
