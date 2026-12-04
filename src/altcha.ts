import { createChallenge, verifySolution, pbkdf2 } from "altcha/lib";

export async function generateAltchaChallenge(secret: string) {
  return createChallenge({
    algorithm: "PBKDF2/SHA-256",
    cost: 5,
    deriveKey: pbkdf2.deriveKey,
    keyLength: 32,
    hmacSignatureSecret: secret,
    expiresAt: Math.floor(Date.now() / 1000) + 300,
  });
}

export async function verifyAltchaPayload(
  payload: string,
  secret: string
): Promise<{ verified: boolean; reason?: string }> {
  try {
    if (!secret) return { verified: false, reason: "no_secret_configured" };
    let raw = payload;
    try {
      raw = atob(payload);
    } catch {
      // plain JSON
    }
    const data = JSON.parse(raw);
    const result = await verifySolution({
      challenge: data.challenge,
      solution: data.solution,
      deriveKey: pbkdf2.deriveKey,
      hmacSignatureSecret: secret,
    });
    return {
      verified: result.verified,
      reason: result.verified
        ? undefined
        : result.expired
          ? "expired"
          : result.invalidSignature
            ? "invalid_signature"
            : result.invalidSolution
              ? "invalid_solution"
              : "unknown",
    };
  } catch (err) {
    return {
      verified: false,
      reason: err instanceof Error ? err.message : "parse_error",
    };
  }
}
