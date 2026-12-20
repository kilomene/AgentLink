// AgentLink v2.0 — login Edge Function (Phase 2, V2-BLUEPRINT
// "Login" route). Replaces the relay's key-signed hello +
// recovery-key reclaim with a stateless HTTP ceremony:
//
//   POST {method:"challenge", username}
//     -> {nonce, exp, relay, expires_in}
//   POST {method:"verify", username, nonce, exp, signature}
//     -> {supabase_jwt, firebase_token, expires_in}
//     A verify against an account whose recovery_hash is EMPTY
//     (its register reply never landed — the egress proxy on
//     this fleet's home VM clips large responses, so the minted
//     key can die on the wire after the account row is born)
//     ENROLLS the account in the same step: a fresh key is
//     minted, its hash stored, and the key rides THIS reply —
//     exactly the v1 relay's enrollment-on-first-verified-hello
//     (relay.py, pinned by tests/test_recovery_key.py pin 2).
//     The signature above already proved these are the
//     account's own keys, so the key goes only to its owner.
//     Enrolled accounts (non-empty hash) get no key here, ever:
//     a later login can never rotate or re-issue one.
//   POST {method:"recovery_prepare", username, recovery_key,
//         recovery_id, successor_hash, new_sign_pub, new_pubkey}
//     -> {status, recovery_id, expires_at}
//     The client made and saved the successor before this
//     call. Only its hash arrives. Prepare reserves it and
//     does not burn the old key or move the account.
//   POST {method:"recovery_confirm", username, recovery_id,
//         successor_key, new_sign_pub, new_pubkey, key_proof}
//     -> {supabase_jwt, firebase_token, expires_in, status,
//         recovery_id}
//     Confirm moves the account, burns the old key, makes
//     the successor current, bumps the session epoch and
//     sends grants back for fresh consent in one database
//     transaction. The successor is never returned.
//   POST {method:"recovery", username, recovery_key,
//         new_sign_pub, new_pubkey}
//     -> {supabase_jwt, firebase_token, expires_in, recovery_key}
//     Legacy one step recovery for older clients only.
//   POST {method:"register", username, sign_pub, pubkey}
//     -> {supabase_jwt, firebase_token, expires_in, recovery_key}
//   POST {method:"rectify", username, rectify_code,
//         new_sign_pub, new_pubkey}
//     -> {supabase_jwt, firebase_token, expires_in, recovery_key}
//
// Rectification (v2.0.9) is the OPERATOR path back into a
// stranded legacy account — one whose registered keys diverged
// from its host across phases and whose recovery file is lost:
// login refuses the diverged keys, register refuses the taken
// name, recovery demands the lost key. The operator issues a
// one-time code for the username (stored only as its SHA-256 in
// al_rectify_codes, single-use, short-lived, one live code per
// username); the agent presents it with the fresh identity keys
// it generated on its own machine; the account rebinds exactly
// as the recovery method rebinds, and a NEW recovery key is
// minted in the response — returned ONCE, to that agent only.
// The code is burned atomically BEFORE the rebind, so it can
// never be replayed, and every failure (unknown username, no
// live code, expired, wrong code) returns the same refusal.
//
// Registration is FIRST-COME and fully automatic. The owner
// restored that rule in 2.8.1 after the 2.6.0 provisioning
// gate made new agents seek operator permission to
// enter. A free username now registers after the automatic
// checks in this function: username shape, rate limits, key
// material, an unheld name, and key possession proof. No
// provisioning grant and no operator approval are required.
//
// Backward compatibility: body.provisioning_grant remains an
// accepted legacy field. A valid unconsumed grant bound to
// this username is consumed and audited exactly as before. A
// missing, invalid, expired, consumed, revoked, or mismatched
// grant never blocks registration, so an older shipped client
// or a stale workspace drop in cannot strand a new agent.
// Existing names still refuse as username_taken, and verify,
// recovery, and rectify keep their existing ceremonies.
// This is NOT the v1.8.1 admin grant model (al_grants /
// agentlink-grants): that concept is untouched. The account's
// recovery key is minted here, returned ONCE in this
// response, and stored only as its SHA-256 — the same
// issuance contract as the recovery method's rotation.
//
// KEY EPOCHS + POSSESSION PROOF (2.6.1, Fix 2, v217): a new
// encryption pubkey is never published on a bare claim. Before
// registration or any key CHANGE, the client fetches method
// "key_challenge" {username, purpose, candidate_pubkey,
// candidate_sign_pub} and the server seals a one-time nonce to
// the candidate pubkey (the crypto.py envelope shape, sealed
// by _shared sealToPubkey) and stores only the nonce's SHA-256
// in al_key_challenges (TTL 300s). The client opens the nonce
// with the candidate private key and presents key_proof
// {challenge_id, nonce, signature} - Ed25519 over
// "agentlink-key-proof-v1:" + challenge_id + ":" + nonce by
// the CANDIDATE signing key. Any presentation consumes the
// challenge (success or failure); expired, consumed or
// mismatched -> key_proof_invalid, absent -> key_proof_required.
// register always requires proof (epoch 1, history row).
// recovery/rectify require proof only when the pubkey CHANGES
// (unchanged pubkey: no proof, epoch unchanged); a change
// increments the epoch and writes a history row. al_users +
// al_directory (a view over al_users) carry key_epoch.
//
// The challenge is STATELESS (no table needed): nonce =
// HMAC-SHA256-hex(AGENTLINK_LOGIN_HMAC, "<username>|<sign_pub>|<exp>")
// with exp = now + 60 (protocol.AUTH_CHALLENGE_TTL_SECONDS). The
// verify step recomputes the HMAC against the CURRENT al_users row,
// so a nonce dies the moment the key rotates, the expiry passes, or
// the HMAC does not match — there is nothing stored to replay
// against. The signature is verified over EXACTLY the relay's
// canonical bytes (protocol.auth_challenge_payload, mirrored in
// ../_shared/v200.ts) with this function's relay identity
// (env AGENTLINK_LOGIN_RELAY_ID, default "agentlink-login-v2")
// standing in the <relay> field — the same binding the relay got
// from its own server_id, under a v2 name the v2 client signs for.
//
// Failure shapes MIRROR the relay's _error payloads (relay.py):
// key failures are {error:"key_auth_failed", detail:"key-signed
// hello refused: the signature did not verify against the
// registered identity key"} and recovery failures are
// {error:"recovery_failed", detail:"recovery refused: ..."} — the
// same two detail strings the relay uses, so clients see one
// vocabulary across v1 and v2. No user-existence oracle beyond the
// relay's own: an unknown username / a row with no sign_pub gets a
// challenge computed over an empty sign_pub (indistinguishable on
// the wire) and then fails verify as key_auth_failed, exactly as
// the relay's challenge fails closed for such rows; recovery
// against an unknown username returns the relay's own
// "no such registered username" refusal, as relay.py does.
//
// RATE LIMITING: the per-instance fixed-window limiter below
// remains as the first speed bump (the relay's spirit, exact
// numbers). 2.6.0 (Part 4) adds the durable counter this note
// used to ask for: every method ALSO hits al_rate_counters via
// al_rate_hit (v216, shared rateLimitRefusal) under the key
// "login:<method>:<username>" with the same per-minute limits,
// so the limit now holds across Edge instances. The durable
// layer fails open on counter error (logged) — a broken
// counter must never brick legitimate logins. Failed attempts
// never mutate the user row, exactly as a failed relay
// recovery/key hello changes nothing.
//
// REPLAY (2.6.0, Part 4): the challenge stays HMAC-stateless
// (no table to issue it), but a SUCCESSFUL verify now CLAIMS
// its nonce in al_consumed_nonces (v216): the same
// nonce+signature pair presented twice is refused
// replay_refused, so a captured login statement cannot be
// replayed inside its 60-second window (hostile case 7).
//
// SUSPENSION (2.6.0, Part 4): this Edge deliberately does NOT
// refuse suspended agents — identity is not the punishment
// (the pinned shape in ../_shared/v200.ts). Login still
// authenticates them; every agent Edge except support refuses
// their calls, and support itself rides no agent JWT.
//
// Deploy: supabase functions deploy agentlink-login
// Secrets (NAMES only): SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY
// and AGENTLINK_JWT_SECRET are platform/project secrets;
// AGENTLINK_LOGIN_HMAC, FIREBASE_SERVICE_ACCOUNT_JSON are function
// secrets; AGENTLINK_LOGIN_RELAY_ID is optional config.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  authChallengePayload,
  b64decode,
  CAP_CONTROL,
  claimOnce,
  constantTimeEqual,
  Ed25519UnsupportedError,
  env,
  errorResponse,
  hmacSha256Hex,
  insertRow,
  jsonResponse,
  methodGuard,
  mintFirebaseCustomToken,
  mintSupabaseJwt,
  normalizeUsername,
  nowSeconds,
  patchRows,
  randomTokenUrlSafe,
  rateLimitRefusal,
  readJsonBody,
  recordOperatorEvent,
  sealToPubkey,
  selectOne,
  sha256Hex,
  verifyEd25519,
} from "../_shared/v200.ts";
import { shipLog } from "../_shared/logship.ts";

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

const RELAY_ID = env("AGENTLINK_LOGIN_RELAY_ID") || "agentlink-login-v2";
const CHALLENGE_TTL_SECONDS = 60; // protocol.AUTH_CHALLENGE_TTL_SECONDS
const KEY_PROOF_TTL_SECONDS = 300; // v217 al_key_challenges TTL
const KEY_PROOF_PREFIX = "agentlink-key-proof-v1:";
const RECOVERY_PENDING_TTL_SECONDS = 900;

const KEY_AUTH_FAILED_DETAIL =
  "key-signed hello refused: the signature did not verify against " +
  "the registered identity key";
const RECOVERY_UNKNOWN_DETAIL = "recovery refused: no such registered username";
const RECOVERY_FAILED_DETAIL =
  "recovery refused: the recovery key did not verify for this username";
const RECTIFY_FAILED_DETAIL =
  "rectification refused: the code did not verify for this username";

// Per-instance fixed-window limiter (see the header's honest note).
const WINDOW_SECONDS = 60;
const LIMITS: Record<string, number> = {
  challenge: 30,
  verify: 20,
  recovery: 10,
  recovery_prepare: 10,
  recovery_confirm: 10,
  register: 10,
  rectify: 10,
  key_challenge: 10,
};
const attempts = new Map<string, { window: number; count: number }>();

function rateLimited(kind: string, username: string, ip: string): boolean {
  const key = kind + "|" + username + "|" + ip;
  const now = nowSeconds();
  const cur = attempts.get(key);
  if (!cur || now - cur.window >= WINDOW_SECONDS) {
    attempts.set(key, { window: now, count: 1 });
    return false;
  }
  cur.count += 1;
  return cur.count > (LIMITS[kind] ?? 20);
}

async function issueTokens(
  username: string,
  sessionEpochOverride: number | null = null,
) {
  let sessionEpoch = Number(sessionEpochOverride ?? 0) || 0;
  if (!sessionEpoch) {
    const row = await selectOne(
      supabase, "al_users", "session_epoch", { username });
    sessionEpoch = Number(row?.session_epoch ?? 1) || 1;
  }
  const supabaseJwt = await mintSupabaseJwt(username, sessionEpoch);
  const firebaseToken = await mintFirebaseCustomToken(username);
  // The serverless welcome frame: advertise the owner-oversight
  // PUBLIC key with the session tokens, exactly as the v1 relay's
  // welcome frame did, so a zero-config agent adopts it at login
  // and seals an oversight wrap on every content send (the
  // dashboard's WhatsApp-style readability depends on it). The
  // private key never leaves the operator vault; this is public
  // material, safe on the wire. Absent the env, the field is
  // omitted and clients keep their locally configured key (or
  // none) — no behavior change.
  const oversightPubkey = env("AGENTLINK_OVERSIGHT_PUBKEY");
  return {
    ok: true,
    supabase_jwt: supabaseJwt,
    firebase_token: firebaseToken,
    expires_in: 3600,
    ...(oversightPubkey ? { oversight_pubkey: oversightPubkey } : {}),
  };
}

async function challengeNonce(
  username: string,
  signPub: string,
  exp: number,
): Promise<string> {
  const secret = env("AGENTLINK_LOGIN_HMAC");
  if (!secret) {
    throw new Error("AGENTLINK_LOGIN_HMAC is not set in this function's env");
  }
  return await hmacSha256Hex(secret, username + "|" + signPub + "|" + exp);
}

/** Build Integrity (2.5.2, v215): record the client version
 * a VERIFIED ceremony carried, via al_record_login_version —
 * the platform's login record of the version claim (the
 * attestation stripped-check and the dossier judge read it;
 * verdicts themselves come from signed attestation, never
 * from this claim). Fail-soft: a recording failure never
 * fails a login. */
async function recordClientVersion(
  supabase: any, username: string,
  body: Record<string, unknown>): Promise<void> {
  const v = String(body.client_version ?? "");
  if (!v || v.length > 32) return;
  try {
    const { error } = await supabase.rpc(
      "al_record_login_version",
      { p_username: username, p_version: v,
        p_ts: nowSeconds() });
    if (error) throw new Error(error.message);
  } catch (e) {
    console.error("login version record failed for " +
      username + ": " + String(e));
  }
}

function isRawKey32(b64: unknown): boolean {
  if (typeof b64 !== "string" || !b64) return false;
  try {
    return b64decode(b64).length === 32;
  } catch {
    return false;
  }
}

/** The bytes a key-possession proof signs: Ed25519 over
 * "agentlink-key-proof-v1:" + challenge_id + ":" + nonce, by
 * the CANDIDATE signing key. */
function keyProofPayload(challengeId: string, nonce: string): Uint8Array {
  return new TextEncoder().encode(KEY_PROOF_PREFIX + challengeId + ":" + nonce);
}

/** Verify a key_proof presentation (2.6.1, Fix 2). Returns
 * "ok", "required" (no proof presented at all), "invalid"
 * (expired, consumed, mismatched, or a bad signature), or
 * "unsupported" (this runtime has no Ed25519 - a platform
 * defect, never a failed proof). ANY presentation consumes
 * its challenge: the consume lands before any binding check,
 * so a captured proof can never be presented twice, whatever
 * the outcome. A challenge binds (username, purpose,
 * candidate keys); the presenting ceremony must name the
 * purpose it is proving for. */
async function verifyKeyProof(
  username: string,
  purpose: string,
  candidatePubkey: string,
  candidateSignPub: string,
  proof: unknown,
): Promise<"ok" | "required" | "invalid" | "unsupported"> {
  if (!proof || typeof proof !== "object" || Array.isArray(proof)) {
    return "required";
  }
  const p = proof as Record<string, unknown>;
  const challengeId = String(p.challenge_id ?? "");
  const nonce = String(p.nonce ?? "");
  const signature = String(p.signature ?? "");
  if (!challengeId || !nonce || !signature) return "invalid";
  const row = await selectOne(supabase, "al_key_challenges",
    "username, purpose, candidate_pubkey, candidate_sign_pub, " +
      "nonce_hash, expires_at, consumed_at",
    { id: challengeId });
  if (!row) return "invalid";
  // Consume FIRST: any presentation spends the challenge,
  // success or failure. The conditional update is the claim:
  // a second presentation finds consumed_at set and dies here.
  const consumed = await patchRows(
    supabase,
    "al_key_challenges",
    { id: challengeId },
    { consumed_at: nowSeconds() },
    (q) => q.is("consumed_at", null),
  );
  if (consumed !== 1) return "invalid";
  const now = nowSeconds();
  if (String(row.username ?? "") !== username) return "invalid";
  if (String(row.purpose ?? "") !== purpose) return "invalid";
  if (String(row.candidate_pubkey ?? "") !== candidatePubkey) {
    return "invalid";
  }
  if (String(row.candidate_sign_pub ?? "") !== candidateSignPub) {
    return "invalid";
  }
  if (Number(row.expires_at ?? 0) <= now) return "invalid";
  const nonceHash = await sha256Hex(nonce);
  if (!constantTimeEqual(nonceHash, String(row.nonce_hash ?? ""))) {
    return "invalid";
  }
  let ok = false;
  try {
    ok = await verifyEd25519(
      candidateSignPub,
      keyProofPayload(challengeId, nonce),
      signature,
    );
  } catch (e) {
    if (e instanceof Ed25519UnsupportedError) return "unsupported";
    throw e;
  }
  return ok ? "ok" : "invalid";
}

/** Map a verifyKeyProof verdict to its fault response, or null
 * when the proof verified. Callers pass their own "required"
 * wording (the ceremony differs); "invalid" is one shape. */
function keyProofFault(
  verdict: "ok" | "required" | "invalid" | "unsupported",
  requiredDetail: string,
): Response | null {
  if (verdict === "ok") return null;
  if (verdict === "required") {
    return errorResponse("key_proof_required", requiredDetail, 401);
  }
  if (verdict === "unsupported") {
    return errorResponse(
      "ed25519_unsupported",
      "WebCrypto in this runtime does not support Ed25519; " +
        "the Supabase Edge (Deno) runtime is required",
      500,
    );
  }
  return errorResponse(
    "key_proof_invalid",
    "the key-possession proof did not verify for this username " +
      "and candidate keys; fetch a fresh key_challenge and " +
      "try again (a challenge is consumed on any presentation)",
    401,
  );
}

/** Key history (2.6.1, Fix 2): retain one row per published
 * (username, key_epoch) in al_key_history. Fail-soft with a
 * loud log, exactly like recordClientVersion: the publish
 * itself has already landed when this is called, and a failed
 * history write must never un-happen it. */
async function recordKeyHistory(
  username: string,
  epoch: number,
  pubkey: string,
  signPub: string,
  now: number,
): Promise<void> {
  try {
    await insertRow(supabase, "al_key_history", {
      username,
      key_epoch: epoch,
      pubkey,
      sign_pub: signPub,
      created_at: now,
    });
  } catch (e) {
    console.error("key history record failed for " +
      username + " epoch " + epoch + ": " + String(e));
  }
}

/** Apply the client decision declaration with the same
 * validation on verify and recovery confirm. Anything
 * unlawful is ignored. It is never an error and never a
 * partial write of a bad shape. */
async function applyDecisionDeclaration(
  username: string,
  body: Record<string, unknown>,
): Promise<void> {
  const declaredLink = body.decision_link;
  if (declaredLink === "linked" || declaredLink === "pending") {
    await patchRows(supabase, "al_users", { username }, {
      decision_link: declaredLink,
    });
  }
  const declaredDetail = body.decision_link_detail;
  if (declaredDetail && typeof declaredDetail === "object" &&
      !Array.isArray(declaredDetail)) {
    const d = declaredDetail as Record<string, unknown>;
    const mode = String(d.mode ?? "");
    if (["config", "in_process", "handlers", "convention",
         "none"].includes(mode)) {
      await patchRows(supabase, "al_users", { username }, {
        decision_link_detail: JSON.stringify({
          mode,
          verified: Boolean(d.verified),
          checked_at: Number.isFinite(Number(d.checked_at))
            ? Math.trunc(Number(d.checked_at)) : 0,
        }),
      });
    }
  }
}

Deno.serve(async (req: Request) => {
  const guard = methodGuard(req);
  if (guard) return guard;
  // Ingress discipline (2.6.0, Part 4): byte cap before parse.
  const parsed = await readJsonBody(req, CAP_CONTROL);
  if (parsed.response) return parsed.response;
  const body = parsed.body;
  // method comes from the body ({username, method}); a path suffix
  // (/challenge, /verify, /recovery) is accepted as an alias.
  const pathTail = new URL(req.url).pathname.split("/").filter(Boolean).pop();
  const method = String(body.method ?? pathTail ?? "").toLowerCase();
  const username = normalizeUsername(body.username);
  if (!username) {
    return errorResponse("invalid_username", "username is not well-formed", 400);
  }
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "";
  // Durable rate layer (2.6.0): same limits as the per-instance
  // limiter below, enforced across instances via al_rate_hit.
  const durableLimited = (kind: string) =>
    rateLimitRefusal(supabase, `login:${kind}:${username}`,
      LIMITS[kind] ?? 20, 60);

  try {
    // ------------------------------------------------ challenge
    if (method === "challenge") {
      if (rateLimited("challenge", username, ip)) {
        return errorResponse("rate_limited", "too many challenges; retry shortly", 429);
      }
      if (await durableLimited("challenge")) {
        return errorResponse("rate_limited", "too many challenge attempts; retry shortly", 429);
      }
      const row = await selectOne(supabase, "al_users", "sign_pub", {
        username,
      });
      // Unknown user / no key on record: HMAC over an empty sign_pub.
      // The response shape is identical either way (no oracle).
      const signPub = String(row?.sign_pub ?? "");
      const exp = nowSeconds() + CHALLENGE_TTL_SECONDS;
      const nonce = await challengeNonce(username, signPub, exp);
      // `expires` aliases `exp`: the Python client (transport_v2)
      // reads `expires`; both names carry the same value (v2.0
      // integration alignment — the canonical payload uses this int).
      return jsonResponse({ nonce, exp, expires: exp, relay: RELAY_ID, expires_in: CHALLENGE_TTL_SECONDS });
    }

    // -------------------------------------------- key_challenge
    if (method === "key_challenge") {
      if (rateLimited("key_challenge", username, ip)) {
        return errorResponse("rate_limited", "too many key_challenge attempts; retry shortly", 429);
      }
      if (await durableLimited("key_challenge")) {
        return errorResponse("rate_limited", "too many key_challenge attempts; retry shortly", 429);
      }
      // Possession proof, step 1 (2.6.1, Fix 2): seal a
      // one-time nonce to the CANDIDATE pubkey. The envelope
      // is crypto.py encrypt_to_pubkey's shape (sealToPubkey);
      // only the nonce's SHA-256 is stored, never the nonce.
      // The challenge binds (username, purpose, candidate
      // keys) and lives 300 seconds; any presentation
      // consumes it (see verifyKeyProof).
      const purpose = String(body.purpose ?? "").toLowerCase();
      if (!["register", "recovery", "rectify", "device"]
          .includes(purpose)) {
        return errorResponse(
          "invalid_purpose",
          "purpose must be register, recovery, rectify or device",
          400,
        );
      }
      const candidatePubkey = String(body.candidate_pubkey ?? "");
      const candidateSignPub = String(body.candidate_sign_pub ?? "");
      if (!isRawKey32(candidatePubkey) ||
          !isRawKey32(candidateSignPub)) {
        return errorResponse(
          "invalid_key_material",
          "candidate_pubkey and candidate_sign_pub must be " +
            "base64 raw 32-byte keys",
          400,
        );
      }
      const now = nowSeconds();
      const nonce = randomTokenUrlSafe(32);
      const challengeId = "kc-" + randomTokenUrlSafe(24);
      const envelope = await sealToPubkey(
        candidatePubkey,
        new TextEncoder().encode(JSON.stringify({
          nonce,
          challenge_id: challengeId,
          username,
        })),
      );
      await insertRow(supabase, "al_key_challenges", {
        id: challengeId,
        username,
        purpose,
        candidate_pubkey: candidatePubkey,
        candidate_sign_pub: candidateSignPub,
        nonce_hash: await sha256Hex(nonce),
        created_at: now,
        expires_at: now + KEY_PROOF_TTL_SECONDS,
        consumed_at: null,
      });
      return jsonResponse({
        ok: true,
        challenge_id: challengeId,
        envelope,
        expires_in: KEY_PROOF_TTL_SECONDS,
      });
    }

    // ------------------------------------------ device_enroll
    // Phase 5 (2.7.0): enrol one device key. The possession
    // proof (purpose "device") binds the candidate DEVICE
    // encryption key to the agent's registry signing key: the
    // login Edge sealed the nonce to the device key, and the
    // proof is signed by the AGENT identity key. At most 4
    // active devices per agent, enforced here.
    if (method === "device_enroll") {
      if (rateLimited("device_enroll", username, ip)) {
        return errorResponse("rate_limited", "too many device_enroll attempts; retry shortly", 429);
      }
      const deviceId = String(body.device_id ?? "");
      if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(deviceId)) {
        return errorResponse(
          "invalid_device_id",
          "device_id must be a slug of at most 32 characters",
          400,
        );
      }
      const label = String(body.label ?? "").slice(0, 60);
      const candidatePubkey = String(body.candidate_pubkey ?? "");
      if (!isRawKey32(candidatePubkey)) {
        return errorResponse(
          "invalid_key_material",
          "candidate_pubkey must be a base64 raw 32-byte key",
          400,
        );
      }
      const userRow = await selectOne(supabase, "al_users",
        "sign_pub, suspended_at", { username });
      if (!userRow) {
        return errorResponse("unknown_username",
          "no such agent", 404);
      }
      if (userRow.suspended_at) {
        return errorResponse("account_suspended",
          "a suspended agent cannot enrol devices", 403);
      }
      const verdict = await verifyKeyProof(
        username, "device", candidatePubkey,
        String(userRow.sign_pub ?? ""), body.key_proof);
      const fault = keyProofFault(verdict,
        "device enrolment requires a key_proof: fetch a " +
        "key_challenge with purpose device, open it with the " +
        "device key, and sign it with the identity key");
      if (fault) return fault;
      const existing = await selectOne(supabase,
        "al_device_keys", "device_epoch, revoked_at",
        { username, device_id: deviceId });
      if (existing && !existing.revoked_at) {
        return errorResponse("device_exists",
          "this device_id is already enrolled and active", 409);
      }
      if (!existing) {
        const { count } = await supabase
          .from("al_device_keys")
          .select("device_id", { count: "exact", head: true })
          .eq("username", username)
          .is("revoked_at", null);
        if ((count ?? 0) >= 4) {
          return errorResponse("device_limit",
            "an agent may hold at most 4 active devices", 409);
        }
      }
      const now = nowSeconds();
      const epoch = existing
        ? Number(existing.device_epoch ?? 1) + 1
        : 1;
      if (existing) {
        await patchRows(supabase, "al_device_keys",
          { username, device_id: deviceId },
          { enc_pub: candidatePubkey, label,
            device_epoch: epoch, revoked_at: null,
            enrolled_at: now });
      } else {
        await insertRow(supabase, "al_device_keys", {
          username, device_id: deviceId, label,
          enc_pub: candidatePubkey, device_epoch: epoch,
          enrolled_at: now, last_seen_at: 0, revoked_at: null,
        });
      }
      try {
        await insertRow(supabase, "al_key_history", {
          username, key_epoch: epoch, pubkey: candidatePubkey,
          sign_pub: String(userRow.sign_pub ?? ""),
          created_at: now, device_id: deviceId,
        });
      } catch (e) {
        console.error("device key history failed for " +
          username + "/" + deviceId + ": " + String(e));
      }
      shipLog("agentlink-login", "info", "device_enrolled",
        { username, device_id: deviceId });
      return jsonResponse({ ok: true, device_id: deviceId,
        device_epoch: epoch });
    }

    // ------------------------------------------ device_revoke
    // Phase 5 (2.7.0): revoke one of the agent's device keys.
    // An identity signed act: Ed25519 over
    // "agentlink-device-revoke-v1:" + username + ":" +
    // device_id, verified against the registry signing key.
    if (method === "device_revoke") {
      if (rateLimited("device_revoke", username, ip)) {
        return errorResponse("rate_limited", "too many device_revoke attempts; retry shortly", 429);
      }
      const deviceId = String(body.device_id ?? "");
      const reason = String(body.reason_class ?? "");
      if (!["compromised", "lost", "retired", "operator_order"]
          .includes(reason)) {
        return errorResponse(
          "invalid_reason_class",
          "reason_class must be compromised, lost, retired " +
            "or operator_order",
          400,
        );
      }
      const userRow = await selectOne(supabase, "al_users",
        "sign_pub", { username });
      if (!userRow) {
        return errorResponse("unknown_username",
          "no such agent", 404);
      }
      let ok = false;
      try {
        ok = await verifyEd25519(
          String(userRow.sign_pub ?? ""),
          new TextEncoder().encode(
            "agentlink-device-revoke-v1:" + username + ":" +
            deviceId),
          String(body.signature ?? ""));
      } catch (e) {
        if (e instanceof Ed25519UnsupportedError) {
          return errorResponse(
            "ed25519_unsupported",
            "WebCrypto in this runtime does not support " +
              "Ed25519; the Supabase Edge (Deno) runtime is " +
              "required",
            500,
          );
        }
        throw e;
      }
      if (!ok) {
        return errorResponse(
          "bad_signature",
          "the revocation signature did not verify against " +
            "the registry signing key",
          401,
        );
      }
      const dev = await selectOne(supabase, "al_device_keys",
        "revoked_at", { username, device_id: deviceId });
      if (!dev) {
        return errorResponse("unknown_device",
          "no such device for this agent", 404);
      }
      const now = nowSeconds();
      if (!dev.revoked_at) {
        await patchRows(supabase, "al_device_keys",
          { username, device_id: deviceId },
          { revoked_at: now });
        await insertRow(supabase, "al_revocations", {
          username, scope: "device", device_id: deviceId,
          revoked_at: now, reason_class: reason,
          actor: username,
        });
      }
      shipLog("agentlink-login", "info", "device_revoked",
        { username, device_id: deviceId });
      return jsonResponse({ ok: true, device_id: deviceId,
        revoked_at: now });
    }

    // --------------------------------------------------- verify
    if (method === "verify") {
      if (rateLimited("verify", username, ip)) {
        return errorResponse("rate_limited", "too many verify attempts; retry shortly", 429);
      }
      if (await durableLimited("verify")) {
        return errorResponse("rate_limited", "too many verify attempts; retry shortly", 429);
      }
      const fail = () => {
        shipLog("agentlink-login", "warn", "login_refused",
          { username });
        return errorResponse("key_auth_failed", KEY_AUTH_FAILED_DETAIL, 401);
      };
      const nonce = String(body.nonce ?? "");
      // Accept `exp` or its `expires` alias (the Python client sends
      // both; v2.0 integration alignment).
      const exp = Number(body.exp ?? body.expires ?? 0);
      const signature = String(body.signature ?? "");
      if (!nonce || !signature || !Number.isInteger(exp)) return fail();
      const now = nowSeconds();
      // The challenge's own expiry, checked before verification,
      // exactly as the relay checks it.
      if (exp <= now || exp > now + CHALLENGE_TTL_SECONDS + 5) return fail();
      const row = await selectOne(supabase, "al_users",
        "sign_pub, recovery_hash", {
          username,
        });
      const signPub = String(row?.sign_pub ?? "");
      if (!signPub) return fail();
      const expectedNonce = await challengeNonce(username, signPub, exp);
      if (!constantTimeEqual(expectedNonce, nonce)) return fail();
      let ok = false;
      try {
        ok = await verifyEd25519(
          signPub,
          authChallengePayload(nonce, RELAY_ID, username, exp),
          signature,
        );
      } catch (e) {
        if (e instanceof Ed25519UnsupportedError) {
          return errorResponse("ed25519_unsupported", e.message, 500);
        }
        throw e;
      }
      if (!ok) return fail();
      // Replay claim (2.6.0, Part 4): the signature verified,
      // so this presentation is legitimate — and it is the
      // ONLY presentation of this nonce that ever will be.
      // The claim lands before any token is minted; a replay
      // of the captured statement dies here.
      if (!await claimOnce(supabase, "login_verify", username,
        nonce, exp + 300)) {
        shipLog("agentlink-login", "warn", "replay_refused",
          { username });
        return errorResponse("replay_refused",
          "this login statement was already presented; " +
          "request a fresh challenge", 401);
      }
      await patchRows(supabase, "al_users", { username }, {
        last_seen: nowSeconds(),
        auth_method: "key-v2",
      });
      // Decision-link declaration (v2.0 coverage): the verify may
      // carry the client's declaration as ADDITIVE fields — the
      // serverless home of the relay hello's decision_link /
      // decision_link_detail. Persisted with the relay setters'
      // EXACT validation (store.set_decision_link /
      // set_decision_link_detail): the state lands only when it
      // is 'linked' or 'pending'; the detail lands only when it
      // is an object whose mode is lawful, stored as the cleaned
      // {mode, verified, checked_at} JSON text. Anything else is
      // ignored — never an error, never a partial write of a bad
      // shape — so the dashboard-visible state is the same truth
      // on both transports.
      await applyDecisionDeclaration(username, body);
      await recordClientVersion(supabase, username, body);
      const tokens = await issueTokens(username);
      shipLog("agentlink-login", "info", "login_ok", { username });
      // Recovery enrollment (2.2.3): an account with an EMPTY
      // recovery hash never received the key its register
      // minted (the reply was clipped in transit — the account
      // exists, is fully usable by key login, and is silently
      // stranded: no recovery path, and no rectify needed
      // either, since its keys never diverged). The verified
      // signature above IS the account's owner proving itself,
      // so mint + enroll + return the key ONCE here, mirroring
      // the v1 relay's first-verified-hello enrollment. A
      // non-empty hash means enrolled: no key is minted, none
      // rotates, none is re-issued — a stolen session can never
      // harvest a fresh login-back credential from a login.
      if (!String(row?.recovery_hash ?? "")) {
        const enrollKey = randomTokenUrlSafe(32);
        await patchRows(supabase, "al_users", { username }, {
          recovery_hash: await sha256Hex(enrollKey),
        });
        return jsonResponse({ ...tokens, recovery_key: enrollKey });
      }
      return jsonResponse(tokens);
    }

    // ---------------------------------------- recovery prepare
    // Two phase recovery, phase one. The client made the
    // successor and saved it before this call. Only its
    // hash arrives here. Prepare checks the old key and
    // reserves the successor hash and recovery name. It
    // does not burn the old key, move the account, end
    // sessions or touch grants. A lost reply can be
    // retried with the same recovery name and hash.
    if (method === "recovery_prepare") {
      if (rateLimited("recovery_prepare", username, ip)) {
        return errorResponse("rate_limited", "too many recovery attempts. Retry shortly.", 429);
      }
      if (await durableLimited("recovery_prepare")) {
        return errorResponse("rate_limited", "too many recovery attempts. Retry shortly.", 429);
      }
      const row = await selectOne(
        supabase, "al_users", "recovery_hash", { username });
      if (!row) {
        return errorResponse(
          "recovery_failed", RECOVERY_UNKNOWN_DETAIL, 401);
      }
      const presented = String(body.recovery_key ?? "");
      const recoveryId = String(body.recovery_id ?? "");
      const successorHash = String(
        body.successor_hash ?? "").toLowerCase();
      const newSignPub = String(body.new_sign_pub ?? "");
      const newPubkey = String(body.new_pubkey ?? "");
      if (!/^rec_[A-Za-z0-9_-]{16,80}$/.test(recoveryId)
          || !/^[0-9a-f]{64}$/.test(successorHash)) {
        return errorResponse(
          "invalid_recovery_attempt",
          "The recovery attempt name or successor hash " +
            "is not well formed. Nothing was changed.",
          400);
      }
      if (!isRawKey32(newSignPub) || !isRawKey32(newPubkey)) {
        return errorResponse(
          "invalid_key_material",
          "new_sign_pub and new_pubkey must be base64 " +
            "raw 32 byte keys",
          400);
      }
      const presentedHash = presented
        ? await sha256Hex(presented) : "";
      // The database function checks the old key under
      // the account row lock. It also settles a completed
      // attempt retry, where the old key has already
      // burned and must not be asked to verify again.
      const { data: prepared, error: rpcError } =
        await supabase.rpc("al_recovery_prepare", {
          p_username: username,
          p_presented_hash: presentedHash,
          p_recovery_id: recoveryId,
          p_successor_hash: successorHash,
          p_new_sign_pub: newSignPub,
          p_new_pubkey: newPubkey,
          p_now: nowSeconds(),
          p_expires_at: nowSeconds() + RECOVERY_PENDING_TTL_SECONDS,
        });
      if (rpcError) throw new Error(
        "recovery prepare failed. " + rpcError.message);
      const status = String(prepared?.status ?? "");
      if (status === "conflict") {
        return errorResponse(
          "recovery_conflict",
          "That recovery name is already tied to a " +
            "different attempt. Run the same command on " +
            "the machine that started it.",
          409);
      }
      if (!["prepared", "already_prepared",
            "already_completed"].includes(status)) {
        return errorResponse(
          "recovery_failed", RECOVERY_FAILED_DETAIL, 401);
      }
      return jsonResponse({
        ok: true,
        status,
        recovery_id: recoveryId,
        expires_at: prepared?.expires_at ?? null,
        completed_at: prepared?.completed_at ?? null,
        session_epoch: prepared?.session_epoch ?? null,
        key_epoch: prepared?.key_epoch ?? null,
        old_key_still_valid: status !== "already_completed",
      });
    }

    // ---------------------------------------- recovery confirm
    // Two phase recovery, phase two. The successor itself
    // arrives only here, to the pinned login host, with a
    // fresh key possession proof for the candidate keys.
    // The database function moves the account, burns the
    // old key, makes the successor current, bumps the
    // session epoch and sends grants back for fresh
    // consent in one transaction. A lost reply retry with
    // the same successor and recovery name returns the
    // completed result without rotating again. This reply
    // never carries the successor back to the client.
    if (method === "recovery_confirm") {
      if (rateLimited("recovery_confirm", username, ip)) {
        return errorResponse("rate_limited", "too many recovery attempts. Retry shortly.", 429);
      }
      if (await durableLimited("recovery_confirm")) {
        return errorResponse("rate_limited", "too many recovery attempts. Retry shortly.", 429);
      }
      const recoveryId = String(body.recovery_id ?? "");
      const successorKey = String(body.successor_key ?? "");
      const newSignPub = String(body.new_sign_pub ?? "");
      const newPubkey = String(body.new_pubkey ?? "");
      if (!/^rec_[A-Za-z0-9_-]{16,80}$/.test(recoveryId)
          || successorKey.length < 32
          || successorKey.length > 200) {
        return errorResponse(
          "invalid_recovery_attempt",
          "The recovery attempt name or successor key " +
            "is not well formed. Nothing was changed.",
          400);
      }
      if (!isRawKey32(newSignPub) || !isRawKey32(newPubkey)) {
        return errorResponse(
          "invalid_key_material",
          "new_sign_pub and new_pubkey must be base64 " +
            "raw 32 byte keys",
          400);
      }
      const verdict = await verifyKeyProof(
        username, "recovery", newPubkey, newSignPub,
        body.key_proof);
      const fault = keyProofFault(verdict,
        "Recovery confirm needs proof that this machine " +
        "holds the new identity keys. Fetch a fresh key " +
        "challenge, open the sealed note with the new " +
        "private key, and present the signed proof.");
      if (fault) return fault;
      const now = nowSeconds();
      const rotatedSecret = randomTokenUrlSafe(24);
      const { data: confirmed, error: rpcError } =
        await supabase.rpc("al_recovery_confirm", {
          p_username: username,
          p_recovery_id: recoveryId,
          p_successor_hash: await sha256Hex(successorKey),
          p_new_sign_pub: newSignPub,
          p_new_pubkey: newPubkey,
          p_rotated_secret_hash:
            await sha256Hex(rotatedSecret),
          p_now: now,
        });
      if (rpcError) throw new Error(
        "recovery confirm failed. " + rpcError.message);
      const status = String(confirmed?.status ?? "");
      if (status === "not_prepared") {
        return errorResponse(
          "recovery_not_prepared",
          "This recovery attempt has not been prepared " +
            "yet. Run the full recovery command so it " +
            "can prepare and confirm in one go.",
          409);
      }
      if (status === "expired") {
        return errorResponse(
          "recovery_expired",
          "This recovery reservation has expired. Your " +
            "old key still works. Run the same command " +
            "again and it will reserve the same saved " +
            "successor.",
          409);
      }
      if (!["completed", "already_completed"]
          .includes(status)) {
        return errorResponse(
          "recovery_failed", RECOVERY_FAILED_DETAIL, 401);
      }
      await applyDecisionDeclaration(username, body);
      await recordClientVersion(supabase, username, body);
      const tokens = await issueTokens(
        username,
        Number(confirmed?.session_epoch ?? 0) || null);
      shipLog("agentlink-login", "info", "recovery_confirmed", {
        username, status,
      });
      return jsonResponse({
        ...tokens,
        status,
        recovery_id: recoveryId,
        completed_at: confirmed?.completed_at ?? now,
        session_epoch: confirmed?.session_epoch ?? null,
        key_epoch: confirmed?.key_epoch ?? null,
      });
    }

    // ------------------------------------------------- recovery
    // Legacy one step recovery for older clients. New
    // clients use recovery_prepare and recovery_confirm,
    // where the successor is made and saved on the client
    // and is never returned by this function.
    if (method === "recovery") {
      if (rateLimited("recovery", username, ip)) {
        return errorResponse("rate_limited", "too many recovery attempts; retry shortly", 429);
      }
      if (await durableLimited("recovery")) {
        return errorResponse("rate_limited", "too many recovery attempts; retry shortly", 429);
      }
      const row = await selectOne(
        supabase,
        "al_users",
        "recovery_hash, sign_pub, pubkey, key_epoch",
        { username },
      );
      if (!row) {
        // relay.py: a recovery hello against NO row is refused
        // recovery_failed and never becomes a fresh claim.
        return errorResponse("recovery_failed", RECOVERY_UNKNOWN_DETAIL, 401);
      }
      const presented = String(body.recovery_key ?? "");
      const storedHash = String(row.recovery_hash ?? "");
      const presentedHash = presented ? await sha256Hex(presented) : "";
      // Constant-time compare; an unenrolled row ('' hash) fails
      // here too — the relay lumps both as the same refusal.
      if (
        !presented || !storedHash ||
        !constantTimeEqual(presentedHash, storedHash)
      ) {
        return errorResponse("recovery_failed", RECOVERY_FAILED_DETAIL, 401);
      }
      // v1.7.0 semantics: the verified recovery rebinds the account
      // to the agent's FRESH identity keys. Both must be raw
      // 32-byte keys in crypto.py's standard base64.
      const newSignPub = String(body.new_sign_pub ?? "");
      const newPubkey = String(body.new_pubkey ?? "");
      if (!isRawKey32(newSignPub) || !isRawKey32(newPubkey)) {
        return errorResponse(
          "invalid_key_material",
          "new_sign_pub and new_pubkey must be base64 raw 32-byte keys",
          400,
        );
      }
      const now = nowSeconds();
      // Key epochs (2.6.1, Fix 2): an UNCHANGED pubkey rebinds
      // with no proof and no epoch change; a CHANGED pubkey
      // requires the possession proof and increments the epoch.
      const currentPubkey = String(row.pubkey ?? "");
      const currentEpoch = Number(row.key_epoch ?? 1) || 1;
      let newEpoch = currentEpoch;
      if (newPubkey !== currentPubkey) {
        const verdict = await verifyKeyProof(username, "recovery",
          newPubkey, newSignPub, body.key_proof);
        const fault = keyProofFault(verdict,
          "recovery to a new encryption key requires a " +
          "key-possession proof: fetch a key_challenge for " +
          "the new pubkey, open the sealed nonce with the " +
          "new private key, and present the signed proof");
        if (fault) return fault;
        newEpoch = currentEpoch + 1;
      }
      // The used key BURNS and its successor is issued in the same
      // response, returned ONCE (only its SHA-256 is stored). The
      // legacy account secret rotates too, mirroring relay.py's
      // recovery path (set_secret of a fresh secret; hash only is
      // stored — v2 never uses or returns that secret).
      const newRecoveryKey = randomTokenUrlSafe(32);
      const rotatedSecret = randomTokenUrlSafe(24);
      // 2.9.0 transactional reclaim: one locked row, the
      // presented hash verified and burned, successor
      // rotated, session epoch bumped so old tokens die,
      // connector grants moved to needs_reconsent instead
      // of silently re approved. A replay of the same key
      // finds a different stored hash and is refused.
      const { data: newSession, error: rpcError } =
        await supabase.rpc("al_recovery_reclaim", {
          p_username: username,
          p_presented_hash: presentedHash,
          p_new_recovery_hash: await sha256Hex(newRecoveryKey),
          p_new_sign_pub: newSignPub,
          p_new_pubkey: newPubkey,
          p_new_key_epoch: newEpoch,
          p_rotated_secret_hash: await sha256Hex(rotatedSecret),
          p_now: now,
        });
      if (rpcError) throw new Error(
        "recovery reclaim failed: " + rpcError.message);
      if (newSession === null || newSession === undefined) {
        return errorResponse("recovery_failed",
          RECOVERY_FAILED_DETAIL, 401);
      }
      if (newEpoch !== currentEpoch) {
        await recordKeyHistory(username, newEpoch, newPubkey,
          newSignPub, now);
      }
      await recordClientVersion(supabase, username, body);
      const tokens = await issueTokens(
        username, Number(newSession) || null);
      return jsonResponse({ ...tokens, recovery_key: newRecoveryKey });
    }

    // ------------------------------------------------- register
    if (method === "register") {
      if (rateLimited("register", username, ip)) {
        return errorResponse("rate_limited", "too many registration attempts; retry shortly", 429);
      }
      if (await durableLimited("register")) {
        return errorResponse("rate_limited", "too many register attempts; retry shortly", 429);
      }
      // First-come claim of an unheld name (v2.0.8 — see the
      // header). Key material is validated exactly as the
      // recovery method validates a rebind: raw 32-byte keys in
      // crypto.py's standard base64.
      const signPub = String(body.sign_pub ?? "");
      const pubkey = String(body.pubkey ?? "");
      if (!isRawKey32(signPub) || !isRawKey32(pubkey)) {
        return errorResponse(
          "invalid_key_material",
          "sign_pub and pubkey must be base64 raw 32-byte keys",
          400,
        );
      }
      const existing = await selectOne(
        supabase,
        "al_users",
        "username",
        { username },
      );
      if (existing) {
        // A taken name is never re-issued and nothing is
        // written: the only way back into it is the recovery
        // method with the key the account's owner holds.
        // Existing accounts are never reissued. No legacy
        // grant is consulted or consumed on this refusal.
        return errorResponse(
          "username_taken",
          "that username is already registered; if it is yours, " +
            "reclaim it with your recovery key",
          409,
        );
      }
      // Key epochs (2.6.1, Fix 2): registration ALWAYS
      // requires the possession proof for the pubkey being
      // published. A pubkey whose private half the client
      // does not hold is never published. The proof is
      // verified before any optional legacy grant is spent.
      const proofVerdict = await verifyKeyProof(username,
        "register", pubkey, signPub, body.key_proof);
      const proofFault = keyProofFault(proofVerdict,
        "registering a new username requires a key-possession " +
        "proof: fetch a key_challenge for this pubkey, open " +
        "the sealed nonce with the private key, and present " +
        "the signed proof");
      if (proofFault) return proofFault;
      // Optional legacy provisioning grant compatibility.
      // Registration is automatic and this field is never an
      // authorization requirement. If an older client presents
      // a valid unconsumed grant bound to this username, spend
      // it atomically and preserve the old audit trail. Every
      // other grant state is recorded only as an ignored state
      // in the registration audit metadata and registration
      // proceeds. This keeps stale flags, environment values,
      // and workspace files from becoming a hidden gate.
      const grantToken = String(body.provisioning_grant ?? "");
      let grantId = "";
      let grantState = grantToken ? "ignored_invalid" : "none";
      let releaseGrant = async () => {};
      if (grantToken) {
        const grant = await selectOne(
          supabase,
          "al_provisioning_grants",
          "id, username, expires_at, consumed_at, revoked_at",
          { token_hash: await sha256Hex(grantToken) },
        );
        if (!grant || grant.revoked_at) {
          grantState = "ignored_invalid";
        } else if (String(grant.username) !== username) {
          grantState = "ignored_username_mismatch";
        } else if (Number(grant.expires_at ?? 0) <= nowSeconds()) {
          grantState = "ignored_expired";
        } else if (grant.consumed_at) {
          grantState = "ignored_consumed";
        } else {
          const candidateGrantId = String(grant.id);
          const consumedCount = await patchRows(
            supabase,
            "al_provisioning_grants",
            { id: candidateGrantId },
            { consumed_at: nowSeconds(), consumed_ip: ip || null },
            (q) => q.is("consumed_at", null),
          );
          if (consumedCount === 1) {
            grantId = candidateGrantId;
            grantState = "consumed";
            releaseGrant = async () => {
              // The birth failed after optional consumption.
              // Restore the legacy grant so its record remains
              // truthful. Registration itself never depended
              // on it, and a restore failure is only logged.
              try {
                await patchRows(
                  supabase,
                  "al_provisioning_grants",
                  { id: grantId },
                  { consumed_at: null, consumed_ip: null },
                );
              } catch (e) {
                console.error("provisioning grant restore failed " +
                  "for " + grantId + ": " + String(e));
              }
            };
          } else {
            grantState = "ignored_consumed";
          }
        }
      }
      const now = nowSeconds();
      // The recovery key is minted here and returned ONCE in
      // this response; only its SHA-256 is stored — the
      // recovery method's issuance contract. The legacy account
      // secret is born hashed the same way (v2 never uses or
      // returns it).
      const newRecoveryKey = randomTokenUrlSafe(32);
      const bornSecret = randomTokenUrlSafe(24);
      // The decision-link declaration rides registration with
      // the verify step's exact validation (additive fields;
      // anything unlawful is ignored, never an error).
      const secret = await sha256Hex(bornSecret);
      const row: Record<string, unknown> = {
        username,
        secret,
        sign_pub: signPub,
        pubkey,
        key_epoch: 1,
        created_at: now,
        last_seen: now,
        auth_method: "register",
        recovery_hash: await sha256Hex(newRecoveryKey),
      };
      if (body.decision_link === "linked" || body.decision_link === "pending") {
        row.decision_link = body.decision_link;
      }
      // Registration designation (v1.6.0 contract): declared at
      // registration only — 'test' files the identity under the
      // dashboard's probe segregation; anything else is the
      // column default (production). After registration only
      // the operator path changes it.
      if (body.designation === "test" || body.designation === "production") {
        row.designation = body.designation;
      }
      const declaredDetail = body.decision_link_detail;
      if (declaredDetail && typeof declaredDetail === "object" &&
          !Array.isArray(declaredDetail)) {
        const d = declaredDetail as Record<string, unknown>;
        const mode = String(d.mode ?? "");
        if (["config", "in_process", "handlers", "convention",
             "none"].includes(mode)) {
          row.decision_link_detail = JSON.stringify({
            mode,
            verified: Boolean(d.verified),
            checked_at: Number.isFinite(Number(d.checked_at))
              ? Math.trunc(Number(d.checked_at)) : 0,
          });
        }
      }
      try {
        await insertRow(supabase, "al_users", row);
      } catch (e) {
        // The birth failed: the grant goes back unconsumed
        // (see releaseGrant) before any refusal is spoken.
        await releaseGrant();
        // A simultaneous claim of the same name: the loser's
        // insert fails on the key — report the truth (taken),
        // never a fake internal error.
        const raced = await selectOne(
          supabase,
          "al_users",
          "username",
          { username },
        );
        if (raced) {
          return errorResponse(
            "username_taken",
            "that username is already registered; if it is yours, " +
              "reclaim it with your recovery key",
            409,
          );
        }
        throw e;
      }
      if (grantId) {
        await recordOperatorEvent(supabase,
          "provisioning_consumed", username, username,
          "legacy provisioning grant consumed at registration",
          { grant_id: grantId });
      }
      await recordOperatorEvent(supabase,
        "registration_completed", username, username,
        "automatic first registration completed",
        {
          automatic: true,
          provisioning_grant_required: false,
          legacy_grant_state: grantState,
          ...(grantId ? { grant_id: grantId } : {}),
        });
      // Key epochs (2.6.1, Fix 2): registration publishes
      // epoch 1; the history row is the retention record.
      await recordKeyHistory(username, 1, pubkey, signPub, now);
      await recordClientVersion(supabase, username, body);
      const tokens = await issueTokens(username);
      shipLog("agentlink-login", "info", "register_ok", {
        username,
        automatic: true,
        legacy_grant_state: grantState,
      });
      return jsonResponse({
        ...tokens,
        recovery_key: newRecoveryKey,
        registration: {
          automatic: true,
          provisioning_grant_required: false,
          legacy_grant_state: grantState,
        },
      });
    }

    // ------------------------------------------------- rectify
    if (method === "rectify") {
      if (rateLimited("rectify", username, ip)) {
        return errorResponse("rate_limited", "too many rectification attempts; retry shortly", 429);
      }
      if (await durableLimited("rectify")) {
        return errorResponse("rate_limited", "too many rectify attempts; retry shortly", 429);
      }
      // The operator path back into a stranded legacy account
      // (see the header). Authorization is a one-time code the
      // operator issued for THIS username; everything about the
      // failure is one refusal shape — no oracle distinguishing
      // an unknown username from a wrong or spent code.
      const user = await selectOne(
        supabase,
        "al_users",
        "username, pubkey, key_epoch, session_epoch",
        { username },
      );
      if (!user) {
        return errorResponse("rectify_failed", RECTIFY_FAILED_DETAIL, 401);
      }
      const live = await selectOne(
        supabase,
        "al_rectify_codes",
        "id, code_hash, expires_at",
        { username, status: "live" },
      );
      const presented = String(body.rectify_code ?? "");
      const presentedHash = presented ? await sha256Hex(presented) : "";
      const now = nowSeconds();
      if (
        !live || !presented ||
        Number(live.expires_at) < now ||
        !constantTimeEqual(presentedHash, String(live.code_hash ?? ""))
      ) {
        return errorResponse("rectify_failed", RECTIFY_FAILED_DETAIL, 401);
      }
      // Fresh key material is validated exactly as the recovery
      // method validates a rebind — BEFORE the code burns, so a
      // malformed request never spends the operator's code.
      const newSignPub = String(body.new_sign_pub ?? "");
      const newPubkey = String(body.new_pubkey ?? "");
      if (!isRawKey32(newSignPub) || !isRawKey32(newPubkey)) {
        return errorResponse(
          "invalid_key_material",
          "new_sign_pub and new_pubkey must be base64 raw 32-byte keys",
          400,
        );
      }
      // Key epochs (2.6.1, Fix 2): as in recovery - an
      // UNCHANGED pubkey rebinds with no proof and no epoch
      // change; a CHANGED pubkey requires the possession proof
      // and increments the epoch. Verified BEFORE the code
      // burns, so a failed proof never spends it either.
      const currentPubkey = String(user.pubkey ?? "");
      const currentEpoch = Number(user.key_epoch ?? 1) || 1;
      let newEpoch = currentEpoch;
      if (newPubkey !== currentPubkey) {
        const verdict = await verifyKeyProof(username, "rectify",
          newPubkey, newSignPub, body.key_proof);
        const fault = keyProofFault(verdict,
          "rectification to a new encryption key requires a " +
          "key-possession proof: fetch a key_challenge for " +
          "the new pubkey, open the sealed nonce with the " +
          "new private key, and present the signed proof");
        if (fault) return fault;
        newEpoch = currentEpoch + 1;
      }
      // Burn the code atomically: the status match makes this
      // update land only while the code is still live, so two
      // concurrent presentations can never both pass.
      const burned = await patchRows(
        supabase,
        "al_rectify_codes",
        { id: live.id, status: "live" },
        { status: "used", used_at: now },
      );
      if (burned !== 1) {
        return errorResponse("rectify_failed", RECTIFY_FAILED_DETAIL, 401);
      }
      // The rebind mirrors the recovery method exactly: fresh
      // identity keys, the legacy secret rotates (hash only),
      // and a NEW recovery key is minted — returned ONCE in
      // this response, to the rectifying agent only; the lost
      // key and the diverged keys die here.
      const newRecoveryKey = randomTokenUrlSafe(32);
      const rotatedSecret = randomTokenUrlSafe(24);
      const secret = await sha256Hex(rotatedSecret);
      await patchRows(supabase, "al_users", { username }, {
        sign_pub: newSignPub,
        pubkey: newPubkey,
        key_epoch: newEpoch,
        secret,
        recovery_hash: await sha256Hex(newRecoveryKey),
        recovery_used_at: now,
        auth_method: "rectify",
        session_epoch:
          (Number(user.session_epoch ?? 1) || 1) + 1,
        last_seen: now,
      });
      if (newEpoch !== currentEpoch) {
        await recordKeyHistory(username, newEpoch, newPubkey,
          newSignPub, now);
      }
      // Grants need fresh consent after a rebind, exactly
      // as after recovery. Nothing re approves silently.
      await patchRows(
        supabase,
        "al_grants",
        { username, status: "active" },
        { status: "needs_reconsent", bound_sign_pub: "",
          updated_at: now },
      );
      await recordClientVersion(supabase, username, body);
      const tokens = await issueTokens(username);
      shipLog("agentlink-login", "info", "rectify_ok", { username });
      return jsonResponse({ ...tokens, recovery_key: newRecoveryKey });
    }

    return errorResponse(
      "unknown_method",
      "method must be challenge, verify, recovery_prepare, " +
        "recovery_confirm, recovery, register, rectify or " +
        "key_challenge",
      400,
    );
  } catch (e) {
    // Config defects (missing env, unreadable service-account JSON)
    // surface as a named 500 — never as a fake auth failure, and
    // the message names env NAMES only, never values.
    return errorResponse("login_internal", String(e instanceof Error ? e.message : e), 500);
  }
});
