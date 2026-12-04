import { put, list } from "@vercel/blob";

// Storage layout (v3.1): one vault blob per password hash, a NEW
// pathname on every save — nothing is ever deleted or overwritten.
//   vaults/<passwordHash>/<timestamp>-<random>.json
//   = { notes: [{ id, payload }] }
// Open lists the prefix and reads the newest vault by uploadedAt.
// Why: Vercel Blob list() can briefly return stale results after a
// delete + put of the same pathname, which made edits fail and opens
// look empty. With append-only vaults, a stale list can at worst
// return the previous vault (slightly old notes), never an empty one
// for a code that has notes, and saves never depend on list() at all
// for the write itself. The client sends its full note list on every
// save, so the newest vault is always complete.

const ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789";

function makeId() {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  let id = "";
  for (const b of bytes) id += ALPHABET[b % ALPHABET.length];
  return id;
}

function makeSuffix() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  let s = "";
  for (const b of bytes) s += ALPHABET[b % ALPHABET.length];
  return s;
}

function validPayload(p) {
  return (
    p && typeof p === "object" &&
    p.v === 1 &&
    typeof p.salt === "string" && p.salt.length > 0 && p.salt.length <= 64 &&
    typeof p.iv === "string" && p.iv.length > 0 && p.iv.length <= 64 &&
    typeof p.ct === "string" && p.ct.length > 0 && p.ct.length <= 1000000
  );
}

function validHash(h) {
  return typeof h === "string" && /^[0-9a-f]{64}$/.test(h);
}

function validId(id) {
  return typeof id === "string" && /^[a-z0-9]{8}$/.test(id);
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed." });
  }
  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
    const passwordHash = body.passwordHash;
    const incoming = body.notes;
    if (!validHash(passwordHash)) {
      return res.status(400).json({ error: "Bad request." });
    }
    if (!Array.isArray(incoming) || incoming.length > 100) {
      return res.status(400).json({ error: "Bad request." });
    }
    // Validate every note, assign an internal id to any new one.
    // Ids are server-side only: they link notes across saves and are
    // never displayed to the user.
    const seen = new Set();
    const notes = [];
    for (const n of incoming) {
      if (!n || typeof n !== "object" || !validPayload(n.payload)) {
        return res.status(400).json({ error: "Bad payload." });
      }
      let id = validId(n.id) ? n.id : null;
      if (!id) {
        do { id = makeId(); } while (seen.has(id));
      }
      if (seen.has(id)) {
        return res.status(400).json({ error: "Bad request." });
      }
      seen.add(id);
      notes.push({ id, payload: n.payload });
    }

    const pathname = `vaults/${passwordHash}/${Date.now()}-${makeSuffix()}.json`;
    await put(pathname, JSON.stringify({ notes }), {
      access: "public",
      contentType: "application/json",
      addRandomSuffix: false,
    });

    // Ids back in request order, so the browser can track which note
    // is which for later edits. Kept in memory, never displayed.
    return res.status(200).json({ saved: true, ids: notes.map((n) => n.id) });
  } catch (e) {
    console.error("api/save failed:", e && e.message ? e.message : e);
    return res.status(500).json({ error: "Could not save. Try again." });
  }
}
