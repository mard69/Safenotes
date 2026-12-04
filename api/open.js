import { list } from "@vercel/blob";

export default async function handler(req, res) {
  const passwordHash = String(req.query.passwordHash || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(passwordHash)) {
    return res.status(400).json({ error: "Bad request." });
  }
  try {
    // No vault for this hash = a new code: empty list, not an error.
    // A new code is how you start, so the client just opens an empty space.
    const { blobs } = await list({ prefix: `vaults/${passwordHash}/`, limit: 100 });
    if (!blobs.length) {
      res.setHeader("Cache-Control", "no-store");
      return res.status(200).json({ notes: [] });
    }
    // Newest vault wins. Every save writes a new pathname, so older
    // vaults are still there if a list result is briefly stale.
    blobs.sort((a, b) => new Date(b.uploadedAt) - new Date(a.uploadedAt));
    const r = await fetch(blobs[0].url, { cache: "no-store" });
    if (!r.ok) {
      res.setHeader("Cache-Control", "no-store");
      return res.status(200).json({ notes: [] });
    }
    const data = await r.json().catch(() => null);
    const notes = data && Array.isArray(data.notes)
      ? data.notes.filter((n) => n && typeof n.id === "string" && n.payload)
      : [];
    res.setHeader("Cache-Control", "no-store");
    return res.status(200).json({ notes });
  } catch (e) {
    console.error("api/open failed:", e && e.message ? e.message : e);
    return res.status(500).json({ error: "Could not open. Try again." });
  }
}
