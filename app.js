/* SafeNotes v3 — one code opens, encrypts and saves notes. No login.
   The code the user types IS both the lookup key and the encryption
   password, like Coded Pad. The server only ever sees
   SHA-256(code) and the encrypted payload {v, salt, iv, ct} — never
   the code itself, never a plaintext note.
   Encryption: AES-GCM-256, key from the code via PBKDF2-SHA-256
   (200,000 rounds, random 16-byte salt, random 12-byte IV per save).
   A new code just opens an empty notes space. Forgot the code =
   the notes cannot be recovered, by anyone. */

"use strict";

var PBKDF2_ROUNDS = 200000;

var currentCode = null;     // memory only, cleared on Lock
var currentHash = null;     // SHA-256(code) hex, memory only
var notes = [];             // [{id, title, body, updatedAt}] decrypted, memory only
var editingId = null;       // internal id of the note being edited, memory only, never shown

function $(id) { return document.getElementById(id); }
var enc = new TextEncoder();
var dec = new TextDecoder();

/* ---------- base64 helpers ---------- */
function bufToB64(buf) {
  var bytes = new Uint8Array(buf);
  var bin = "";
  for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function b64ToBuf(str) {
  var bin = atob(str);
  var bytes = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

/* ---------- crypto ---------- */
function randomBytes(n) {
  var b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}
function lookupHash(code) {
  return crypto.subtle.digest("SHA-256", enc.encode(code)).then(function (digest) {
    var bytes = new Uint8Array(digest);
    var hex = "";
    for (var i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
    return hex;
  });
}
function deriveKey(password, salt) {
  return crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"])
    .then(function (base) {
      return crypto.subtle.deriveKey(
        { name: "PBKDF2", salt: salt, iterations: PBKDF2_ROUNDS, hash: "SHA-256" },
        base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    });
}
function encryptNote(obj, password) {
  var salt = randomBytes(16);
  var iv = randomBytes(12);
  return deriveKey(password, salt).then(function (key) {
    return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, enc.encode(JSON.stringify(obj)));
  }).then(function (ct) {
    return { v: 1, salt: bufToB64(salt), iv: bufToB64(iv), ct: bufToB64(ct) };
  });
}
function decryptNote(payload, password) {
  if (!payload || payload.v !== 1 || !payload.salt || !payload.iv || !payload.ct) {
    return Promise.reject(new Error("bad payload"));
  }
  return deriveKey(password, b64ToBuf(payload.salt)).then(function (key) {
    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBuf(payload.iv) },
      key, b64ToBuf(payload.ct));
  }).then(function (pt) {
    return JSON.parse(dec.decode(pt));
  });
}

/* ---------- status ---------- */
function setStatus(el, msg, kind, focusIt) {
  el.textContent = msg;
  el.className = "status" + (kind ? " " + kind : "");
  if (focusIt) el.focus();
}

/* ---------- panels ---------- */
function showPanel(name) {
  var landing = name === "landing";
  $("landingPanel").hidden = !landing;
  $("notesPanel").hidden = landing;
  var panel = landing ? $("landingPanel") : $("notesPanel");
  panel.classList.remove("anim");
  void panel.offsetWidth;
  panel.classList.add("anim");
  (landing ? $("codeInput") : $("noteBody")).focus();
}

/* ---------- show / hide code ---------- */
$("showCodeBtn").addEventListener("click", function () {
  var input = $("codeInput");
  var show = input.type === "password";
  input.type = show ? "text" : "password";
  $("showCodeBtn").textContent = show ? "Hide" : "Show";
  $("showCodeBtn").setAttribute("aria-pressed", show ? "true" : "false");
  input.focus();
});

/* ---------- notes list ---------- */
function titleOf(body) {
  var first = (body || "").split("\n").map(function (l) { return l.trim(); })
    .filter(function (l) { return l.length > 0; })[0] || "";
  if (!first) return "Untitled note";
  return first.length > 60 ? first.slice(0, 60) + "…" : first;
}
function renderList() {
  var list = $("notesList");
  list.textContent = "";
  $("notesEmpty").hidden = notes.length > 0;
  notes.forEach(function (n) {
    var li = document.createElement("li");
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "open-note" + (n.id === editingId ? " active" : "");
    btn.textContent = n.title;
    if (n.updatedAt) {
      var date = document.createElement("span");
      date.className = "note-date";
      date.textContent = new Date(n.updatedAt).toLocaleString();
      btn.appendChild(date);
    }
    btn.addEventListener("click", function () {
      editingId = n.id;
      $("noteBody").value = n.body || "";
      setStatus($("saveStatus"), "", "");
      renderList();
      $("noteBody").focus();
    });
    li.appendChild(btn);
    list.appendChild(li);
  });
}
function startNewNote() {
  editingId = null;
  $("noteBody").value = "";
  setStatus($("saveStatus"), "", "");
  renderList();
  $("noteBody").focus();
}

/* ---------- open: one code, new or used ---------- */
function openNotes() {
  var code = $("codeInput").value.trim();
  if (!code) { setStatus($("landingStatus"), "Enter a code.", "error", true); return; }
  var btn = $("openBtn");
  btn.disabled = true;
  btn.textContent = "Opening…";
  setStatus($("landingStatus"), "Opening…", "");

  lookupHash(code).then(function (hash) {
    return fetch("/api/open?passwordHash=" + encodeURIComponent(hash), {
      headers: { Accept: "application/json" }
    }).then(function (res) {
      if (res.status === 404) return { notes: [] };
      if (!res.ok) throw new Error("open failed");
      return res.json();
    }).then(function (data) {
      var items = (data && data.notes) || [];
      var decrypted = [];
      var chain = Promise.resolve();
      items.forEach(function (item) {
        chain = chain.then(function () {
          return decryptNote(item.payload, code).then(function (obj) {
            decrypted.push({
              id: item.id,
              payload: item.payload,
              title: obj.title || titleOf(obj.body),
              body: obj.body || "",
              updatedAt: obj.updatedAt || ""
            });
          });
        });
      });
      return chain.then(function () {
        return { hash: hash, decrypted: decrypted };
      });
    }).then(function (result) {
      currentCode = code;
      currentHash = result.hash;
      // Keep each note's encrypted payload alongside the decrypted
      // text: saves send the full list back, so the newest vault is
      // always complete.
      notes = result.decrypted.sort(function (a, b) {
        return String(b.updatedAt || "").localeCompare(String(a.updatedAt || ""));
      });
      startNewNote();
      setStatus($("landingStatus"), "", "");
      showPanel("notes");
    });
  }).catch(function () {
    setStatus($("landingStatus"), "Could not open these notes.", "error", true);
  }).finally(function () {
    btn.disabled = false;
    btn.textContent = "Open";
  });
}
$("openBtn").addEventListener("click", openNotes);
$("codeInput").addEventListener("keydown", function (e) {
  if (e.key === "Enter") { e.preventDefault(); openNotes(); }
});

/* ---------- lock: forget everything in memory ---------- */
$("lockBtn").addEventListener("click", function () {
  currentCode = null;
  currentHash = null;
  notes = [];
  editingId = null;
  $("codeInput").value = "";
  $("noteBody").value = "";
  setStatus($("landingStatus"), "", "");
  setStatus($("saveStatus"), "", "");
  showPanel("landing");
});

/* ---------- save ---------- */
function saveNote() {
  if (!currentCode || !currentHash) { setStatus($("saveStatus"), "Open first.", "error", true); return; }
  var body = $("noteBody").value;
  if (!body.trim()) { setStatus($("saveStatus"), "Write something first.", "error", true); return; }

  var btn = $("saveBtn");
  btn.disabled = true;
  btn.textContent = "Saving…";
  setStatus($("saveStatus"), "Saving…", "");

  var note = { title: titleOf(body), body: body, updatedAt: new Date().toISOString() };
  encryptNote(note, currentCode).then(function (payload) {
    // Send the FULL note list on every save: the server writes a new
    // vault with exactly this list, so an edit can never drop a note.
    var outgoing = notes.map(function (n) {
      if (n.id === editingId) return { id: n.id, payload: payload };
      return { id: n.id, payload: n.payload };
    });
    var isNew = !editingId || !notes.some(function (n) { return n.id === editingId; });
    if (isNew) outgoing.unshift({ id: null, payload: payload });
    return fetch("/api/save", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passwordHash: currentHash, notes: outgoing })
    }).then(function (res) {
      if (!res.ok) throw new Error("save failed");
      return res.json();
    }).then(function (data) {
      if (!data || !data.saved || !Array.isArray(data.ids)) throw new Error("save failed");
      // Server returns ids in request order. Apply them to the local
      // list (new notes get their id here). Ids stay in memory only.
      var updated = outgoing.map(function (item, i) {
        if (item.payload === payload) {
          return { id: data.ids[i], payload: item.payload, title: note.title, body: body, updatedAt: note.updatedAt };
        }
        var local = notes.find(function (n) { return n.id === item.id; });
        var base = local || { title: note.title, body: body, updatedAt: note.updatedAt };
        return { id: data.ids[i], payload: item.payload, title: base.title, body: base.body, updatedAt: base.updatedAt };
      });
      // The note just saved is first if it was new, else keep order.
      notes = updated.sort(function (a, b) {
        return String(b.updatedAt || "").localeCompare(String(a.updatedAt || ""));
      });
      var mine = notes.find(function (n) { return n.payload === payload; });
      editingId = mine ? mine.id : editingId;
      renderList();
      setStatus($("saveStatus"), "Saved.", "ok");
    });
  }).catch(function () {
    setStatus($("saveStatus"), "Could not save. Try again.", "error", true);
  }).finally(function () {
    btn.disabled = false;
    btn.textContent = "Save";
  });
}
$("saveBtn").addEventListener("click", saveNote);
$("noteBody").addEventListener("keydown", function (e) {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); saveNote(); }
});
$("newNoteBtn").addEventListener("click", startNewNote);
