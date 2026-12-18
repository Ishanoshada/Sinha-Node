// In-memory revocation list / one-time-use (replay) guard.
// For multi-process deployments, back the same interface with Redis/DB.

/** Revoked ids (`jti` or family ids) with optional automatic expiry. */
export class RevocationList {
  constructor(options = {}) {
    this._items = new Map();
    this._clock = options.clock ?? (() => Date.now() / 1000);
    this._max = options.maxEntries ?? options.max_entries ?? 1_000_000;
    this._ops = 0;
  }

  _purgeLocked(now) {
    for (const [key, until] of this._items) {
      if (until !== null && until <= now) this._items.delete(key);
    }
  }

  /** Revoke `ident`; `until` (epoch secs, e.g. the token's `exp`) lets it be forgotten. */
  revoke(ident, until = null) {
    if (until === undefined) until = null;
    const now = this._clock();
    this._ops += 1;
    if (this._ops % 256 === 0 || this._items.size >= this._max) this._purgeLocked(now);
    if (this._items.has(ident)) {
      const cur = this._items.get(ident);
      this._items.set(ident, cur === null || until === null ? null : Math.max(cur, until));
      return;
    }
    if (this._items.size >= this._max) {
      const err = new Error("revocation list is full");
      err.name = "MemoryError";
      throw err;
    }
    this._items.set(ident, until);
  }

  /** Atomically mark `ident` used. True the first time, false on replay. */
  consume(ident, until = null) {
    if (until === undefined) until = null;
    const now = this._clock();
    this._ops += 1;
    if (this._ops % 256 === 0) this._purgeLocked(now);
    if (this._items.has(ident)) {
      const cur = this._items.get(ident);
      if (cur === null || cur > now) return false;
    } else if (this._items.size >= this._max) {
      this._purgeLocked(now);
      if (this._items.size >= this._max) {
        const err = new Error("revocation list is full");
        err.name = "MemoryError";
        throw err;
      }
    }
    this._items.set(ident, until);
    return true;
  }

  isRevoked(ident) {
    const now = this._clock();
    if (!this._items.has(ident)) return false;
    const until = this._items.get(ident);
    if (until !== null && until <= now) {
      this._items.delete(ident);
      return false;
    }
    return true;
  }

  is_revoked(ident) {
    return this.isRevoked(ident);
  }

  purge() {
    const before = this._items.size;
    this._purgeLocked(this._clock());
    return before - this._items.size;
  }

  get size() {
    return this._items.size;
  }

  has(ident) {
    return typeof ident === "string" && this.isRevoked(ident);
  }
}

/** Duck-typed revocation check supporting both JS and Python-style lists. */
export function isRevokedIn(revocations, ident) {
  return typeof revocations.isRevoked === "function"
    ? revocations.isRevoked(ident)
    : revocations.is_revoked(ident);
}
