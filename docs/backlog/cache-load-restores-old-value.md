---
worth: later
where: app/store/cached.go:GetWithFormat
added: 2026-12-30
---
# a read that started before a write can put the old value back into the cache

With `--cache.enabled`, a read of a key that is not cached loads the row and then stores it. When a
write commits and invalidates between the two steps, the key is not in the cache yet, so there is
nothing to remove, and the read then stores the old value. It stays until the next write of that key,
an eviction or a restart, since the cache has no TTL. `Delete` has the same window and makes it wider by
invalidating before it deletes the row.

Reproduced on lcw alone, with v2.1.0 and v2.1.5: hold the loader, call `Invalidate`, release the loader,
and the next `Get` returns the old value. The lock added in lcw v2.1.5 does not cover the load.

Fix: a load that began before an invalidation of its key must not be stored, for example with a
generation counter per key in `Cached`. `Delete` should invalidate after the row is gone. Found while
reviewing PR #189.
