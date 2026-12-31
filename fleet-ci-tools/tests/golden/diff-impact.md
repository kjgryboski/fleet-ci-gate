### Repo Map Diff Impact (`workspace`)

| Signal | Value |
|---|---|
| Changed files | `1` |
| Review tier (`review_tier`) | `TIER_3` · `protected_two_family` **2-family review REQUIRED** |
| Requires two families | yes |
| Minimum non-author families | 2 |
| Protected labels | `migration` |
| Review reasons | `invariant_error`, `migration_change` |
| Standing policy | `SA-L232`, `SA-L235`, `SA-L236`, `SA-L238`, `SA-L270` |
| Invariants | 1 error · 0 warnings · 0 allowed · `rls_disabled_exposed_table` (1) |
| Policy | `STANDING-AUTHORIZATIONS-ACTIVE.md` |
| Risk flags | `migration_change`, `rls_disabled_table` |
| Impacted API routes | `1` |
| Impacted SQL tables / RPCs | `1` tables / `1` RPCs |
| Untested changed source files | `0` |
| Touched runtime cycles | `0` |
| Affected tests | `0` |

**Touched API Routes (up to 15):**
- `/api/feed` (`session-rbac`) — `app/api/feed/route.ts` · via_rpc `public.read_feed()`

**Impacted SQL Tables (up to 15):**
- `public.items` (`rls=False`)

**Impacted SQL RPCs (up to 15):**
- `public.read_feed()` (`default`)
