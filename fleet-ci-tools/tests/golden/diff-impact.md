### Repo Map Diff Impact (`workspace`)

| Signal | Value |
|---|---|
| Changed files | `1` |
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
