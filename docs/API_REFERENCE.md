# API reference

Generated from the running application by `scripts/gen_api_reference.py`; interactive OpenAPI docs are served at `/api/docs`. Every route except the two public ones needs `Authorization: Bearer <token>` from `POST /api/auth/login`. Roles are cumulative: viewer < analyst < lead < admin.

57 operations.

## analysis

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| POST | `/api/evidence/{ev}/analyze` | analyst | analyze |
| GET | `/api/investigations/{inv}/runs` | viewer | runs |
| GET | `/api/modules` | viewer | modules |
| GET | `/api/runs/{run_id}` | viewer | run |

## attack

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/investigations/{inv}/attack` | viewer | attack |
| GET | `/api/investigations/{inv}/attack/layer` | viewer | attack layer |
| POST | `/api/investigations/{inv}/attack/rebuild` | analyst | attack rebuild |
| POST | `/api/investigations/{inv}/attack/{technique}/review` | lead | attack review |

## audit

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/audit/verify` | lead | audit verify |
| GET | `/api/investigations/{inv}/audit` | viewer | inv audit |

## auth

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| POST | `/api/auth/login` | public | login |
| POST | `/api/auth/logout` | viewer | logout |
| GET | `/api/auth/me` | viewer | me |

## detection

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| POST | `/api/investigations/{inv}/sigma` | analyst | sigma |
| GET | `/api/rules/sigma` | viewer | sigma rules |
| GET | `/api/rules/yara` | viewer | yara rules |

## evidence

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/evidence/{ev}` | viewer | evidence detail |
| DELETE | `/api/evidence/{ev}/clock` | lead | clear clock |
| PUT | `/api/evidence/{ev}/clock` | lead | set clock |
| POST | `/api/evidence/{ev}/transfer` | lead | transfer |
| POST | `/api/evidence/{ev}/verify` | analyst | verify |
| GET | `/api/investigations/{inv}/evidence` | viewer | evidence list |
| POST | `/api/investigations/{inv}/evidence/import` | analyst | import evidence |
| POST | `/api/investigations/{inv}/evidence/upload` | analyst | Body = raw file bytes (Content-Type application/octet-stream). |
| POST | `/api/investigations/{inv}/manifest` | analyst | manifest |

## findings

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/investigations/{inv}/findings` | viewer | findings |
| GET | `/api/investigations/{inv}/records` | viewer | records |

## intel

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/investigations/{inv}/iocs` | viewer | iocs |
| POST | `/api/investigations/{inv}/iocs/correlate` | analyst | ioc correlate |
| POST | `/api/investigations/{inv}/iocs/extract` | analyst | ioc extract |
| POST | `/api/investigations/{inv}/misp/lookup` | lead | misp lookup |
| POST | `/api/misp/pull` | lead | misp pull |
| GET | `/api/misp/status` | viewer | misp status |
| GET | `/api/watchlist` | viewer | watchlist |
| POST | `/api/watchlist` | lead | watchlist add |
| POST | `/api/watchlist/import` | lead | watchlist import |

## investigations

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/investigations` | viewer | investigations |
| POST | `/api/investigations` | lead | create investigation |
| GET | `/api/investigations/{inv}` | viewer | investigation |
| GET | `/api/investigations/{inv}/notes` | viewer | notes |
| POST | `/api/investigations/{inv}/notes` | analyst | add note |
| PATCH | `/api/investigations/{inv}/status` | lead | set status |
| GET | `/api/investigations/{inv}/workspace` | viewer | workspace |

## reports

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/investigations/{inv}/reports` | viewer | reports |
| POST | `/api/investigations/{inv}/reports` | analyst | report |
| GET | `/api/investigations/{inv}/reports/{filename}` | viewer | report file |

## system

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/dashboard` | viewer | dashboard |
| GET | `/api/health` | public | health |
| GET | `/api/tools` | viewer | tools status |

## timeline

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/investigations/{inv}/timeline` | viewer | timeline |
| GET | `/api/investigations/{inv}/timeline/context` | viewer | timeline context |
| GET | `/api/investigations/{inv}/timeline/correlate` | viewer | timeline correlate |
| POST | `/api/investigations/{inv}/timeline/export` | analyst | timeline export |
| GET | `/api/investigations/{inv}/timeline/windows` | viewer | timeline windows |

## users

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/users` | admin | users |
| POST | `/api/users` | admin | create user |
| PATCH | `/api/users/{username}` | admin | update user |
