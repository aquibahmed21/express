# Express server

Express + Socket.IO server — signaling backend for MeshCall and family-history app.

```bash
npm install
npm start        # http://localhost:3000

# Optional env vars:
JWT_SECRET=...   # stable tokens across restarts (random by default)
PORT=3000
FAMILY_DIR=...   # override data directory (default: ./family)
```

- `GET /` hello message
- `GET /health` health check

## MeshCall signaling (`modules/users.js`, `modules/signaling.js`)

Socket.IO pub/sub signaling for the MeshCall app. Users register once with a phone number and password; every Socket.IO connection is authenticated with a 30-day JWT.

### User accounts

| Route | Body | Returns |
|---|---|---|
| `POST /api/register` | `{ phone, password, name }` | `{ token, name, phone }` |
| `POST /api/login` | `{ phone, password }` | `{ token, name, phone }` |
| `GET /api/me` | — (Bearer token) | `{ phone, name }` |

Passwords are hashed with PBKDF2-SHA512 (100 000 iterations). Tokens are HMAC-SHA256, 30-day expiry. Set `JWT_SECRET` as an env var so tokens survive server restarts.

Accounts are stored in `<DATA_DIR>/voip/users.db` (SQLite, `node:sqlite`), where `DATA_DIR` is the parent of `FAMILY_DIR` — so `voip/` and `family/` sit side by side.

### Socket.IO rooms

The client passes `auth: { token }` on connect. After authentication:

| Event (client → server) | Payload |
|---|---|
| `join_room` | `{ room, clientData }` |
| `leave_room` | `{ room }` |
| `publish` | `{ room, message }` |

| Event (server → client) | Payload |
|---|---|
| `room_opened` | `{ room }` |
| `message` | `{ room, data, id, timestamp, clientId }` |
| `members` | `{ room, members }` (observable rooms on join) |
| `member_join` | `{ room, member }` |
| `member_leave` | `{ room, member }` |

Observable rooms (name starts with `observable-`) maintain a live member list. Every published message is echoed back to the publisher so the client's liveness watchdog works.

## Family history and logins (`modules/family.js`, `modules/auth.js`)

Several families, each with its own JSON and photo folder, under `family/` (override with `FAMILY_DIR`):

```
family/auth.json                PIN hashes + roles (scrypt, never plain PINs)
family/<id>/family.json
family/<id>/photos/<file>
```

**Login:** `POST /auth/login {id, pin, user?}` where `id` is a family id or `root`. Several people in a family may share a PIN; their names (labels) are unique. If a PIN matches more than one person, login answers 409 "name needed" and the client resends with `user` (the name). It returns a signed token
(3 days) to send as `Authorization: Bearer <token>`. 10 wrong tries from one address, or 25 for one id,
lock further tries for a few minutes. Changing a PIN or role ends that account's tokens.

**Roles:** `viewer` reads, `writer` also edits the tree and photos, `admin` also manages that family's PINs,
`root` creates and deletes families and sees all of them. Each family has any number of PINs, each with a role.

| Route | Who |
|---|---|
| `GET /public/families`, `GET /public/family/:id` | none (read-only; the full tree; phone, email and address are removed when the family hides them in `settings.contacts`) |
| `GET /public/family/:id/changes` | none (the "what's new" feed: what changed and when, never who) |
| `POST /public/family/:id/suggestions` | none (a visitor proposes a correction; 6 per hour per address; 403 when the family switched suggestions off in `settings.features.suggest`) |
| `GET /family/:id/suggestions`, `POST /family/:id/suggestions/:sid/approve\|reject` | admin+ |
| `GET /family/:id/history`, `POST /family/:id/history/:hid/restore` | admin+ (every save keeps the version it replaced, last 40) |
| `GET /families`, `POST /families {id,name,adminPin}`, `DELETE /family/:id` | root |
| `GET /family/:id`, `GET /family/:id/photos[/file]` | viewer+ |
| `POST /family/:id`, `POST /family/:id/photos[?name=]`, `DELETE /family/:id/photos/:file` | writer+ |
| `POST /family/:id?base=<date>` | writer+; `base` is the `date` of the tree that was edited, and a save against an older tree is refused with 409 "changed elsewhere" |
| `GET/POST /family/:id/users`, `PATCH/DELETE /family/:id/users/:uid` | admin+ (a writer may get `branch`: the serial of one person, and then can only change that person's descendants; the server rejects anything else with 403); `PATCH {disabled: true}` switches a person off: their sessions stop at once and a login answers 403 "Contact your admin"; the last enabled admin cannot be switched off; only root may create, change or delete an admin, an admin gets 403 "only root can manage admins") |
| Branch editor from the command line | `node scripts/add-branch-editor.js family/auth.json <family> "<label>" <PIN> <serial>` (stop the server first) |
| `GET /auth/me`, `POST /auth/change-pin {current,pin}` | any account |

PINs are 4-12 digits. A family always keeps at least one admin.

**First setup:** create `auth.json` once (PINs go in through the environment; only hashes are written):

```bash
ROOT_PIN=... FAMILIES="sc_majid:<PIN>" node scripts/seed-auth.js family/auth.json
```

or start once with `ROOT_PIN=...` to create it with only the root account, then create families as root.

## Expense Studio backups (`modules/expense.js`)

Separate mobile-number accounts (not the MeshCall ones). Each user uploads their Expense Studio `.db`; the server keeps the last 7 days.

```
expense/users.json                          accounts (PBKDF2 hashes)
expense/<mobile>/expense-YYYY-MM-DD.db      one file per day (a newer upload the same day replaces it)
```

`expense/` sits beside `family/` and `voip/` (parent of `FAMILY_DIR`). Files older than 7 days are deleted after each upload and every 6 hours.

| Route | Auth | Body / returns |
|---|---|---|
| `POST /expense/register` | – | `{ phone, password }` → `{ token, phone }` (phone 7–15 digits, password ≥ 6) |
| `POST /expense/login` | – | `{ phone, password }` → `{ token, phone }` |
| `POST /expense/upload` | Bearer | raw `.db` bytes (SQLite header checked, max 100 MB) → `{ name, size, kept }` |
| `GET /expense/backups` | Bearer | `{ keepDays, files: [{ name, size, modified }] }` |
| `GET /expense/backups/:name` | Bearer | the `.db` file |

Tokens last 30 days and only work for `/expense`. Optional env: `EXPENSE_JWT_SECRET`.

## Push notifications (`modules/push.js`)

Closed Android phones are woken with Firebase Cloud Messaging (HTTP v1). No new npm dependencies: the service account JWT is signed with `node:crypto`.

- **Key file:** `FCM_SERVICE_ACCOUNT_FILE`, or `<DATA_DIR>/voip/fcm-service-account.json` by default. Keep it out of git and out of shared folders. Without it pushes are disabled, and the server logs that once.
- **Tokens:** each device sends its FCM token with its signaling join (`clientData.fcmToken`). Tokens are kept in `<DATA_DIR>/voip/push-tokens.json`. FCM reports an invalid token and it is removed.
- **When a push is sent:** a message is published to `inbox-<room>-<deviceId>` and that inbox has no connected socket. Only `call-invite` (call), `live-started` / ring `live-viewer-added` (live) and `direct-message` (message) are pushed.
- **Payload** (data only; the Android app builds the notification from it):

| `type` | Data fields |
|---|---|
| `call` | `kind: 'incoming-call'`, `callId`, `callerId`, `callerName`, `callType` (`audio`, `video` or `group`), `roomName` |
| `live` | `kind: 'incoming-call'`, `callId` (stream id), `callerId`, `callerName`, `callType: 'live'` |
| `message` | `kind: 'chat-message'`, `senderId`, `senderName`, `text`, `roomId`, `roomName`, `timestamp` |

- Calls are de-duplicated per device for 30 seconds, because a ringing caller resends its invite every few seconds.
- **Data location:** `DATA_DIR` is the parent of `FAMILY_DIR`, so `voip/` survives server updates. The VPS Host app keeps the key file there.
