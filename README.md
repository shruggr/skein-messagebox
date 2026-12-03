# skein-messagebox

The hosted BRC-33 / BRC-231 messagebox for a [skein](https://github.com/shruggr/skein) instance on
skein `next`: one instance keeps a messagebox for every key it hosts. In a host instance the hosted keys
are the registered handles (skein-onboard emits a fact `onboard/key/<key hex>` for each), and a handle's messagebox URL
is the instance's own URL plus `/messagebox` (`https://accounts.1sat.app/messagebox`). Version **0.3.0**.

LOCAL ONLY on `next`: the SDK is a path dependency (`../wt-skein-sdk-next`, skein-sdk's `next` worktree).

## Storage is facts

The app keeps no head and no second copy of anything. A message is a fact; an acknowledgment is another
fact; a box's list is what the facts say. `<box hex>` is the lower-case hex of the box's UTF-8 bytes (a
box may hold a space or a `/`; a fact's name may not), and the record carries the box as text too.

| fact | when | record (the kernel adds `kind: "event"`, `event`, `app: "messagebox"`) |
|---|---|---|
| `messagebox/in/<recipient hex>/<box hex>` | one per recipient of an accepted send | `{recipient, box, sender, body: <CID of the body's dag-cbor block>, json?: true, nonce?, subject?, at, request: <CID of the signed request record>}` |
| `messagebox/ack/<recipient hex>/<box hex>` | one per box an acknowledgment acknowledged something in | `{recipient, box, floor, above, acked, at, request}` |
| `messagebox/perm/<recipient hex>/<box hex>/<sender hex \| all>` | one per permission set (`all`: box-wide) | `{recipient, box, sender: <33 bytes> \| null, fee: -1 \| 0, created: <the name's first set's at>, at, request}` |
| `messagebox/device/<key hex>/<token hex>` | one per device register and unregister (`<token hex>`: the token's UTF-8 as hex) | `{recipient, token, device: <the client's deviceId> \| null, platform \| null, active, id?, created, at, request}` |

- A message's id is its `in` fact's CID.
- `floor` is the place (`{s, i, thread}`, as the kernel's `events` answers one) of the NEWEST message such
  that it and every message before it in the box are acknowledged; `null` when there is none.
- `above` is the acknowledged ids after the floor; `acked` the ids that acknowledgment acknowledged.
- A box's list is exactly `events {name: <in name>, after: floor}` less `above`, with the floor and
  `above` of the box's latest `ack` fact: one backward step in the index and the unacknowledged backlog,
  however long the box's history.
- Nothing is deleted: an acknowledged message stops being listed.
- A permission now is its name's latest `perm` fact (one backward step). A send's fee is the sender's own
  permission, else the box-wide one, else 0.
- A device registration now is its name's latest `device` fact (`active: false` once unregistered). Its
  id, a positive integer as the stock client wants, is the place's step number `s` of the registration's
  first fact; later facts of the same registration carry it as `id`. A registration after an
  unregistration starts a new one (a new id).
- Listing a key's permissions or devices reads that key's own history of them: the kernel reads a name
  prefix whole (every fact under it, then the last per name), and only the key's own signed requests write
  under its prefix. Its cost is the number of times the key set a permission or (un)registered a device,
  not anyone else's activity.

## Rows

One program, `bin/messagebox.wasm`; the rows in `etc/app.json`. Every request is signed (BRC-104); the
kernel checks the signature, and the signer's key is the caller.

| row | kind, role | runs | what happens |
|---|---|---|---|
| `POST /messagebox/sendMessage` | request, `user`, checks `messagebox.hosted`, `messagebox.allowed` | step `send` | the body's block put once, one `in` fact per recipient (1 to 100); answered with their CIDs |
| `POST /messagebox/acknowledgeMessage` | request, `user` | step `acknowledge` | each id looked up; the caller's own `in` facts, grouped by box; one `ack` fact per box |
| `POST /messagebox/listMessages` | read, `user` | `list` | a page of the caller's box from the event index; nothing written |
| `POST /messagebox/permissions/set` | request, `user`, check `messagebox.member` | step `setPermission` | one `perm` fact |
| `GET /messagebox/permissions/get` | read, `user` | `getPermission` | the caller's permission for `messageBox` and `sender?` (exactly that one, or null) |
| `GET /messagebox/permissions/list` | read, `user` | `listPermissions` | the caller's permissions (`messageBox?`, `limit` ≤ 100, `offset`, `createdAtOrder`), `totalCount` |
| `GET /messagebox/permissions/quote` | read, `user` | `quote` | the fee per `recipient` (one or up to 100) for `messageBox`; delivery fee 0 |
| `POST /messagebox/registerDevice` | request, `user`, check `messagebox.member` | step `registerDevice` | one `device` fact; answered with its id |
| `POST /messagebox/unregisterDevice` | request, `user`, check `messagebox.member` | step `unregisterDevice` | one `device` fact (`active: false`) when the caller holds that registration; else nothing |
| `GET /messagebox/devices` | read, `user` | `devices` | the caller's live registrations, the most recently updated first (`limit` ≤ 100, `offset`) |

- **`hosted`** (the check, before anything is logged): the request's message is read (any 400 `send` would
  give is given here), and every recipient must be HOSTED here (below: one backward step each) and not this
  instance's own; else 403 `ERR_ACCOUNT_REQUIRED` and the WHOLE send is refused (one recipient: "No mailbox
  for that recipient here."; several: "No mailbox here for: <hex>, …").
- A send names `recipient` (a key) or `recipients` (a list; `recipient` may be a list too), 1 to 100,
  distinct, each with its `messageId` in the same order when the client sends them (`sendMessageToRecipients`
  does); 400 `ERR_RECIPIENT_REQUIRED`, `ERR_TOO_MANY_RECIPIENTS`, `ERR_INVALID_RECIPIENT_KEY`,
  `ERR_DUPLICATE_RECIPIENT`, `ERR_MESSAGEID_COUNT_MISMATCH`, `ERR_INVALID_MESSAGEID`, as the standard. A
  `messageId` is optional (1sat-sdk's relay sends none). A check's refusal is written by the host as JSON
  `{status: "error", code, description}`, for a BRC-231 request too.
- **`allowed`** (the send's second check): no recipient's fee for the sender and box is -1; else 403
  `ERR_DELIVERY_BLOCKED` "Blocked recipients: <hex>, …" (the standard's text; a check's refusal carries no
  `blockedRecipients` array, and no stock client reads one). Nothing is logged.
- **`member`** (the check of the rows that manage a hosted key's own mailbox, `permissions/set` and the
  device rows): the CALLER is hosted here (the same read); else 403 `ERR_ACCOUNT_REQUIRED`, nothing logged. The reads
  stay open to any signed key (a sender must be able to ask for a quote).
- `send` trusts its row's checks: a root who routes to `send` without them hosts everyone and lets anyone
  through. A block set between a send's check and its step lets that one send through; the standard
  server has the same window (it reads fees before its store transaction).
- The acknowledgment's lookup decides which box an id is in; the box's event index decides whether it is
  one of the box's messages. An id that is not, or is acknowledged already, does nothing; when nothing
  was newly acknowledged the answer is 400 `ERR_INVALID_ACKNOWLEDGMENT`.

## Answers

As BRC-33 (JSON) or, for an `application/cbor` request, BRC-231 (dag-cbor):

- `sendMessage` — JSON `{status: "success", message: "Your message has been sent to N recipient(s).", results:
  [{recipient, messageId: <the client's messageId for it, else its id>}], id: <the first id>, ids?: <every
  id, when several>}`; CBOR, one recipient `{status: "success", messageId: <the id>, id}`, several
  `{status: "success", results: [{recipient: <33 bytes>, messageId: <its id>}], id, ids}`. The client's
  `messageId` is echoed, not kept. A batch is one step: its facts share a place's step number.
- `listMessages` — one PAGE, as the standard server pages: the request's `limit` (default 1000, at most
  1000), `offset` (or its alias `skip`; at most 100000) and `messageId?`; the answer's `limit`, `offset`,
  `nextOffset` and `hasMore` (the stock client pages on `hasMore === true` and `nextOffset`). JSON
  `{status: "success", messages: [{messageId, body: <DAG-JSON text of {message: <body>}>, sender: <hex>,
  createdAt, updatedAt}], limit, offset, nextOffset, hasMore}`; CBOR `{status: "success", messages:
  [{messageId, body: <bytes>, sender: <33 bytes>, message: <the in fact record>}], limit, offset,
  nextOffset, hasMore}`. Oldest first. The offset counts the messages still listed (an acknowledged one is
  not), as the standard's does (it deletes them). A page is also cut at 8 MiB of answer; the oldest alone
  over it is 413 `ERR_MESSAGE_RESPONSE_TOO_LARGE`. The box must be exact text (no white space at either
  end, no control character, at most 128 bytes): blank 400 `ERR_MESSAGEBOX_REQUIRED`, else 400
  `ERR_INVALID_MESSAGEBOX`; 400 `ERR_INVALID_LIMIT`, `ERR_INVALID_OFFSET`, `ERR_INVALID_MESSAGE_ID`. The
  default limit is the same for a BRC-231 request, which names none (1sat-sdk's relay lists one page: a box
  with more than 1000 unacknowledged messages lists the oldest 1000 until some are acknowledged).
  A page reads one backward step (the ack) and `offset + limit + 1 + |above|` index rows after the floor:
  its cost follows the page, not the box's history. With `messageId`, the box's backlog is read.
- `acknowledgeMessage` — `{status: "success"}`; 400 `ERR_INVALID_MESSAGE_ID`, `ERR_INVALID_ACKNOWLEDGMENT`.
- `permissions/set` — body `{messageBox, recipientFee, sender?}` → `{status: "success", description}` (the
  standard's texts: "Messages from <sender> to <box> are now blocked." …); 400 `ERR_INVALID_REQUEST`,
  `ERR_INVALID_PUBLIC_KEY`, `ERR_INVALID_FEE_VALUE`, `ERR_INVALID_MESSAGE_BOX`.
- `permissions/get` — `?messageBox=&sender=` → `{status: "success", description, permission: {sender:
  <hex> | null, messageBox, recipientFee, status: "blocked" | "always_allow", createdAt, updatedAt} | null}`.
- `permissions/list` — `{status: "success", permissions: [{sender, messageBox, recipientFee, createdAt,
  updatedAt}], totalCount}`, ordered by box, the box-wide one first, then the sender.
- `permissions/quote` — one recipient `{status: "success", description, quote: {deliveryFee: 0,
  recipientFee}}`; several `{status: "success", description, quotesByRecipient: [{recipient, messageBox,
  deliveryFee, recipientFee, status}], blockedRecipients, totals: {deliveryFees, recipientFees,
  totalForPayableRecipients}}`; 400 `ERR_MISSING_PARAMETERS`, `ERR_INVALID_MESSAGE_BOX`,
  `ERR_TOO_MANY_RECIPIENTS`, `ERR_INVALID_PUBLIC_KEY`, `ERR_DUPLICATE_RECIPIENT`. Any key is quoted, hosted
  here or not.
- `registerDevice` — body `{fcmToken, deviceId?, platform?: "ios" | "android" | "web"}` → `{status:
  "success", message: "Device registered successfully for push notifications", deviceId: <the id>}`; 400
  `ERR_INVALID_FCM_TOKEN`, `ERR_INVALID_DEVICE_ID`, `ERR_INVALID_PLATFORM`. Registering again keeps the id.
- `unregisterDevice` — body `{fcmToken}` → `{status: "success", message: "Device unregistered from push
  notifications"}`, whether or not the caller held it (Go's; no stock client calls it).
- `devices` — `{status: "success", limit, offset, devices: [{id, deviceId, platform, fcmToken: "..." + its
  last 10 characters, active: true, createdAt, updatedAt, lastUsed}]}`; 400 `ERR_INVALID_LIMIT`,
  `ERR_INVALID_OFFSET`. Nothing pushes to a phone yet; `lastUsed` is the last registration's time.
- The permission and device routes have no BRC-231 form in the standard; they answer JSON (a body sent as
  `application/cbor` is read and answered in dag-cbor with the same keys).

## What differs from the standard MessageBox server, and why

Payments are a later package: a step cannot take a payment yet (it has no wallet call to internalize one).

- **No positive fee.** `permissions/set` refuses `recipientFee > 0` with 400 `ERR_INVALID_FEE_VALUE`, "This
  host does not take payments yet: recipientFee must be -1 (blocked) or 0 (always allowed)." The stock
  client pays a positive fee by broadcasting a transaction BEFORE the server sees the send; a host that
  could only refuse the send would make the sender pay for nothing. So no quote or send ever sees one.
- **No 10-satoshi default for `notifications`.** The standard charges 10 satoshis to send to a key's
  `notifications` box when the key set no permission for it; here a box with no permission costs 0, every
  box. A key blocks with -1.
- **Hosted keys only.** The standard hosts every key; here a key is hosted once it registered through the
  onboard app beside the messagebox (Configuration), and a send to a key not hosted is 403
  `ERR_ACCOUNT_REQUIRED` (a batch naming one is refused whole), and only a hosted key may set permissions
  or (un)register devices (the reads are open).
- **Devices as the Go server has them.** The two standard servers differ: the TypeScript one gives a token
  to one identity (another's register is 409) and has no `unregisterDevice`; the Go one keeps a
  registration per identity and token (a wallet's profiles may share a token) and has `unregisterDevice`.
  This app follows the Go one. No push is sent yet (a later package).

## Configuration

`config.messagebox.hosted` in `etc/app.json`: a fact-name base (default `onboard/key`). A key is HOSTED here
when `events {name: "<base>/<key hex>", latest: true}` has a row: the registration app installed in the same
instance has a fact for it. skein-onboard emits `onboard/key/<key hex>` (`{handle, subject, at, request}`) in
the FIRST step of a key's first accepted registration, so a key is hosted from that registration's commit,
before (and whether or not) its handle certificate is ever issued; no fact un-hosts a key. It emits it too when
the host imports a registration an earlier host on the same certifier key certified (`/onboard/imported`).
Only the onboard app can emit under `onboard/`. A registration checks that the key itself signed it; an import
checks that the handle certificate naming the key is signed by the host's certifier key, so the key fact rests
on that certifier's attestation instead of the key's own signature. The record's fields are
not read: one row means hosted. This instance's own key is never hosted. (The old `index`, a head, is no longer
read; root cannot emit an app's facts, so hosting cannot be seeded by root.)

## Build

Zig 0.16.0 (`mise.toml`), over skein-sdk `next`.

```
zig build test   natively: the names, the request, the facts, the acknowledgment state, paging, permissions,
                 quotes, batches, devices, the query string, the answers, the manifest
zig build bin    bin/messagebox.wasm (committed; reproducible)
zig build dist   zig-out/dist/messagebox/: etc/app.json and bin/messagebox.wasm, the clean install folder
```

## A working instance with skein's binary (skein `next` gohost)

`image/` is an instance's image: the default image's rows (`etc/routes.json`, `etc/config.json`, copied
from skein `images/default`) and `etc/apps.json` installing `../zig-out/dist/messagebox`. A messagebox
needs no chain node. It installs the messagebox ALONE, so an instance made from it hosts NOBODY: a key is
hosted only through a registration app beside it (skein-onboard), and the onboard app needs its own
per-deployment `config.onboard` (at least `messagebox`). An image with both apps is the tests' (below) and the
accounts host's.

```
zig build dist
(cd <skein>/gohost && CGO_ENABLED=0 go build -o ~/bin/skein ./cmd/skein)
skein run -home ~/.skein-mb &                       # listens on 127.0.0.1:8080
skein create -home ~/.skein-mb accounts "$PWD/image"
```

The instance answers at `http://accounts.localhost:8080/messagebox/…` (or `/@accounts/messagebox/…`).
skein's `gohost/slice` `TestMessagebox` and `gohost/cmd/skein` `TestBinaryMessagebox` make an instance from an
image installing skein-onboard (`SKEIN_ONBOARD_DIR`'s `zig-out/dist/onboard`, its `config.onboard` written for
the test) and this app, register each key that must be hosted with a signed `POST /onboard/register`
(`{username, identityKey, signature}`, the key's own signature under `[2, "skein register"]`; with no
certifier it answers 202 after the answer wait, which the tests set to 200 ms), and run the stock
`@bsv/message-box-client` and 1sat-sdk's relay against it (`SKEIN_MESSAGEBOX_DIR`, `SKEIN_ONBOARD_DIR`,
`SKEIN_NODE_MODULES`, `SKEIN_1SAT_SDK_DIR`). `TestBinaryMessageboxAPI` runs the rest of the API the same way
(paging, permissions and quotes, batch sends, device rows; `testdata/messagebox-api.mjs`).

## The live channel: the messagebox server (`server/`)

`server/` is a Go module: the stock skein host (`gohost/host`) plus the standard MessageBox LIVE channel,
the Socket.IO endpoint through which the stock `@bsv/message-box-client` gets new deliveries pushed
(`listenForLiveMessages`, `joinRoom`). Package `server/live`; binary `server/cmd/skein-messagebox`.

- The socket is for SUBSCRIBING to new deliveries only, a host-side service: nothing that arrives on it
  is handed to the kernel, nothing in it writes to an instance.
- Login and signing: go-sdk `auth.Peer`, plugged into Socket.IO by go-messagebox-server's
  `pkg/livesocket`, signing with the instance's own key (the key its HTTP answers are signed with).
- The namespace is the messagebox URL's path: `/messagebox` at an instance's own host name
  (`https://accounts.example/messagebox`), or `/@<handle>/messagebox`; Engine.IO at `/socket.io/`.
- A socket may join only its own key's rooms (`<key>-<box>`). A socket `sendMessage` is refused with
  `sendMessageAck-<roomId> {status: "error", code: "ERR_SEND_REQUIRES_AUTHFETCH"}`; the stock client then
  sends over HTTP at once. Acknowledging is HTTP.
- A message leaves as an event: the host's notice hook wakes the room's follower, which reads the
  instance's event index (`messagebox/in/<key hex>/<box hex>`) from its own marker (the room's latest
  event when it was joined) and pushes `sendMessage-<key>-<box> {sender, messageId, body}`. `messageId` is
  the id `listMessages` gives; `body` is a text body as sent, anything else its DAG-JSON text.
- Limits are go-messagebox-server's defaults (the TS server's "standard" profile: 1,000 connections, 25
  per identity, 128 rooms per connection, 600 control and 300 send events a minute, 25 sockets per push,
  30 s to authenticate) and are PER INSTANCE: `livesocket.Registry` knows no instance, so there is one
  Registry per instance.

```
zig build dist
(cd server && CGO_ENABLED=0 go build -o ~/bin/skein-messagebox ./cmd/skein-messagebox)
skein-messagebox run -home ~/.skein-mb &              # the stock `skein run` flags
skein create -home ~/.skein-mb accounts "$PWD/image"  # the STOCK binary, against this home's admin socket
```

The stock clients need HTTPS for the socket (cleartext only at exactly `localhost`, `127.0.0.1`, `[::1]`)
and shake hands over HTTP at the ORIGIN's `/.well-known/auth`, so an instance is served at its own host
name over TLS (a TLS proxy in front of the binary). `server/go.mod` takes gohost from the sibling worktree
`../../wt-skein-next/gohost` (skein `next` is not published).

Tests (in `server/`): `go test ./...`; `TestBinaryLive` runs the built binary with the stock clients
(`SKEIN_NODE_MODULES`; `SKEIN_1SAT_SDK_DIR` adds 1sat-sdk's relay and its own client install). Every test that
sends needs a hosted key, so it registers its keys through skein-onboard: `SKEIN_ONBOARD_DIR` names a
skein-onboard folder (`etc/app.json`, `bin/onboard.wasm`, `zig-out/dist/onboard`). Unset: those tests are
SKIPPED, naming it — `TestBinaryLive` and seven of the `live` package's (TestPushFromFacts, TestJoinOther,
TestSendRefused, TestMarkerAtJoin, TestFailedNotice, TestUnfollow, TestStop), so a plain `go test ./...` with
nothing set no longer runs them; set but unusable: FAILED. TestJoinRule, TestNamespaces, TestBodyText and
TestCommands send nothing and always run.
