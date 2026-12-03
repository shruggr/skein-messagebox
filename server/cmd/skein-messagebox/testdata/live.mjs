// The messagebox's live channel against the built skein-messagebox binary, through the clients as they
// are: the stock @bsv/message-box-client (HTTP over AuthFetch, the socket over @bsv/authsocket-client)
// and 1sat-sdk's relay (BRC-231 dag-cbor over AuthFetch). Used by TestBinaryLive.
//
// Usage: node live.mjs <instance origin, https> <path-named origin, http> <node_modules with @bsv/sdk,
//        @bsv/message-box-client, @ipld/dag-cbor, multiformats> [<a 1sat-sdk checkout>]
//
// The instance origin is https://accounts.localhost:<port> (a TLS proxy of the test in front of the
// binary): the stock socket client refuses cleartext except at exactly localhost, 127.0.0.1 and [::1]
// (authsocket-client AuthSocketClient validateSocketUrl), and the stock HTTP client shakes hands at
// the ORIGIN's /.well-known/auth (@bsv/sdk AuthFetch), which names an instance only by its host name.
//
// 0. The path-named origin: a stock HTTP send to <it>/messagebox fails (its handshake names no
//    instance); recorded.
// 1. The listeners register through the skein-onboard app installed beside the messagebox (as skein's
//    gohost/cmd/skein/testdata/messagebox.mjs does): 202 each, the key then hosted.
// 2. Once per stock-client install (the node_modules given; with a 1sat-sdk checkout also its
//    packages/actions install): B listens on `inbox` (waits for joinedRoom); C asks to join B's room
//    over its own socket (joinFailed ERR_WEBSOCKET_ROOM_NOT_OWNED) and spies on B's room event;
//    A sends over HTTP (encrypted) → B gets it pushed as {"encryptedMessage": …} and decrypted; with a 1sat-sdk checkout, D sends
//    with the relay (BRC-231) → B gets it SECOND; A's sendLiveMessage gets the error ack and falls
//    back to HTTP at once → B gets it pushed and lists it; every pushed id is a listed id; B
//    disconnects, A sends → nothing pushed, listed; B acknowledges everything over HTTP → nothing
//    listed; the spy saw nothing.
// Prints one JSON line. Any expectation not met: the error on stderr, exit 1. No network call but to
// the origins given.
import { createRequire } from 'node:module'
import { createHash } from 'node:crypto'
import { readFileSync, existsSync, realpathSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [origin, pathOrigin, modules, oneSat] = process.argv.slice(2)
const base = `${origin}/messagebox`

function fail (what) { throw new Error(what) }
function expect (cond, what) { if (!cond) fail(what) }
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
function within (p, ms, what) {
  return Promise.race([p, sleep(ms).then(() => fail(`timed out: ${what}`))])
}
function once (sock, ev) { return new Promise((resolve) => sock.on(ev, resolve)) }
async function until (cond, ms, what) {
  const end = Date.now() + ms
  while (!cond()) {
    if (Date.now() > end) fail(`timed out: ${what}`)
    await sleep(20)
  }
}

/** The version of the package `name` whose entry is `entry` (its nearest package.json naming it). */
function versionOf (entry, name) {
  let d = dirname(realpathSync(entry))
  for (;;) {
    const p = join(d, 'package.json')
    if (existsSync(p)) {
      const j = JSON.parse(readFileSync(p, 'utf8'))
      if (j.name === name) return j.version
    }
    const up = dirname(d)
    if (up === d) return 'unknown'
    d = up
  }
}

const req = createRequire(join(modules, '_.js'))
const sdkPath = req.resolve('@bsv/sdk')
const { AuthFetch, ProtoWallet, PrivateKey, Utils } = await import(sdkPath)

const keyHex = (k) => k.toPublicKey().toString()

const installs = [{ label: 'node_modules', root: modules }]
if (oneSat) installs.push({ label: '1sat-sdk', root: join(oneSat, 'packages', 'actions', 'node_modules') })
const people = installs.map(() => ({ a: PrivateKey.fromRandom(), b: PrivateKey.fromRandom(), c: PrivateKey.fromRandom(), d: PrivateKey.fromRandom() }))

const out = { runs: [], pathForm: null }

// 1. The listeners are hosted: each registers a handle through the skein-onboard app installed in the
//    same instance (a signed POST /onboard/register, its own signature under [2, "skein register"]); no
//    certifier runs, so each answers 202 once the answer wait ends (all at once).
await Promise.all(people.map(async (p, i) => {
  const w = new ProtoWallet(p.b)
  const handle = `h${i}`
  const { signature } = await w.createSignature({
    protocolID: [2, 'skein register'], keyID: handle, counterparty: 'anyone',
    data: Utils.toArray(`register ${handle}@localhost`, 'utf8')
  })
  const r = await new AuthFetch(w).fetch(`${origin}/onboard/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: handle, identityKey: keyHex(p.b), signature: Utils.toHex(signature) })
  })
  const text = await r.text()
  expect(r.status === 202 && JSON.parse(text).status === 'accepted', `register ${handle}: ${r.status} ${text}`)
}))

// The relay, as it is in the checkout.
let relay = null
if (oneSat) {
  const relayPath = join(oneSat, 'packages', 'actions', 'src', 'metanet', 'relay.ts')
  const mod = await import(pathToFileURL(relayPath).href)
  const rr = createRequire(relayPath)
  const rsdkPath = rr.resolve('@bsv/sdk')
  const rsdk = await import(rsdkPath)
  const rcbor = await import(rr.resolve('@ipld/dag-cbor'))
  relay = {
    mod, rcbor, file: relayPath, sdk: versionOf(rsdkPath, '@bsv/sdk'),
    sha256: createHash('sha256').update(readFileSync(relayPath)).digest('hex'),
    wallet: (k) => new rsdk.ProtoWallet(rsdk.PrivateKey.fromHex(k.toHex()))
  }
  out.relay = { file: relay.file, sha256: relay.sha256, sdk: relay.sdk }
}

for (const [n, inst] of installs.entries()) {
  const r = createRequire(join(inst.root, '_.js'))
  const clientPath = r.resolve('@bsv/message-box-client')
  const { MessageBoxClient } = await import(clientPath)
  const cr = createRequire(clientPath)
  const csdkPath = cr.resolve('@bsv/sdk')
  const csdk = await import(csdkPath)
  let authsocket = 'unknown'
  try { authsocket = versionOf(cr.resolve('@bsv/authsocket-client'), '@bsv/authsocket-client') } catch {}
  const { a, b, c, d } = people[n]
  const client = (k) => new MessageBoxClient({ walletClient: new csdk.ProtoWallet(csdk.PrivateKey.fromHex(k.toHex())), host: base, networkPreset: 'local' })
  const A = client(a)
  const B = client(b)
  const C = client(c)
  const aHex = keyHex(a)
  const bHex = keyHex(b)
  const roomB = `${bHex}-inbox`
  const run = { install: inst.label, client: versionOf(clientPath, '@bsv/message-box-client'), sdk: versionOf(csdkPath, '@bsv/sdk'), authsocket, a: aHex, b: bHex }

  // 0. The path-named origin, once.
  if (n === 0) {
    out.pathForm = await A.sendMessage({ recipient: bHex, messageBox: 'inbox', body: 'by path' }, `${pathOrigin}/messagebox`)
      .then((x) => fail(`a send at the path-named origin succeeded: ${JSON.stringify(x)}`), (err) => String(err.message))
  }

  // 2. B listens.
  const got = []
  await within(B.initializeConnection(), 15000, 'B connects')
  const joined = once(B.testSocket, 'joinedRoom')
  // The pushed body as it came, before the client's own handler (registered after this one) decrypts it.
  const raw = []
  B.testSocket.on(`sendMessage-${roomB}`, (m) => raw.push(typeof m.body === 'string' ? m.body : JSON.stringify(m.body)))
  await B.listenForLiveMessages({ messageBox: 'inbox', onMessage: (m) => got.push(m) })
  const j = await within(joined, 10000, 'B joinedRoom')
  expect(j?.roomId === roomB, `joinedRoom ${JSON.stringify(j)}`)

  // C asks for B's room.
  const spied = []
  await within(C.initializeConnection(), 15000, 'C connects')
  C.testSocket.on(`sendMessage-${roomB}`, (m) => spied.push(m))
  const refused = once(C.testSocket, 'joinFailed')
  C.testSocket.emit('joinRoom', roomB)
  const f = await within(refused, 10000, 'C joinFailed')
  expect(f?.code === 'ERR_WEBSOCKET_ROOM_NOT_OWNED' && f?.roomId === roomB, `joinFailed ${JSON.stringify(f)}`)
  run.joinFailed = f

  // A sends over HTTP (the client encrypts by default).
  const s1 = await A.sendMessage({ recipient: bHex, messageBox: 'inbox', body: 'live 1' }, base)
  expect(s1.status === 'success', `send: ${JSON.stringify(s1)}`)
  await until(() => got.length >= 1, 10000, 'the push of live 1')
  expect(got[0].body === 'live 1' && got[0].sender === aHex, `push 1: ${JSON.stringify(got[0])}`)
  const enc = JSON.parse(raw[0])
  expect(typeof enc.encryptedMessage === 'string' && Object.keys(enc).length === 1 && !raw[0].includes('live 1'), `push 1 as it came: ${raw[0]}`)
  run.pushedEncrypted = raw[0].slice(0, 40) + '…'

  // D sends with the relay.
  let relayId = null
  if (relay) {
    const D = relay.wallet(d)
    const sent = await relay.mod.sendCborMessage(D, base, bHex, 'inbox', relay.rcbor.encode({ amount: 1, note: 'm1' }))
    expect(sent.status === 'success' && typeof sent.messageId === 'string', `relay send: ${JSON.stringify(sent)}`)
    relayId = sent.messageId
    await until(() => got.length >= 2, 10000, 'the push of the relay message')
    const m = got[1]
    expect(m.sender === keyHex(d) && m.messageId === sent.messageId, `push 2: ${JSON.stringify(m)}`)
    const v = JSON.parse(m.body)
    expect(v.amount === 1 && v.note === 'm1' && Object.keys(v).length === 2, `push 2 body: ${m.body}`)
  }

  // A's live send: the error ack, then HTTP at once.
  await within(A.initializeConnection(), 15000, 'A connects')
  const acks = []
  A.testSocket.on(`sendMessageAck-${roomB}`, (x) => acks.push(x))
  const before = got.length
  const t0 = Date.now()
  const s3 = await A.sendLiveMessage({ recipient: bHex, messageBox: 'inbox', body: 'live 3' })
  run.liveSendMs = Date.now() - t0
  expect(s3.status === 'success', `sendLiveMessage: ${JSON.stringify(s3)}`)
  expect(acks.length === 1 && acks[0].status === 'error' && acks[0].code === 'ERR_SEND_REQUIRES_AUTHFETCH', `acks ${JSON.stringify(acks)}`)
  expect(run.liveSendMs < 5000, `the fallback took ${run.liveSendMs} ms`)
  run.ack = acks[0]
  await until(() => got.length > before, 10000, 'the push of live 3')
  expect(got[before].body === 'live 3' && got[before].sender === aHex, `push 3: ${JSON.stringify(got[before])}`)

  const listed = await B.listMessages({ messageBox: 'inbox', host: base })
  const ids = listed.map((m) => m.messageId)
  for (const m of got) expect(ids.includes(m.messageId), `pushed ${m.messageId} not listed: ${JSON.stringify(ids)}`)
  expect(listed.some((m) => m.body === 'live 3'), `live 3 not listed: ${JSON.stringify(listed.map((m) => m.body))}`)
  run.pushed = got.map((m) => ({ id: m.messageId, sender: m.sender, body: m.body }))
  if (relayId) run.relayId = relayId

  // Nobody listening.
  await B.disconnectWebSocket()
  const pushedBefore = got.length
  const s4 = await A.sendMessage({ recipient: bHex, messageBox: 'inbox', body: 'offline 1' }, base)
  expect(s4.status === 'success', `send offline: ${JSON.stringify(s4)}`)
  await sleep(1000)
  expect(got.length === pushedBefore, `pushed while disconnected: ${got.length - pushedBefore}`)
  const listed2 = await B.listMessages({ messageBox: 'inbox', host: base })
  expect(listed2.some((m) => m.body === 'offline 1'), `offline 1 not listed: ${JSON.stringify(listed2.map((m) => m.body))}`)
  run.listedBeforeAck = listed2.length

  // B acknowledges everything over HTTP.
  const ack = await B.acknowledgeMessage({ messageIds: listed2.map((m) => m.messageId), host: base })
  expect(ack === 'success', `acknowledge: ${ack}`)
  const listed3 = await B.listMessages({ messageBox: 'inbox', host: base })
  expect(listed3.length === 0, `listed after the acknowledgment: ${listed3.length}`)

  expect(spied.length === 0, `the spy got ${JSON.stringify(spied)}`)
  await A.disconnectWebSocket()
  await C.disconnectWebSocket()
  out.runs.push(run)
}

console.log(JSON.stringify(out))
process.exit(0)
