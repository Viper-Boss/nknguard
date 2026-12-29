# Protocol (version 1)

All control messages are **envelopes**, carried as NKN messages (end-to-end
encrypted by NKN; unencrypted messages are dropped). The envelope's own
signature is what is trusted, not the transport.

## Identifiers

### Optional connection lifecycle extensions

Controllers implementing `record-renewal-v1` advertise it in addition to the
unchanged baseline v1 capabilities. Only capable recipients receive compact
record renewals inside KEEPALIVE; reconstructed records must pass the original
root signature, freshness and sequence checks. Legacy peers receive full records.

PEER_INFO may carry `connection_id` and `connect_until` alongside `want_reply`.
A client initiates a bounded 90-second connection lease, retries every 3 seconds,
and the owner echoes the identifier. Repeated requests do not extend the lease.
DISCONNECT may include the connection identifier so a delayed message cannot
close a newer session. Normal disconnection stops immediately; authenticated
data-path silence enters a 90-second recovery window covering direct and relay
paths. Timeout closes the peer's WireGuard, ICE and relay paths, retaining pairing.
Connection messages disable NKN offline holding; pairing has a 30-second window.
Existing v1 vectors remain unchanged, and these optional fields are omitted
when unused. Full lifecycle behavior requires updating both endpoints.

| Name | Format |
|---|---|
| Device id | `nkg_` + base32(lowercase, no padding) of `SHA-256(root_public_key)[:10]` — 16 chars |
| Network id | `nkgnet_` + base32 of 16 random bytes |
| Join secret | base32 of 32 random bytes; sent only in an encrypted NKN approval message after local approval |
| NKN address | `nknguard.<hex public key>` (sub-client prefix `__N__.` stripped) |

Root keys are Ed25519. The device id is derived, so a message claiming a
device id it cannot sign for fails verification.

## Signing rule

Envelopes, peer records and key bindings are signed the same way: Ed25519 over
the JSON encoding of the object with `signature` absent (Go `encoding/json`,
fields in declared order, `[]byte` as standard base64, `omitempty` as
declared, no insignificant whitespace, and Go's escaping of `<`, `>`, `&`,
U+2028 and U+2029 as `\u003c`-style sequences). A future non-Go implementation
must reproduce these bytes exactly; v2 may move to a canonical binary
encoding, negotiated by version.

Fixed test vectors for every signed or derived value — device id, pairing
code, QR URI, envelope signing bytes and signature, membership proof,
rendezvous topic, peer record, relay frame and virtual IP — are in
[`internal/vectors/testdata/v1.json`](../internal/vectors/testdata/v1.json).
The test in that package fails on any byte change, so the wire format cannot
change without a deliberate regeneration.

## Envelope

```json
{
  "protocol_version": 1,
  "message_id": "base64url(SHA-256(nonce)[:12])",
  "network_id": "nkgnet_...",
  "from_device_id": "nkg_...",
  "from_public_key": "<base64 32 bytes>",
  "to_device_id": "nkg_... or empty",
  "type": "HELLO",
  "timestamp_unix_milli": 1790000000000,
  "nonce": "<base64 16 bytes>",
  "payload": { },
  "signature": "<base64 64 bytes>"
}
```

A receiver drops the envelope, with no reply, unless **all** hold:

1. `MinVersion ≤ protocol_version ≤ Version`
2. `from_device_id == DeviceID(from_public_key)` and the signature verifies
3. `network_id` is ours; `to_device_id` is empty or ours
4. timestamp within **−2 min / +30 s** of local time
5. `message_id` not seen in the last 3 min (bounded cache, 16 384 ids)
6. sender is an admitted member — except for rate-limited `PEER_INFO` and a valid short-lived `PAIR_REQUEST`
7. encoded size ≤ **64 KiB**

## Message types

| Type | Payload | Purpose |
|---|---|---|
| `PEER_INFO` | `{record, want_reply}` | introduction: carries the sender's signed peer record. Open to non-members, rate-limited (10/s, burst 30) before signature checks. `record.device_id` must equal the envelope sender. |
| `HELLO` | `{versions:{min_version,max_version}, capabilities, device_name}` | version negotiation |
| `CANDIDATE` | `{wireguard_public_key, candidates, virtual_ips}` | current endpoints; the key must match the signed record |
| `PUNCH_REQUEST` | `{round, candidates, start_at_unix_milli, token}` | direct attempt at a rendezvous ≤ 10 s ahead |
| `PUNCH_ACK` | `{round, accepted, reason}` | accept or decline |
| `WG_READY` | `{wireguard_public_key, endpoint, virtual_ip}` | informational: direct path observed |
| `KEEPALIVE` | — | reserved |
| `REKEY`, `ROUTE_UPDATE`, `RELAY_REQUEST`, `RELAY_READY` | — | reserved for v0.2 |
| `DISCONNECT` | `{reason}` | courtesy |
| `PAIR_REQUEST` | `{token,name,nkn_address,wireguard_public_key}` | signed request using a short-lived QR invitation; requires local NAS approval |
| `PAIR_APPROVAL` | `{join_secret,nas_id,nas_address,invite_token}` | encrypted NKN reply from the pinned NAS identity |
| `ERROR` | `{code, message}` | e.g. `VERSION_UNSUPPORTED`; `NOT_AUTHORIZED` from an owner to a revoked device (below) |

Unknown types from a newer peer are dropped quietly.

## Versions and capabilities

`HELLO` carries `{min_version, max_version}`; the highest common version is
used, and no overlap is answered with `ERROR VERSION_UNSUPPORTED`.
Capabilities (v1): `wireguard-direct`, `nkn-relay`, `udp-punch-v1`,
`dht-record-v1`, `acl-v1`, plus `tag:<name>` for ACL tags. Unknown capabilities
are ignored.

## Pairing

The six-digit code both sides show is
`SHA-256(JSON({"Token":token,"DeviceID":device_id,"WGKey":wireguard_public_key}))`,
first four bytes big-endian, modulo 1 000 000, zero-padded to six digits. The
JSON keys are capitalised (a Go anonymous struct). The client accepts a
`PAIR_APPROVAL` only if it verifies, comes from the NAS device id and root
key pinned in the QR code, and echoes the invitation token, NAS id and NAS
address. The owner persists the approval before sending it and rolls it back
if the message cannot be sent.

## Revocation notice

An owner that requires approval answers a `PEER_INFO` whose record is
correctly signed, fresh, carries a valid membership proof and arrived from the
NKN address the record names, but whose device is not on the approval list,
with a signed `ERROR {code: NOT_AUTHORIZED}` addressed to that device — at most
once a minute per device. A client that receives it from the NAS it pinned at
pairing treats its pairing as revoked. A sender without a valid membership
proof gets no reply. Older clients log the error and otherwise ignore it.

## Peer record

```json
{
  "version": 1,
  "network_id": "nkgnet_...", "device_id": "nkg_...", "name": "nas-home",
  "root_public_key": "...", "nkn_public_key": "...", "nkn_address": "nknguard.<hex>",
  "dht_addresses": ["/ip4/..."],
  "wireguard_public_key": "...", "virtual_ips": ["10.88.41.7"],
  "candidates": [{"type":"srflx","ip":"203.0.113.5","port":51820,"priority":500,
                  "protocol":"udp","observed_at":0,"expires_at":0}],
  "capabilities": ["wireguard-direct", "tag:admin"],
  "membership_proof": "...",
  "sequence": 42, "issued_at": 0, "expires_at": 0,
  "signature": "..."
}
```

- TTL clamped to **30 s – 5 min** (default 2 min); republished every 30 s.
- `sequence` strictly increases per device (persisted, +16 on restart).
- ≤ 16 KiB; ≤ 16 candidates are used; loopback/unspecified/multicast dropped.
- A peer's `virtual_ips` are installed as WireGuard AllowedIPs **only if inside
  the local overlay CIDR**, as /32s.

## Membership

```text
proof_key   = HMAC-SHA256(join_secret, "nknguard/v1/membership-proof" ‖ 0x00 ‖ network_id ‖ 0x01)
proof       = HMAC-SHA256(proof_key,  network_id ‖ 0x00 ‖ device_id ‖ 0x00 ‖ root_public_key)
rv_key      = HMAC-SHA256(join_secret, "nknguard/v1/rendezvous" ‖ 0x00 ‖ network_id ‖ 0x01)
topic       = "nknguard-rv-" + base32(SHA-256(rv_key)[:20])
```

The proof is inside the signed record, so it cannot be moved to another device
or root key. The rendezvous topic depends on the secret, so a leaked network
id does not reveal where members publish.

## Relay framing

Over an NKN session (ncp): `uint16 big-endian length ‖ WireGuard datagram`,
repeated. Zero length is an error. The bridge accepts local datagrams only from
WireGuard's own listen address.

## Userspace punch packet (reserved)

`"NKGP" ‖ kind(1=probe, 2=reply) ‖ token[8]` — 13 bytes. Used by `nat.Punch`
for a future userspace data plane that shares one socket with WireGuard; the
kernel-WireGuard daemon punches with WireGuard handshakes instead.

## Timing constants

| | |
|---|---|
| republish | 30 s |
| reconcile | 2 s |
| punch lead | 1.5 s |
| per-candidate window | 3 s, up to 4 candidates |
| relay after no path for | 20 s |
| direct retry | 30 s → 10 min (×2) |
| handshake freshness | 3 min |

## Subnet grants, credential rotation and discovery replicas

These additions keep the existing envelope version and WireGuard framing.

- The local `subnets.json` binds `routes` to `network_id` and `device_id`.
  The NAS also requires explicit `grants` with a device ID, tunnel address
  and WireGuard public key. A routes-only NAS policy stays disabled until
  the owner selects devices. Clients opt into local routes independently.
  Disable forwarding before downgrading to a build without grant checks.
- After a join secret rotation, a fresh signed `PEER_INFO` connection
  request with an outdated proof can trigger a signed `REKEY` reply over
  encrypted NKN only. The owner checks the current approval list and
  original pairing address. The reply contains `connection_id` and
  `secret`. Clients accept it once for the active request from the pinned
  NAS. Upgrade clients first. Older clients that ignore the message will
  need to pair again after rotation.
- The optional libp2p stream `/nknguard/replica/1.0.0` uses a 32-byte
  bucket identifier followed by an optional encrypted record. A bucket-only
  request reads up to eight encrypted records as a JSON array of base64
  strings. Replicas expire after two minutes. Direct private record
  exchange remains available with peers lacking this stream. Kademlia
  provider lookups have been removed. See [discovery details](DHT-NKN.md).

### 0.2.27 candidate

- A client may set `want_subnet_routes` in a targeted `PEER_INFO` connection
  request. The owner may include `subnet_offer.routes` in its signed reply
  over encrypted NKN after checking the live connection window, approval,
  pinned NKN address, WireGuard key, virtual IP and active forwarding policy.
  Offers do not appear in DHT records or broadcasts. The client checks
  the pinned owner and address, connection ID, deadline and record sequence.
  An absent or invalid offer makes no change. An empty list signals no
  grants. The user must confirm any change, including clearing saved routes,
  for the next connection. The NAS still enforces access on every connection.
- The NAS subnet editor submits the policy revision returned when it loaded
  the form. Reload before editing again if the server reports a conflict.
- Android retains readable `NKG1` files and the original shared Keystore key.
  New vaults use `NKG2`, a 16-byte key ID, a one-byte IV length, the IV and
  AES-GCM ciphertext including the 128-bit tag. The ASCII Keystore alias
  `nknguard.secrets.v2.<profileId>.<32 hex digits>` is authenticated as AAD.
  On a read failure retry first. A confirmed replacement archives existing
  unreadable ciphertext before writing the new vault. An archive cannot
  restore a lost Keystore key. Version 0.2.26 cannot read an NKG2 vault.
- Clients with a pinned owner and a credential update handler can advertise
  `credential-update-v1`. An absent capability means support is unknown.
  The NAS stores optional `rotation.meta` beside the credential. It contains
  current and, during replacement, previous generation metadata (network,
  owner, timestamp, local proof binding and the device map). Each device
  has a pairing address digest, capability flag and optional confirmation
  time. Matching the credential and pairing binding is mandatory before
  reporting confirmation. The file is local history only and never grants
  access. The dashboard reads `GET /api/admin/rotate` and returns its
  revision with the POST. On a conflict refresh the preview before retrying.
