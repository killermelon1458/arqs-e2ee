# ARQS E2EE V1 — Optional ARQS carrier mapping

**Status:** Official project implementation baseline, draft revision 2; testing pending.  
**Core:** [PROTOCOL_V1.md](PROTOCOL_V1.md).  
**Reference plan:** [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

## Scope and wire mapping

This section is required only when claiming conformance with the V1 ARQS mapping. The relay remains payload-agnostic. Its link authorization and API-key authentication are distinct from cryptographic pairing and trust. No server modification is required for this mapping.

Transmit the complete `wire_bytes` from PROTOCOL_V1.md §8 as standard RFC 4648 Base64 (ordinary `+` and `/` alphabet, canonical `=` padding when necessary, no whitespace) in the existing ARQS `body` field. This is distinct from unpadded Base64URL used for pairing artifacts. The exact header values for this mapping are:

```json
{
  "arqs_envelope": "v1",
  "arqs_type": "encrypted.v1",
  "content_type": "application/octet-stream",
  "content_transfer_encoding": "base64",
  "content_encoding": "identity",
  "encryption": "hpke-ed25519.v1"
}
```

Set `data` and `meta` to empty objects when sending. Do not expose inner payload semantics, application context, sender fingerprints, receipt requests or conversation references in outer ARQS metadata. Normal ARQS routing fields, packet IDs and TTL are still present. Unknown nonsecurity extension headers MAY be ignored per the ARQS header convention, but must not override the required values. Untrusted outer headers are dispatch hints, not proof of encryption or sender identity. The receiver must check that the required header values match the actual envelope and configured security policy, and reject malformed or mismatched secure packets. It must not accept plaintext from an encrypted relationship as a substitute for a failed decryption. Optional receipt messages belong inside authenticated application payloads.

The app registers its own ARQS node/endpoint, creates/redeems link codes as needed, and binds transport routes to already-approved E2EE relationships through an explicit application policy. ARQS links alone do not establish trust. The application may choose to verify expected source/destination routes in addition to E2EE identity checks; routes are not authoritative cryptographic identities. The core never sees ARQS keys, IDs or server URLs. Require authenticated HTTPS for remote ARQS usage to protect node credentials, even though E2EE protects application contents.

The same encrypted envelope can be sent through LAN, a file or ARQS unchanged. Retries should preserve the stored envelope and ARQS packet ID for the same transport submission, while the signed E2EE message ID remains authoritative across transports. A transport ACK means server queue cleanup, not proof that a human read or even that the remote business operation completed. Apply the receiver dispositions and durable custody rules below; no E2EE success is implied by transport ACK. Transient storage failures must not be discarded. If a sender needs delivery or processing confirmation, use an authenticated application receipt over a return route. Encrypted receipts themselves must not cause infinite receipt loops.

The project-provided ARQS server v0.1.9 configuration seeds `max_packet_bytes = 262144` (256 KiB), adjustable by the administrator. The 1 MiB E2EE payload default is not a promise that one ARQS packet can carry that amount. Base64 expands an n-byte envelope to `4 * ceil(n / 3)` characters; packet accounting and JSON overhead must be included according to the actual server. The consuming app MUST establish a conservative transport payload budget, batch or segment larger data at the application level, and test actual boundaries against the deployed configuration. The header convention already reserves `encrypted.v1` and opaque inner semantics; legacy clients that do not implement this profile are not expected to decrypt it.

When removing an ARQS-based contact, the application should immediately revoke the local E2EE relationship, then revoke its ARQS link and clean up dedicated endpoints when appropriate. Retain an explicit pending cleanup task if the server is unreachable. Do not leave unused server resources intentionally or delete shared endpoints used by other contacts. No server cleanup is necessary for pure offline pairing.


## Receiver disposition and custody (normative)

The ARQS v0.1.9 snapshot provides `POST /packet_ack` with `delivery_id` (preferred), or `packet_id`, and one of `received`, `handled`, `rejected`, `failed`, `invalid`, `unsupported`. **All of these statuses remove the queued packet; none is a NACK or retry request.** The receiver must not use `failed` to request server retry. The `GET /inbox` endpoint returns the oldest queued deliveries first, bounded by the configured limit. Leaving an arbitrary number of deferred packets unacknowledged can starve unrelated deliveries.

| Core outcome | ARQS disposition |
|---|---|
| ACCEPTED / DUPLICATE | ACK `handled` after durable acceptance/verified duplicate. No repeated effects. |
| Invalid encoding, AEAD, signature, context or message-ID conflict | ACK `invalid` after classification; no application receipt. |
| Unsupported profile/version | ACK `unsupported`. |
| Unauthorized/revoked/unknown relationship with no eligible deferral | ACK `rejected`. |
| Policy size, expired deferral or exhausted quota | ACK `rejected` (or remove expired local quarantine entry if custody already transferred); log bounded local diagnostic. |
| PAIRING_DEFERRED | Persist original ciphertext and required custody metadata atomically in bounded local quarantine; only then ACK `received` to release server custody. No application acceptance/receipt. |
| TRANSIENT | Do not ACK or discard unless already in durable local custody; retry with bounded backoff and retain local diagnostics. |
| Terminal identity loss | Stop processing for affected identity, notify app/user; explicitly abandon or clean up old route/state after recovery decision. Do not silently generate identity or claim successful delivery. |

**Durable quarantine.** This is an application/carrier function, not a core cryptographic feature. It is the deliberate exception to retaining every unaccepted packet on the server: `received` means durable transport custody, not successful authenticated application acceptance. Apply PROTOCOL_V1.md §8.2 limits (suggested per identity 32 entries, 8 MiB, 24 hours). Store the exact ciphertext, its digest, first observed deadline, eligible pending invitation IDs, local identity scope, and transport delivery metadata needed to reconcile custody, under app-private storage. Do not store unverified plaintext. Record custody before ACK; if the commit fails, leave the delivery queued. If the ACK is lost, recognize the existing quarantine record without resetting its deadline or allocating another entry. A duplicate transport ID alone is not evidence of equal ciphertext: compare bytes/digest with collision-safe handling. Never trust route identifiers to authorize a peer. Reprocess from the beginning after pairing or other eligible retry events; an expired/rejected record is removed without producing a success receipt. Preserve bounded terminal deferral markers per PROTOCOL_V1.md §8.2 even if server ACK succeeds, and custody markers while reconciling an outstanding ACK. Count markers against finite quotas; do not evict a needed marker to accept a new unknown input. An expired input must not restart deferral in the same pending invitation set merely because the relay redelivers it. A finite local quota may reject further unverified inputs; do not allow indefinite growth. Test crash recovery before/after quarantine commit, ACK loss and pairing completion races. If storage is transiently unavailable and queue progress is impossible, back off and surface the condition rather than dropping valid data or pretending the queue cannot block.

Applications requiring eventual delivery MUST maintain a sender-side durable outbox and authenticated application receipt policy if the peer supports return communication. A transport `accepted` response or ACK, including `received` after quarantine, is not proof of successful decryption. For one-way transports, only best-effort delivery is possible without external confirmation. Avoid retry loops for permanently rejected packets.

## ARQS API contract used by this mapping

The reference snapshots are `arqs_server_v0.1.9.zip` (`app/schemas.py`, `app/main.py`, `config.toml`), `API.md`, and `headers_convention.md` (v1 client convention draft). The following required carrier subset is included so this mapping is self-contained at the packet boundary; actual enrollment/authentication and administrative details remain the server API's responsibility.

- Register/use a node identity, create endpoints and explicitly establish authorized routes using link-code request/redeem; maintain link ID for revocation. Use authenticated HTTPS for remote calls, with node API key in `X-ARQS-API-Key` (default) or `Authorization: Bearer ...` as supported by the server. Keep API keys out of pairing artifacts and E2EE state.
- Submit `POST /packets` with transport `version: 1`, UUID `packet_id`, `from_endpoint_id`, `to_endpoint_id`, the six headers above, encoded `body`, `data: {}`, `meta: {}`, and optional `ttl_seconds`. Keep a stable packet ID and exact request contents for same-transport retries; the E2EE message ID is independent. The server's accepted/duplicate submission result indicates transport behavior only; do not assume indefinite server-side deduplication after queue removal.
- Poll `GET /inbox?wait=...&limit=...` at node scope. Deliveries expose `delivery_id`, `destination_endpoint_id` and packet fields. Map them to application carrier state; validate the exact encrypted body and headers against local expectations. Acknowledge with `POST /packet_ack` using the delivery ID and appropriate status as above.
- Revoke links using the server's link revocation API; clean up dedicated endpoints where allowed. Preserve cleanup tasks across restarts. A remote link change never authenticates or replaces a cryptographic peer.

Validate the actual server version, packet accounting, TTL, deduplication and ACK behavior during integration. The snapshot is evidence for this mapping, not a guarantee that every deployment exposes identical limits. No server modification is mandated. **Pairing artifact text is unpadded Base64URL; ARQS message body is standard padded Base64.** Never interchange them.
