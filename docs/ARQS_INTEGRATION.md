# ARQS E2EE V1 — Optional ARQS carrier mapping

**Status:** Draft Revision 4 of the official project implementation baseline (supersedes revisions 2 and 3 once accepted); testing pending.  
**Core:** [PROTOCOL_V1.md](PROTOCOL_V1.md).  
**Reference plan:** [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

### Revision 4 changelog (draft)

No change to this mapping. Quarantine retention and removal follow the deferral bookkeeping rules added to PROTOCOL_V1.md §8.2 in Revision 4 (PY-F08); ACK behaviour is unchanged (a packet is acknowledged `received` once, when durable local custody is taken or its disposition completes).

### Revision 3 changelog (draft)

| Change | Section | Finding | Kind |
|---|---|---|---|
| Uniform ACK status `received` for every completed custody disposition of an E2EE packet; ACK means release of server custody only; `handled`, `invalid`, `unsupported`, `rejected` (and `failed`) no longer used by this mapping; TRANSIENT stays unacknowledged; classification and diagnostics local only | Receiver disposition and custody | SPEC-02 | normative, user-approved |
| Residual timing, traffic-analysis and retry side channels documented | Residual side channels (informative) | SPEC-02 | informative |
| Quarantine admission follows PROTOCOL_V1.md §8.2.1 pre-deferral validation | Receiver disposition and custody | SPEC-03 | normative, user-approved (core change) |

No ARQS server change is required or made.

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

The same encrypted envelope can be sent through LAN, a file or ARQS unchanged. Retries should preserve the stored envelope and ARQS packet ID for the same transport submission, while the signed E2EE message ID remains authoritative across transports. A transport ACK means release of server custody (queue cleanup) only, not proof of authentication, acceptance, peer trust or pairing status, nor that a human read it or that the remote business operation completed. Apply the receiver dispositions and durable custody rules below; no E2EE success is implied by transport ACK. Transient storage failures must not be discarded. If a sender needs delivery or processing confirmation, use an authenticated application receipt over a return route. Encrypted receipts themselves must not cause infinite receipt loops.

The project-provided ARQS server v0.1.9 configuration seeds `max_packet_bytes = 262144` (256 KiB), adjustable by the administrator. The 1 MiB E2EE payload default is not a promise that one ARQS packet can carry that amount. Base64 expands an n-byte envelope to `4 * ceil(n / 3)` characters; packet accounting and JSON overhead must be included according to the actual server. The consuming app MUST establish a conservative transport payload budget, batch or segment larger data at the application level, and test actual boundaries against the deployed configuration. The header convention already reserves `encrypted.v1` and opaque inner semantics; legacy clients that do not implement this profile are not expected to decrypt it.

When removing an ARQS-based contact, the application should immediately revoke the local E2EE relationship, then revoke its ARQS link and clean up dedicated endpoints when appropriate. Retain an explicit pending cleanup task if the server is unreachable. Do not leave unused server resources intentionally or delete shared endpoints used by other contacts. No server cleanup is necessary for pure offline pairing.


## Receiver disposition and custody (normative)

The ARQS v0.1.9 snapshot provides `POST /packet_ack` with `delivery_id` (preferred), or `packet_id`, and one of `received`, `handled`, `rejected`, `failed`, `invalid`, `unsupported`. **All of these statuses remove the queued packet; none is a NACK or retry request.** The receiver must not use `failed` to request server retry. The `GET /inbox` endpoint returns the oldest queued deliveries first, bounded by the configured limit. Leaving an arbitrary number of deferred packets unacknowledged can starve unrelated deliveries.

**Uniform acknowledgement (Revision 3).** The relay is part of the hostile transport (PROTOCOL_V1.md §2). For every E2EE packet of this mapping (the six headers above), the receiver MUST use the single status `received` for every *completed custody disposition*, and MUST NOT use any other status for such packets. A `received` ACK means only that the receiver no longer needs the server to hold the packet. It never indicates authentication, acceptance, peer trust, relationship or pairing state, or which core outcome applied. The receiver's detailed classification (outcome, category, stage) and diagnostics stay local, bounded, and free of plaintext and unverified inner content. Actual acceptance is communicated only by authenticated application receipts inside encrypted payloads, where the application supports them.

| Core outcome | ARQS disposition |
|---|---|
| ACCEPTED / DUPLICATE | ACK `received` only after the §9 acceptance transaction has committed, or the duplicate has been verified against the committed record. No repeated effects. |
| PERMANENT_REJECT (any cause: encoding, unsupported version/profile, wrong recipient, encapsulation, AEAD, signature or key-independent signature encoding, context, message-ID conflict, revoked or unknown relationship without eligible deferral, policy size, failed pre-deferral validation, no deferral capacity) | ACK `received` after classification and after committing any local state the classification requires (for example terminal deferral markers). Log a bounded local diagnostic; no application receipt. |
| Expired or exhausted deferral of a packet already in local quarantine | Server custody was already released; remove the local quarantine entry (retaining required markers). No further ACK, no success receipt. |
| PAIRING_DEFERRED | Persist the original ciphertext and required custody metadata atomically in bounded local quarantine (admission per PROTOCOL_V1.md §8.2.1); only after that commit ACK `received`. No application acceptance or receipt. |
| TRANSIENT (no durable local custody) | Do not ACK or discard; leave the delivery queued and retry with bounded backoff, retaining local diagnostics. If the packet is already in durable local custody, server custody may be released as above. |
| Terminal identity loss | Stop processing for affected identity, notify app/user; explicitly abandon or clean up old route/state after recovery decision. Do not silently generate identity or claim successful delivery. |

Statuses no longer used by this mapping: `handled`, `invalid`, `unsupported`, `rejected` (and `failed`, which was never a retry request). In the ARQS v0.1.9 snapshot every status removes the queued packet, so collapsing them to `received` changes no server-side behavior; but distinct statuses let the relay observe the receiver's classification. With knowledge of public pairing artifacts, a relay could seal its own valid envelope claiming a known relationship and sender, and learn from `invalid` / `rejected` / `received` whether that relationship is ACTIVE, revoked or unknown and whether the receiver has a pending invitation (finding SPEC-02). Packets that do not carry this mapping's headers are outside this table and are handled by the application's other conventions.

**Durable quarantine.** This is an application/carrier function, not a core cryptographic feature. It is the deliberate exception to retaining every unaccepted packet on the server: `received` means release of server custody, here because durable local custody has been taken, not successful authenticated application acceptance. Admit a packet only after it passes every pre-deferral check of PROTOCOL_V1.md §8.2.1; a packet failing any of them is PERMANENT_REJECT and is not quarantined. Apply PROTOCOL_V1.md §8.2 limits (suggested per identity 32 entries, 8 MiB, 24 hours). Store the exact ciphertext, its digest, first observed deadline, eligible pending invitation IDs, local identity scope, and transport delivery metadata needed to reconcile custody, under app-private storage. Do not store unverified plaintext. Record custody before ACK; if the commit fails, leave the delivery queued. If the ACK is lost, recognize the existing quarantine record without resetting its deadline or allocating another entry. A duplicate transport ID alone is not evidence of equal ciphertext: compare bytes/digest with collision-safe handling. Never trust route identifiers to authorize a peer. Reprocess from the beginning after pairing or other eligible retry events, retaining and removing records per the PROTOCOL_V1.md §8.2 deferral bookkeeping rules (Revision 4); an expired/rejected record is removed without producing a success receipt. Preserve bounded terminal deferral markers per PROTOCOL_V1.md §8.2 even if server ACK succeeds, and custody markers while reconciling an outstanding ACK. Count markers against finite quotas; do not evict a needed marker to accept a new unknown input. An expired input must not restart deferral in the same pending invitation set merely because the relay redelivers it. A finite local quota may reject further unverified inputs; do not allow indefinite growth. Test crash recovery before/after quarantine commit, ACK loss and pairing completion races. If storage is transiently unavailable and queue progress is impossible, back off and surface the condition rather than dropping valid data or pretending the queue cannot block.

Applications requiring eventual delivery MUST maintain a sender-side durable outbox and authenticated application receipt policy if the peer supports return communication. A transport `accepted` response or ACK, including `received`, is not proof of successful decryption or acceptance; since rejected packets are also acknowledged `received`, the sender cannot learn rejection from the carrier and must rely on receipts and outbox timeouts. For one-way transports, only best-effort delivery is possible without external confirmation. Avoid retry loops for permanently rejected packets.

### Residual side channels (informative)

The uniform status removes the explicit classification signal, not every side channel. A relay or network observer may still infer processing state from:

- **ACK latency.** Rejection at outer parsing or recipient check is fast; HPKE decryption, inner parsing and the acceptance transaction take longer; a durable quarantine commit adds storage latency. Timing can distinguish early rejection, deferral and acceptance.
- **Quarantine-induced timing.** Deferred packets are later reprocessed after pairing, which may trigger receipts or other traffic long after the original ACK, correlating that packet with the pairing.
- **Re-poll and retry patterns.** TRANSIENT packets stay queued and are redelivered; backoff intervals, stalled queues and later ACKs reveal storage or key-availability problems. Quota exhaustion or storage unavailability may change polling behavior.
- **Application receipts and return traffic.** Presence, absence, size and timing of authenticated receipts or replies reveal acceptance even though they are encrypted.
- **Ordinary metadata.** Packet sizes, routing endpoints, link activity and cleanup or revocation of links and endpoints remain visible (PROTOCOL_V1.md §2).

Applications that care MAY reduce these channels (for example batching ACKs, delaying them to a fixed schedule, padding application payloads, or sending receipts on a schedule). None of this is required for conformance, and V1 does not claim protection against traffic analysis.

## ARQS API contract used by this mapping

The reference snapshots are `arqs_server_v0.1.9.zip` (`app/schemas.py`, `app/main.py`, `config.toml`), `API.md`, and `headers_convention.md` (v1 client convention draft). The following required carrier subset is included so this mapping is self-contained at the packet boundary; actual enrollment/authentication and administrative details remain the server API's responsibility.

- Register/use a node identity, create endpoints and explicitly establish authorized routes using link-code request/redeem; maintain link ID for revocation. Use authenticated HTTPS for remote calls, with node API key in `X-ARQS-API-Key` (default) or `Authorization: Bearer ...` as supported by the server. Keep API keys out of pairing artifacts and E2EE state.
- Submit `POST /packets` with transport `version: 1`, UUID `packet_id`, `from_endpoint_id`, `to_endpoint_id`, the six headers above, encoded `body`, `data: {}`, `meta: {}`, and optional `ttl_seconds`. Keep a stable packet ID and exact request contents for same-transport retries; the E2EE message ID is independent. The server's accepted/duplicate submission result indicates transport behavior only; do not assume indefinite server-side deduplication after queue removal.
- Poll `GET /inbox?wait=...&limit=...` at node scope. Deliveries expose `delivery_id`, `destination_endpoint_id` and packet fields. Map them to application carrier state; validate the exact encrypted body and headers against local expectations. Acknowledge with `POST /packet_ack` using the delivery ID and status `received`, only at the points defined above.
- Revoke links using the server's link revocation API; clean up dedicated endpoints where allowed. Preserve cleanup tasks across restarts. A remote link change never authenticates or replaces a cryptographic peer.

Validate the actual server version, packet accounting, TTL, deduplication and ACK behavior during integration. The snapshot is evidence for this mapping, not a guarantee that every deployment exposes identical limits. No server modification is mandated. **Pairing artifact text is unpadded Base64URL; ARQS message body is standard padded Base64.** Never interchange them.
