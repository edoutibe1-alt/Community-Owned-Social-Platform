;; title: federated-messaging-protocol
;; version: 1.0.0
;; summary: End-to-end encrypted communication across federated servers
;; description: Federated server registry, encrypted message registration,
;;              inbox queries, and integrity verification without exposing plaintext.

;; constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_SERVER_EXISTS (err u101))
(define-constant ERR_SERVER_NOT_FOUND (err u102))
(define-constant ERR_MESSAGE_NOT_FOUND (err u103))
(define-constant ERR_INVALID_INPUT (err u104))
(define-constant ERR_BLOCKED (err u105))

(define-constant MAX_SERVER_LEN u64)
(define-constant MAX_ALIAS_LEN u48)
(define-constant MAX_TAGS u16)
(define-constant MAX_PAYLOAD_SIZE u1024)

;; data vars
(define-data-var admin principal CONTRACT_OWNER)
(define-data-var network-active bool true)
(define-data-var server-counter uint u0)
(define-data-var message-counter uint u0)
(define-data-var default-ttl uint u144000) ;; ~100 days (approx blocks)

;; data maps
(define-map servers
  uint
  {
    host: (string-ascii 64),
    pubkey: (buff 33),
    registered-at: uint,
    last-seen: uint,
    reputation: uint,
    blocked: bool
  }
)

(define-map server-lookup
  (string-ascii 64)
  uint
)

(define-map messages
  uint
  {
    sender: principal,
    recipient: principal,
    server-id: uint,
    payload-hash: (buff 32),
    sealed-payload: (buff 128),
    created-at: uint,
    expires-at: uint,
    tags: (list 16 (buff 16)),
    delivered: bool
  }
)

(define-map inbox
  principal
  (list 200 uint)
)

(define-map outbox
  principal
  (list 200 uint)
)

;; helpers
(define-private (now)
  burn-block-height
)

;; public: server management
(define-public (register-server (host (string-ascii 64)) (pubkey (buff 33)))
  (let (
    (sid (+ (var-get server-counter) u1))
  )
    (asserts! (var-get network-active) ERR_UNAUTHORIZED)
    (asserts! (> (len host) u0) ERR_INVALID_INPUT)
    (asserts! (> (len pubkey) u0) ERR_INVALID_INPUT)
    (asserts! (is-none (map-get? server-lookup host)) ERR_SERVER_EXISTS)
    (map-set servers sid {
      host: host,
      pubkey: pubkey,
      registered-at: (now),
      last-seen: (now),
      reputation: u0,
      blocked: false
    })
    (map-set server-lookup host sid)
    (var-set server-counter sid)
    (ok sid)
  )
)

(define-public (touch-server (sid uint))
  (let (
    (s (unwrap! (map-get? servers sid) ERR_SERVER_NOT_FOUND))
  )
    (map-set servers sid (merge s { last-seen: (now) }))
    (ok true)
  )
)

(define-public (toggle-server-block (sid uint))
  (let (
    (s (unwrap! (map-get? servers sid) ERR_SERVER_NOT_FOUND))
  )
    (asserts! (is-eq tx-sender (var-get admin)) ERR_UNAUTHORIZED)
    (map-set servers sid (merge s { blocked: (not (get blocked s)) }))
    (ok (not (get blocked s)))
  )
)

(define-public (bump-reputation (sid uint) (delta int))
  (let (
    (s (unwrap! (map-get? servers sid) ERR_SERVER_NOT_FOUND))
    (inc (if (>= delta 0) (to-uint delta) u0))
    (dec (if (< delta 0) (to-uint (- 0 delta)) u0))
    (cur (get reputation s))
    (new (if (>= delta 0) (+ cur inc) (if (> cur dec) (- cur dec) u0)))
  )
    (map-set servers sid (merge s { reputation: new }))
    (ok new)
  )
)

;; public: messaging
(define-public (send-message
  (recipient principal)
  (server-id uint)
  (payload-hash (buff 32))
  (sealed-payload (buff 128))
  (tags (list 16 (buff 16)))
  (ttl uint)
)
  (let (
    (sid server-id)
    (s (unwrap! (map-get? servers sid) ERR_SERVER_NOT_FOUND))
    (mid (+ (var-get message-counter) u1))
    (expiry (+ (now) (if (> ttl u0) ttl (var-get default-ttl))))
    (ib (default-to (list) (map-get? inbox recipient)))
    (ob (default-to (list) (map-get? outbox tx-sender)))
  )
    (asserts! (not (get blocked s)) ERR_BLOCKED)
    (asserts! (> (len payload-hash) u0) ERR_INVALID_INPUT)
    (asserts! (> (len sealed-payload) u0) ERR_INVALID_INPUT)

    (map-set messages mid {
      sender: tx-sender,
      recipient: recipient,
      server-id: sid,
      payload-hash: payload-hash,
      sealed-payload: sealed-payload,
      created-at: (now),
      expires-at: expiry,
      tags: tags,
      delivered: false
    })

    (map-set inbox recipient (unwrap-panic (as-max-len? (concat ib (list mid)) u200)))
    (map-set outbox tx-sender (unwrap-panic (as-max-len? (concat ob (list mid)) u200)))

    (var-set message-counter mid)
    (ok mid)
  )
)

(define-public (mark-delivered (mid uint))
  (let (
    (m (unwrap! (map-get? messages mid) ERR_MESSAGE_NOT_FOUND))
  )
    (asserts! (is-eq (get recipient m) tx-sender) ERR_UNAUTHORIZED)
    (map-set messages mid (merge m { delivered: true }))
    (ok true)
  )
)

;; read-only
(define-read-only (get-server (sid uint))
  (map-get? servers sid)
)

(define-read-only (get-server-by-host (host (string-ascii 64)))
  (match (map-get? server-lookup host)
    sid (map-get? servers sid)
    none
  )
)

(define-read-only (get-message (mid uint))
  (map-get? messages mid)
)

(define-read-only (get-inbox (who principal))
  (map-get? inbox who)
)

(define-read-only (get-outbox (who principal))
  (map-get? outbox who)
)

(define-read-only (is-expired (mid uint))
  (match (map-get? messages mid)
    m (>= (now) (get expires-at m))
    true
  )
)

;; admin toggles
(define-public (toggle-network)
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) ERR_UNAUTHORIZED)
    (var-set network-active (not (var-get network-active)))
    (ok (var-get network-active))
  )
)

