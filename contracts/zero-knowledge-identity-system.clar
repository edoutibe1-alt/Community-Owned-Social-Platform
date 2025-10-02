;; title: zero-knowledge-identity-system
;; version: 1.0.0
;; summary: User authentication without revealing personal information
;; description: Identity commitments, zk-proof references, session nonces,
;;              revocation and rotation without storing PII on-chain.

;; constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u200))
(define-constant ERR_ID_EXISTS (err u201))
(define-constant ERR_ID_NOT_FOUND (err u202))
(define-constant ERR_INVALID (err u203))
(define-constant ERR_EXPIRED (err u204))
(define-constant ERR_SESSION (err u205))

(define-constant MAX_HANDLE_LEN u48)
(define-constant MAX_PROOF_LEN u128)
(define-constant NONCE_TTL u1440) ;; short-lived sessions

;; data vars
(define-data-var admin principal CONTRACT_OWNER)
(define-data-var id-counter uint u0)
(define-data-var active bool true)
(define-data-var default-session-ttl uint NONCE_TTL)

;; maps
(define-map identities
  uint
  {
    owner: principal,
    handle: (string-ascii 48),
    commitment: (buff 64),
    proof-ref: (buff 128),
    created-at: uint,
    revoked: bool
  }
)

(define-map handle-lookup
  (string-ascii 48)
  uint
)

(define-map sessions
  principal
  {
    nonce: (buff 32),
    issued-at: uint,
    expires-at: uint,
    subject-id: uint
  }
)

;; helpers
(define-private (now) burn-block-height)

;; registration
(define-public (register-identity
  (handle (string-ascii 48))
  (commitment (buff 64))
  (proof-ref (buff 128))
)
  (let (
    (id (+ (var-get id-counter) u1))
  )
    (asserts! (var-get active) ERR_UNAUTHORIZED)
    (asserts! (> (len handle) u0) ERR_INVALID)
    (asserts! (> (len commitment) u0) ERR_INVALID)
    (asserts! (is-none (map-get? handle-lookup handle)) ERR_ID_EXISTS)

    (map-set identities id {
      owner: tx-sender,
      handle: handle,
      commitment: commitment,
      proof-ref: proof-ref,
      created-at: (now),
      revoked: false
    })

    (map-set handle-lookup handle id)
    (var-set id-counter id)
    (ok id)
  )
)

;; revoke/rotate
(define-public (revoke-identity (id uint))
  (let (
    (rec (unwrap! (map-get? identities id) ERR_ID_NOT_FOUND))
  )
    (asserts! (is-eq tx-sender (get owner rec)) ERR_UNAUTHORIZED)
    (map-set identities id (merge rec { revoked: true }))
    (ok true)
  )
)

(define-public (rotate-proof (id uint) (new-proof (buff 128)))
  (let (
    (rec (unwrap! (map-get? identities id) ERR_ID_NOT_FOUND))
  )
    (asserts! (is-eq tx-sender (get owner rec)) ERR_UNAUTHORIZED)
    (map-set identities id (merge rec { proof-ref: new-proof }))
    (ok true)
  )
)

;; sessions
(define-public (issue-session (subject-id uint) (nonce (buff 32)) (ttl uint))
  (let (
    (rec (unwrap! (map-get? identities subject-id) ERR_ID_NOT_FOUND))
    (dur (if (> ttl u0) ttl (var-get default-session-ttl)))
  )
    (asserts! (not (get revoked rec)) ERR_INVALID)
    (map-set sessions tx-sender {
      nonce: nonce,
      issued-at: (now),
      expires-at: (+ (now) dur),
      subject-id: subject-id
    })
    (ok true)
  )
)

(define-public (invalidate-session)
  (begin
    (map-set sessions tx-sender { nonce: 0x, issued-at: u0, expires-at: u0, subject-id: u0 })
    (ok true)
  )
)

;; read-only
(define-read-only (get-identity (id uint)) (map-get? identities id))
(define-read-only (get-identity-by-handle (h (string-ascii 48))) (match (map-get? handle-lookup h) id (map-get? identities id) none))
(define-read-only (get-session (who principal)) (map-get? sessions who))

(define-read-only (is-session-valid (who principal))
  (match (map-get? sessions who)
    s (and (> (len (get nonce s)) u0) (> (get expires-at s) (now)))
    false
  )
)

;; admin
(define-public (toggle-active)
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) ERR_UNAUTHORIZED)
    (var-set active (not (var-get active)))
    (ok (var-get active))
  )
)

