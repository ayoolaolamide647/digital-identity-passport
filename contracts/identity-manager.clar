;; Identity Manager Contract
;; Self-sovereign digital identity system for secure authentication and privacy-preserving verification
;; Manages digital identities, provides secure authentication, and enables privacy-preserving verification

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_NOT_AUTHORIZED (err u401))
(define-constant ERR_IDENTITY_EXISTS (err u402))
(define-constant ERR_IDENTITY_NOT_FOUND (err u403))
(define-constant ERR_INVALID_ATTRIBUTE (err u404))
(define-constant ERR_VERIFICATION_FAILED (err u405))
(define-constant ERR_CREDENTIAL_EXPIRED (err u406))
(define-constant ERR_INVALID_SIGNATURE (err u407))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u408))
(define-constant ERR_INVALID_PROOF (err u409))
(define-constant ERR_REVOKED_CREDENTIAL (err u410))

;; Maximum number of attributes per identity
(define-constant MAX_ATTRIBUTES u10)
(define-constant MAX_CREDENTIALS u5)
(define-constant CREDENTIAL_VALIDITY_PERIOD u52560) ;; ~1 year in blocks

;; Data Variables
(define-data-var identity-counter uint u0)
(define-data-var credential-counter uint u0)
(define-data-var verification-counter uint u0)

;; Identity structure
(define-map identities
  { identity-id: uint }
  {
    owner: principal,
    created-at: uint,
    updated-at: uint,
    status: (string-ascii 20),
    verification-level: uint,
    attribute-count: uint
  }
)

;; Identity attributes (encrypted/hashed for privacy)
(define-map identity-attributes
  { identity-id: uint, attribute-key: (string-ascii 50) }
  {
    value-hash: (buff 32),
    is-verified: bool,
    verified-at: uint,
    verified-by: (optional principal),
    privacy-level: uint
  }
)

;; Verification credentials
(define-map verification-credentials
  { credential-id: uint }
  {
    identity-id: uint,
    issuer: principal,
    credential-type: (string-ascii 50),
    issued-at: uint,
    expires-at: uint,
    status: (string-ascii 20),
    proof-hash: (buff 32)
  }
)

;; Authorization mapping for third-party verifiers
(define-map authorized-verifiers
  { verifier: principal }
  {
    authorized: bool,
    permission-level: uint,
    authorized-at: uint,
    authorized-by: principal
  }
)

;; Access control for identity operations
(define-map access-permissions
  { identity-id: uint, accessor: principal }
  {
    can-read: bool,
    can-verify: bool,
    granted-at: uint,
    granted-by: principal
  }
)

;; Verification requests and results
(define-map verification-requests
  { verification-id: uint }
  {
    requester: principal,
    identity-id: uint,
    requested-attributes: (list 10 (string-ascii 50)),
    created-at: uint,
    status: (string-ascii 20),
    result-hash: (optional (buff 32))
  }
)

;; Public Functions

;; Create a new digital identity
(define-public (create-identity)
  (let
    (
      (new-id (+ (var-get identity-counter) u1))
      (current-block block-height)
    )
    (begin
      (asserts! (is-none (map-get? identities {identity-id: new-id})) ERR_IDENTITY_EXISTS)
      (map-set identities
        {identity-id: new-id}
        {
          owner: tx-sender,
          created-at: current-block,
          updated-at: current-block,
          status: "active",
          verification-level: u0,
          attribute-count: u0
        }
      )
      (var-set identity-counter new-id)
      (ok new-id)
    )
  )
)

;; Add or update an identity attribute
(define-public (set-attribute (identity-id uint) (attribute-key (string-ascii 50)) (value-hash (buff 32)) (privacy-level uint))
  (let
    (
      (identity-info (unwrap! (map-get? identities {identity-id: identity-id}) ERR_IDENTITY_NOT_FOUND))
      (current-block block-height)
    )
    (begin
      (asserts! (is-eq tx-sender (get owner identity-info)) ERR_NOT_AUTHORIZED)
      (asserts! (<= privacy-level u3) ERR_INVALID_ATTRIBUTE)
      (asserts! (< (get attribute-count identity-info) MAX_ATTRIBUTES) ERR_INVALID_ATTRIBUTE)
      
      ;; Set the attribute
      (map-set identity-attributes
        {identity-id: identity-id, attribute-key: attribute-key}
        {
          value-hash: value-hash,
          is-verified: false,
          verified-at: u0,
          verified-by: none,
          privacy-level: privacy-level
        }
      )
      
      ;; Update identity metadata
      (map-set identities
        {identity-id: identity-id}
        (merge identity-info {
          updated-at: current-block,
          attribute-count: (+ (get attribute-count identity-info) u1)
        })
      )
      
      (ok true)
    )
  )
)

;; Issue a verification credential
(define-public (issue-credential (identity-id uint) (credential-type (string-ascii 50)) (proof-hash (buff 32)))
  (let
    (
      (new-credential-id (+ (var-get credential-counter) u1))
      (current-block block-height)
      (expires-at (+ current-block CREDENTIAL_VALIDITY_PERIOD))
      (verifier-auth (map-get? authorized-verifiers {verifier: tx-sender}))
    )
    (begin
      (asserts! (is-some (map-get? identities {identity-id: identity-id})) ERR_IDENTITY_NOT_FOUND)
      (asserts! (and (is-some verifier-auth) (get authorized (unwrap-panic verifier-auth))) ERR_NOT_AUTHORIZED)
      
      (map-set verification-credentials
        {credential-id: new-credential-id}
        {
          identity-id: identity-id,
          issuer: tx-sender,
          credential-type: credential-type,
          issued-at: current-block,
          expires-at: expires-at,
          status: "active",
          proof-hash: proof-hash
        }
      )
      
      (var-set credential-counter new-credential-id)
      (ok new-credential-id)
    )
  )
)

;; Authorize a verifier
(define-public (authorize-verifier (verifier principal) (permission-level uint))
  (let
    (
      (current-block block-height)
    )
    (begin
      (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
      (asserts! (<= permission-level u3) ERR_INVALID_ATTRIBUTE)
      
      (map-set authorized-verifiers
        {verifier: verifier}
        {
          authorized: true,
          permission-level: permission-level,
          authorized-at: current-block,
          authorized-by: tx-sender
        }
      )
      
      (ok true)
    )
  )
)

;; Grant access permissions to an identity
(define-public (grant-access (identity-id uint) (accessor principal) (can-read bool) (can-verify bool))
  (let
    (
      (identity-info (unwrap! (map-get? identities {identity-id: identity-id}) ERR_IDENTITY_NOT_FOUND))
      (current-block block-height)
    )
    (begin
      (asserts! (is-eq tx-sender (get owner identity-info)) ERR_NOT_AUTHORIZED)
      
      (map-set access-permissions
        {identity-id: identity-id, accessor: accessor}
        {
          can-read: can-read,
          can-verify: can-verify,
          granted-at: current-block,
          granted-by: tx-sender
        }
      )
      
      (ok true)
    )
  )
)

;; Request verification of identity attributes
(define-public (request-verification (identity-id uint) (requested-attributes (list 10 (string-ascii 50))))
  (let
    (
      (new-verification-id (+ (var-get verification-counter) u1))
      (current-block block-height)
      (access-perm (map-get? access-permissions {identity-id: identity-id, accessor: tx-sender}))
    )
    (begin
      (asserts! (is-some (map-get? identities {identity-id: identity-id})) ERR_IDENTITY_NOT_FOUND)
      (asserts! (and (is-some access-perm) (get can-verify (unwrap-panic access-perm))) ERR_INSUFFICIENT_PERMISSIONS)
      
      (map-set verification-requests
        {verification-id: new-verification-id}
        {
          requester: tx-sender,
          identity-id: identity-id,
          requested-attributes: requested-attributes,
          created-at: current-block,
          status: "pending",
          result-hash: none
        }
      )
      
      (var-set verification-counter new-verification-id)
      (ok new-verification-id)
    )
  )
)

;; Read-only functions

;; Get identity information
(define-read-only (get-identity (identity-id uint))
  (map-get? identities {identity-id: identity-id})
)

;; Get identity attribute
(define-read-only (get-attribute (identity-id uint) (attribute-key (string-ascii 50)))
  (let
    (
      (access-perm (map-get? access-permissions {identity-id: identity-id, accessor: tx-sender}))
      (identity-info (map-get? identities {identity-id: identity-id}))
    )
    (if (or
          (and (is-some identity-info) (is-eq tx-sender (get owner (unwrap-panic identity-info))))
          (and (is-some access-perm) (get can-read (unwrap-panic access-perm)))
        )
      (map-get? identity-attributes {identity-id: identity-id, attribute-key: attribute-key})
      none
    )
  )
)

;; Get verification credential
(define-read-only (get-credential (credential-id uint))
  (map-get? verification-credentials {credential-id: credential-id})
)

;; Check if verifier is authorized
(define-read-only (is-authorized-verifier (verifier principal))
  (match (map-get? authorized-verifiers {verifier: verifier})
    auth-info (get authorized auth-info)
    false
  )
)

;; Get verification request details
(define-read-only (get-verification-request (verification-id uint))
  (map-get? verification-requests {verification-id: verification-id})
)

;; Check if credential is valid and not expired
(define-read-only (is-credential-valid (credential-id uint))
  (match (map-get? verification-credentials {credential-id: credential-id})
    cred-info
    (and
      (is-eq (get status cred-info) "active")
      (> (get expires-at cred-info) block-height)
    )
    false
  )
)

;; Get current identity counter
(define-read-only (get-identity-counter)
  (var-get identity-counter)
)

;; Get current credential counter
(define-read-only (get-credential-counter)
  (var-get credential-counter)
)

;; Private functions

;; Validate attribute privacy level
(define-private (is-valid-privacy-level (level uint))
  (<= level u3)
)
