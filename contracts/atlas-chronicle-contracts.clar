;; atlas-examination
;; Operation failure codes
(define-constant ERR_INSUFFICIENT_RIGHTS (err u408))
(define-constant ERR_INVALID_LABEL (err u407))
(define-constant ERR_UNAUTHORIZED_PRACTITIONER (err u406))
(define-constant ERR_FORBIDDEN (err u405))
(define-constant ERR_INVALID_VALUE (err u404))
(define-constant ERR_INVALID_SIZE (err u403))
(define-constant ERR_DUPLICATE_ENTRY (err u402))
(define-constant ERR_ENTRY_NOT_FOUND (err u401))
(define-constant ERR_ADMIN_ONLY (err u400))

;; Sequential identifier for chronicle records
(define-data-var chronicle-sequence-tracker uint u0)

;; Contract deployer authority
(define-constant protocol-authority tx-sender)

;; Access control mapping for chronicle records
(define-map chronicle-access-registry
  { chronicle-id: uint, accessor-address: principal }
  { granted: bool }
)

;; Core data repository for patient chronicle records
(define-map patient-chronicle-repository
  { chronicle-id: uint }
  {
    patient-identifier-string: (string-ascii 64),
    supervising-physician: principal,
    measurement-value: uint,
    block-timestamp: uint,
    clinical-notation: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

;; Chronicle access termination endpoint
(define-public (terminate-chronicle-access (chronicle-id uint) (revoked-principal principal))
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq (get supervising-physician chronicle-data) tx-sender) ERR_FORBIDDEN)

    (ok true)
  )
)

;; Chronicle access grant endpoint
(define-public (grant-chronicle-access (chronicle-id uint) (authorized-principal principal))
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq (get supervising-physician chronicle-data) tx-sender) ERR_FORBIDDEN)

    (ok true)
  )
)

;; Physician reassignment endpoint
(define-public (transfer-physician-authority (chronicle-id uint) (new-physician-principal principal))
  (let
    (
      (current-chronicle (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-chronicle-exist? chronicle-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get supervising-physician current-chronicle) tx-sender) ERR_FORBIDDEN)

    (map-set patient-chronicle-repository
      { chronicle-id: chronicle-id }
      (merge current-chronicle { supervising-physician: new-physician-principal })
    )
    (ok true)
  )
)

;; Chronicle record modification endpoint
(define-public (amend-chronicle-record 
  (chronicle-id uint)
  (revised-patient-identifier (string-ascii 64))
  (revised-measurement-value uint)
  (revised-clinical-notation (string-ascii 128))
  (revised-metadata-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-chronicle (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-chronicle-exist? chronicle-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get supervising-physician existing-chronicle) tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len revised-patient-identifier) u0) ERR_INVALID_SIZE)
    (asserts! (< (len revised-patient-identifier) u65) ERR_INVALID_SIZE)
    (asserts! (> revised-measurement-value u0) ERR_INVALID_VALUE)
    (asserts! (< revised-measurement-value u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len revised-clinical-notation) u0) ERR_INVALID_SIZE)
    (asserts! (< (len revised-clinical-notation) u129) ERR_INVALID_SIZE)
    (asserts! (are-metadata-tags-valid? revised-metadata-tags) ERR_INVALID_LABEL)

    (map-set patient-chronicle-repository
      { chronicle-id: chronicle-id }
      (merge existing-chronicle { 
        patient-identifier-string: revised-patient-identifier, 
        measurement-value: revised-measurement-value, 
        clinical-notation: revised-clinical-notation, 
        metadata-tags: revised-metadata-tags 
      })
    )
    (ok true)
  )
)

;; New chronicle record creation endpoint
(define-public (create-chronicle-record 
  (patient-identifier-string (string-ascii 64))
  (measurement-value uint)
  (clinical-notation (string-ascii 128))
  (metadata-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (next-chronicle-id (+ (var-get chronicle-sequence-tracker) u1))
    )
    (asserts! (> (len patient-identifier-string) u0) ERR_INVALID_SIZE)
    (asserts! (< (len patient-identifier-string) u65) ERR_INVALID_SIZE)
    (asserts! (> measurement-value u0) ERR_INVALID_VALUE)
    (asserts! (< measurement-value u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len clinical-notation) u0) ERR_INVALID_SIZE)
    (asserts! (< (len clinical-notation) u129) ERR_INVALID_SIZE)
    (asserts! (are-metadata-tags-valid? metadata-tags) ERR_INVALID_LABEL)

    (map-insert patient-chronicle-repository
      { chronicle-id: next-chronicle-id }
      {
        patient-identifier-string: patient-identifier-string,
        supervising-physician: tx-sender,
        measurement-value: measurement-value,
        block-timestamp: block-height,
        clinical-notation: clinical-notation,
        metadata-tags: metadata-tags
      }
    )

    (map-insert chronicle-access-registry
      { chronicle-id: next-chronicle-id, accessor-address: tx-sender }
      { granted: true }
    )

    (var-set chronicle-sequence-tracker next-chronicle-id)
    (ok next-chronicle-id)
  )
)


;; Validation routine for metadata tag format compliance
(define-private (is-tag-format-compliant? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Metric extraction from chronicle record
(define-private (retrieve-measurement-value (chronicle-id uint))
  (default-to u0
    (get measurement-value
      (map-get? patient-chronicle-repository { chronicle-id: chronicle-id })
    )
  )
)

;; Chronicle existence verification routine
(define-private (does-chronicle-exist? (chronicle-id uint))
  (is-some (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }))
)

;; Accumulator for physician-owned chronicle count
(define-private (accumulate-physician-chronicles (chronicle-id uint) (accumulated-total uint))
  (match (map-get? patient-chronicle-repository { chronicle-id: chronicle-id })
    chronicle-data
      (if (is-eq (get supervising-physician chronicle-data) tx-sender)
        (+ accumulated-total u1)
        accumulated-total
      )
    accumulated-total
  )
)

;; Comprehensive metadata tag collection validator
(define-private (are-metadata-tags-valid? (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-tag-format-compliant? tags)) (len tags))
  )
)

;; Chronicle authentication and ownership verification endpoint
(define-public (authenticate-chronicle-record 
  (chronicle-id uint) 
  (expected-measurement-value uint) 
  (expected-physician principal)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_ENTRY_NOT_FOUND))
      (stored-measurement-value (get measurement-value chronicle-data))
      (stored-physician (get supervising-physician chronicle-data))
      (block-timestamp (get block-timestamp chronicle-data))
    )
    (asserts! (does-chronicle-exist? chronicle-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (> expected-measurement-value u0) ERR_INVALID_VALUE)
    (asserts! (< expected-measurement-value u1000000000) ERR_INVALID_VALUE)

    (asserts! (is-eq stored-measurement-value expected-measurement-value) ERR_INVALID_VALUE)
    (asserts! (is-eq stored-physician expected-physician) ERR_UNAUTHORIZED_PRACTITIONER)
    (asserts! (>= block-timestamp u1) ERR_INVALID_SIZE)

    (asserts! (or 
      (is-eq tx-sender stored-physician)
      (is-some (map-get? chronicle-access-registry { chronicle-id: chronicle-id, accessor-address: tx-sender }))
    ) ERR_FORBIDDEN)

    (ok {
      verified: true,
      magnitude: stored-measurement-value,
      physician: stored-physician,
      creation-block: block-timestamp
    })
  )
)

;; Multi-chronicle physician authority verification endpoint
(define-public (validate-physician-authority 
  (physician-principal principal) 
  (chronicle-id-sequence (list 10 uint))
  (required-minimum-count uint)
)
  (let
    (
      (authority-count (fold accumulate-physician-chronicles chronicle-id-sequence u0))
      (chronicles-inspected (len chronicle-id-sequence))
    )
    (asserts! (> (len chronicle-id-sequence) u0) ERR_INVALID_SIZE)
    (asserts! (<= (len chronicle-id-sequence) u10) ERR_INVALID_SIZE)
    (asserts! (> required-minimum-count u0) ERR_INVALID_VALUE)
    (asserts! (<= required-minimum-count (len chronicle-id-sequence)) ERR_INVALID_VALUE)

    (asserts! (or
      (is-eq tx-sender physician-principal)
      (is-eq tx-sender protocol-authority)
    ) ERR_FORBIDDEN)

    (asserts! (>= authority-count required-minimum-count) ERR_UNAUTHORIZED_PRACTITIONER)

    (ok {
      physician: physician-principal,
      authorized-records: authority-count,
      total-records-checked: chronicles-inspected,
      authority-percentage: (/ (* authority-count u100) chronicles-inspected),
      validation-block: block-height
    })
  )
)

