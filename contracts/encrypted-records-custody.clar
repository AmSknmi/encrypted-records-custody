;; encrypted-records-custody-protocol

;; Secure ledger system managing protected information with tiered permission framework

(define-constant initiator-address tx-sender)

(define-constant ERR_INITIATOR_ONLY (err u400))
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_EXISTS (err u402))
(define-constant ERR_INVALID_INPUT (err u403))
(define-constant ERR_LIMIT_EXCEEDED (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_VERIFICATION_FAIL (err u406))
(define-constant ERR_LABEL_MALFORMED (err u407))
(define-constant ERR_TIER_VIOLATION (err u408))

(define-data-var total-records-count uint u0)

(define-map permission-ledger
  { record-id: uint, viewer-address: principal }
  { has-access: bool }
)

(define-map secure-records-storage
  { record-id: uint }
  {
    identifier-string: (string-ascii 64),
    owner-address: principal,
    data-size: uint,
    created-at-block: uint,
    description-text: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-private (check-record-integrity 
  (record-id uint) 
  (check-state { checked-total: uint, issues-found: uint, max-size: uint, end-id: uint })
)
  (if (> record-id (get end-id check-state))
    check-state
    (let
      (
        (record-data (map-get? secure-records-storage { record-id: record-id }))
      )
      (match record-data
        found-record
        (let
          (
            (size-val (get data-size found-record))
            (created-block (get created-at-block found-record))
            (has-issue (or 
              (> size-val (get max-size check-state))
              (< created-block (- block-height u1000))
              (< (len (get identifier-string found-record)) u5)
            ))
          )
          { 
            checked-total: (+ (get checked-total check-state) u1),
            issues-found: (if has-issue 
              (+ (get issues-found check-state) u1)
              (get issues-found check-state)),
            max-size: (get max-size check-state),
            end-id: (get end-id check-state)
          }
        )
        { 
          checked-total: (+ (get checked-total check-state) u1),
          issues-found: (+ (get issues-found check-state) u1),
          max-size: (get max-size check-state),
          end-id: (get end-id check-state)
        }
      )
    )
  )
)

(define-public (assign-temporary-access 
  (record-id uint)
  (recipient-address principal)
  (duration-blocks uint)
  (access-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? secure-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (owner-addr (get owner-address record-data))
      (expires-at-block (+ block-height duration-blocks))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender owner-addr) 
      (is-eq tx-sender initiator-address)
    ) ERR_UNAUTHORIZED)

    (asserts! (> duration-blocks u0) ERR_INVALID_INPUT)
    (asserts! (<= duration-blocks u1440) ERR_INVALID_INPUT)
    (asserts! (and (>= access-tier u1) (<= access-tier u3)) ERR_TIER_VIOLATION)

    (asserts! (not (is-eq recipient-address tx-sender)) ERR_VERIFICATION_FAIL)

    (let
      (
        (can-view (>= access-tier u1))
        (can-modify (>= access-tier u2))
        (can-admin (>= access-tier u3))
      )

      (if can-admin
        (asserts! (is-eq tx-sender initiator-address) ERR_INITIATOR_ONLY)
        true
      )

      (map-set permission-ledger
        { record-id: record-id, viewer-address: recipient-address }
        { has-access: can-view }
      )

      (let
        (
          (access-info {
            granter-address: tx-sender,
            granted-at-block: block-height,
            valid-until-block: expires-at-block,
            permission-tier: access-tier,
            related-size: (get data-size record-data)
          })
        )

        (let
          (
            (size-limit (if (is-eq access-tier u3) 
              u1000000000
              (if (is-eq access-tier u2)
                u100000
                u10000
              )
            ))
            (current-size (get data-size record-data))
          )

          (asserts! (<= current-size size-limit) ERR_LIMIT_EXCEEDED)

          (asserts! (> expires-at-block block-height) ERR_INVALID_INPUT)

          (let
            (
              (risk-score (+ 
                (* access-tier u10)
                (if (> duration-blocks u720) u50 u0)
                (if (> current-size u50000) u30 u0)
              ))
            )

            (asserts! (< risk-score u150) ERR_TIER_VIOLATION)

            (ok { 
              access-approved: true,
              recipient-principal: recipient-address,
              permission-tier: access-tier,
              valid-duration: duration-blocks,
              expiry-block: expires-at-block,
              risk-value: risk-score,
              approval-block: block-height,
              approver-principal: tx-sender
            })
          )
        )
      )
    )
  )
)

(define-private (is-label-valid (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

(define-private (are-labels-valid (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-label-valid labels)) (len labels))
  )
)

(define-public (perform-staged-verification 
  (record-id uint)
  (verification-code uint)
  (expected-size-range uint)
)
  (let
    (
      (record-data (unwrap! (map-get? secure-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-size (get data-size record-data))
      (owner-addr (get owner-address record-data))
      (created-block (get created-at-block record-data))
      (computed-hash (+ record-id current-size block-height))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq owner-addr tx-sender) ERR_UNAUTHORIZED)

    (asserts! (> verification-code u0) ERR_INVALID_INPUT)
    (asserts! (< verification-code u999999) ERR_INVALID_INPUT)
    (asserts! (> expected-size-range u0) ERR_LIMIT_EXCEEDED)

    (asserts! 
      (and 
        (>= current-size (- expected-size-range u1000))
        (<= current-size (+ expected-size-range u1000))
      ) 
      ERR_LIMIT_EXCEEDED
    )

    (asserts! (> block-height created-block) ERR_INVALID_INPUT)

    (asserts! 
      (is-eq 
        (mod verification-code u1000) 
        (mod computed-hash u1000)
      ) 
      ERR_VERIFICATION_FAIL
    )

    (map-set permission-ledger
      { record-id: record-id, viewer-address: tx-sender }
      { has-access: true }
    )

    (ok { 
      verification-passed: true, 
      hash-result: computed-hash, 
      verified-at-block: block-height 
    })
  )
)

(define-private (get-size-value (record-id uint))
  (default-to u0
    (get data-size
      (map-get? secure-records-storage { record-id: record-id })
    )
  )
)

(define-private (does-record-exist (record-id uint))
  (is-some (map-get? secure-records-storage { record-id: record-id }))
)

(define-private (is-owner-match (record-id uint) (owner-address principal))
  (match (map-get? secure-records-storage { record-id: record-id })
    record-data (is-eq (get owner-address record-data) owner-address)
    false
  )
)

(define-public (create-secure-record 
  (identifier-string (string-ascii 64))
  (data-size uint)
  (description-text (string-ascii 128))
  (tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (new-id (+ (var-get total-records-count) u1))
    )
    (asserts! (> (len identifier-string) u0) ERR_INVALID_INPUT)
    (asserts! (< (len identifier-string) u65) ERR_INVALID_INPUT)
    (asserts! (> data-size u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< data-size u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (> (len description-text) u0) ERR_INVALID_INPUT)
    (asserts! (< (len description-text) u129) ERR_INVALID_INPUT)
    (asserts! (are-labels-valid tag-collection) ERR_LABEL_MALFORMED)

    (map-insert secure-records-storage
      { record-id: new-id }
      {
        identifier-string: identifier-string,
        owner-address: tx-sender,
        data-size: data-size,
        created-at-block: block-height,
        description-text: description-text,
        tag-collection: tag-collection
      }
    )

    (map-insert permission-ledger
      { record-id: new-id, viewer-address: tx-sender }
      { has-access: true }
    )

    (var-set total-records-count new-id)
    (ok new-id)
  )
)

(define-public (modify-record-details 
  (record-id uint)
  (new-identifier-string (string-ascii 64))
  (new-data-size uint)
  (new-description-text (string-ascii 128))
  (new-tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-record (unwrap! (map-get? secure-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address existing-record) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-identifier-string) u0) ERR_INVALID_INPUT)
    (asserts! (< (len new-identifier-string) u65) ERR_INVALID_INPUT)
    (asserts! (> new-data-size u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< new-data-size u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (> (len new-description-text) u0) ERR_INVALID_INPUT)
    (asserts! (< (len new-description-text) u129) ERR_INVALID_INPUT)
    (asserts! (are-labels-valid new-tag-collection) ERR_LABEL_MALFORMED)

    (map-set secure-records-storage
      { record-id: record-id }
      (merge existing-record { 
        identifier-string: new-identifier-string, 
        data-size: new-data-size, 
        description-text: new-description-text, 
        tag-collection: new-tag-collection 
      })
    )
    (ok true)
  )
)

(define-public (reassign-record-ownership (record-id uint) (new-owner-address principal))
  (let
    (
      (current-record (unwrap! (map-get? secure-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address current-record) tx-sender) ERR_UNAUTHORIZED)

    (map-set secure-records-storage
      { record-id: record-id }
      (merge current-record { owner-address: new-owner-address })
    )
    (ok true)
  )
)

