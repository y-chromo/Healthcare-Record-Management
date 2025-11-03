(define-data-var contract-owner principal tx-sender)
(define-constant ERR_NOT_AUTHORIZED u1)
(define-constant ERR_NOT_FOUND u2)
(define-constant ERR_ALREADY_EXISTS u3)
(define-constant ERR_ACCESS_DENIED u4)

;; Patient records - encrypted hash only (real data stored off-chain)
(define-map patient-records
  { patient: principal, record-id: uint }
  {
    encrypted-hash: (string-ascii 64),
    active: bool
  }
)

;; Access control - who can read a record
(define-map access-grants
  { patient: principal, record-id: uint, grantee: principal }
  {
    granted: bool
  }
)

(define-data-var record-counter uint u0)

;; Upload a new encrypted record (patient only)
(define-public (upload-record (encrypted-hash (string-ascii 64)))
  (let (
         (patient tx-sender)
         (record-id (var-get record-counter))
       )
    (match (map-get? patient-records { patient: patient, record-id: record-id })
      existing (err ERR_ALREADY_EXISTS)
      (begin
        (map-insert patient-records { patient: patient, record-id: record-id }
          { encrypted-hash: encrypted-hash, active: true })
        (var-set record-counter (+ record-id u1))
        (ok record-id)
      )
    )
  )
)

;; Grant access to a doctor / insurer (patient only)
(define-public (grant-access (record-id uint) (grantee principal))
  (let (
         (patient tx-sender)
         (record (unwrap! (map-get? patient-records { patient: patient, record-id: record-id }) (err ERR_NOT_FOUND)))
       )
    (asserts! (get active record) (err ERR_NOT_FOUND))
    (map-insert access-grants { patient: patient, record-id: record-id, grantee: grantee }
      { granted: true })
    (ok true)
  )
)

;; Revoke access (patient only)
(define-public (revoke-access (record-id uint) (grantee principal))
  (let ((patient tx-sender))
    (map-delete access-grants { patient: patient, record-id: record-id, grantee: grantee })
    (ok true)
  )
)

;; Read a record - only patient or authorized grantee
(define-read-only (get-record (patient principal) (record-id uint))
  (let ((caller tx-sender))
    (if (is-eq caller patient)
      (map-get? patient-records { patient: patient, record-id: record-id })
      (match (map-get? access-grants { patient: patient, record-id: record-id, grantee: caller })
        grant
        (if (get granted grant)
          (map-get? patient-records { patient: patient, record-id: record-id })
          none
        )
        none
      )
    )
  )
)

;; ADMIN
(define-public (set-owner (new-owner principal))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) (err ERR_NOT_AUTHORIZED))
    (ok (var-set contract-owner new-owner))
  )
)