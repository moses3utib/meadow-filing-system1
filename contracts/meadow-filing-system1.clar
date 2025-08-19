;; meadow-filing-system
;; Facilitates secure record keeping, ownership transfers, and validation workflows.

;; ========================================================================
;; System Status Codes and Error Management
;; ========================================================================

(define-constant vault-err-access-denied (err u305))
(define-constant vault-err-restricted-operation (err u306))
(define-constant vault-err-viewing-rights-denied (err u307))
(define-constant vault-err-corrupt-document-data (err u308))
(define-constant vault-err-unauthorized-admin (err u300))
(define-constant vault-err-nonexistent-document (err u301))
(define-constant vault-err-duplicate-document (err u302))
(define-constant vault-err-invalid-document-identifier (err u303))
(define-constant vault-err-file-capacity-exceeded (err u304))

;; ========================================================================
;; Protocol Authority Configuration
;; ========================================================================

;; Primary system controller established at deployment
(define-constant nexus-administrator tx-sender)

;; ========================================================================
;; Core Data Structures and Storage Maps
;; ========================================================================

;; Global document tracking mechanism
(define-data-var total-document-sequence uint u0)

;; Primary document storage with comprehensive metadata
(define-map property-document-vault
  { document-sequence: uint }
  {
    document-title: (string-ascii 64),
    document-originator: principal,
    document-byte-count: uint,
    creation-block-height: uint,
    document-description: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Permission management for document accessibility
(define-map vault-permission-matrix
  { document-sequence: uint, requesting-principal: principal }
  { access-granted: bool }
)

;; Document validation and authentication records
(define-map authenticity-verification-log
  { document-sequence: uint }
  {
    verification-status: bool,
    authenticating-authority: principal,
    validation-block-height: uint,
    validator-remarks: (string-ascii 256)
  }
)

;; Registry of authorized validation agents
(define-map authorized-authentication-agents
  { authentication-agent: principal }
  { agent-authorization-status: bool }
)

;; ========================================================================
;; Internal Validation and Utility Functions
;; ========================================================================

;; Check document existence in vault system
(define-private (document-record-exists (sequence-number uint))
  (is-some (map-get? property-document-vault { document-sequence: sequence-number }))
)

;; Validate ownership permissions for document operations
(define-private (verify-document-ownership (sequence-number uint) (requesting-user principal))
  (match (map-get? property-document-vault { document-sequence: sequence-number })
    document-record (is-eq (get document-originator document-record) requesting-user)
    false
  )
)

;; Extract document size from storage record
(define-private (extract-document-size (sequence-number uint))
  (default-to u0
    (get document-byte-count
      (map-get? property-document-vault { document-sequence: sequence-number })
    )
  )
)

;; Validate classification tag format and content
(define-private (validate-classification-tag (tag-content (string-ascii 32)))
  (and
    (> (len tag-content) u0)
    (< (len tag-content) u33)
  )
)

;; Comprehensive validation of tag collection
(define-private (verify-tag-collection-integrity (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter validate-classification-tag tag-collection)) (len tag-collection))
  )
)

;; ========================================================================
;; Primary Document Management Operations
;; ========================================================================

;; Create and register new property document with full metadata
(define-public (create-property-document (title (string-ascii 64)) (byte-capacity uint) (description (string-ascii 128)) (tag-collection (list 10 (string-ascii 32))))
  (let
    (
      (next-sequence-id (+ (var-get total-document-sequence) u1))
    )
    ;; Input parameter validation checks
    (asserts! (> (len title) u0) vault-err-invalid-document-identifier)
    (asserts! (< (len title) u65) vault-err-invalid-document-identifier)
    (asserts! (> byte-capacity u0) vault-err-file-capacity-exceeded)
    (asserts! (< byte-capacity u1000000000) vault-err-file-capacity-exceeded)
    (asserts! (> (len description) u0) vault-err-invalid-document-identifier)
    (asserts! (< (len description) u129) vault-err-invalid-document-identifier)
    (asserts! (verify-tag-collection-integrity tag-collection) vault-err-corrupt-document-data)

    ;; Document registration in primary vault
    (map-insert property-document-vault
      { document-sequence: next-sequence-id }
      {
        document-title: title,
        document-originator: tx-sender,
        document-byte-count: byte-capacity,
        creation-block-height: block-height,
        document-description: description,
        classification-tags: tag-collection
      }
    )

    ;; Establish originator access permissions
    (map-insert vault-permission-matrix
      { document-sequence: next-sequence-id, requesting-principal: tx-sender }
      { access-granted: true }
    )

    ;; Update sequence counter and return identifier
    (var-set total-document-sequence next-sequence-id)
    (ok next-sequence-id)
  )
)

;; ========================================================================
;; Document Access and Retrieval Operations
;; ========================================================================

;; Retrieve document data with authorization validation
(define-public (retrieve-document-data (sequence-number uint))
  (let
    (
      (document-record (unwrap! (map-get? property-document-vault { document-sequence: sequence-number }) vault-err-nonexistent-document))
      (permission-record (map-get? vault-permission-matrix { document-sequence: sequence-number, requesting-principal: tx-sender }))
    )
    ;; Verify document exists in system
    (asserts! (document-record-exists sequence-number) vault-err-nonexistent-document)

    ;; Authorization verification process
    (asserts! (or 
                (is-eq (get document-originator document-record) tx-sender)
                (is-some permission-record)
                (and (is-some permission-record) (get access-granted (unwrap! permission-record vault-err-viewing-rights-denied)))
              ) 
              vault-err-viewing-rights-denied)

    ;; Return authorized document data
    (ok document-record)
  )
)

;; ========================================================================
;; Document Modification and Update Operations
;; ========================================================================

;; Update existing document properties and metadata
(define-public (update-document-properties (sequence-number uint) (revised-title (string-ascii 64)) (revised-byte-capacity uint) (revised-description (string-ascii 128)) (revised-tag-collection (list 10 (string-ascii 32))))
  (let
    (
      (current-document-record (unwrap! (map-get? property-document-vault { document-sequence: sequence-number }) vault-err-nonexistent-document))
    )
    ;; Document existence and ownership validation
    (asserts! (document-record-exists sequence-number) vault-err-nonexistent-document)
    (asserts! (is-eq (get document-originator current-document-record) tx-sender) vault-err-restricted-operation)

    ;; Revised parameter validation
    (asserts! (> (len revised-title) u0) vault-err-invalid-document-identifier)
    (asserts! (< (len revised-title) u65) vault-err-invalid-document-identifier)
    (asserts! (> revised-byte-capacity u0) vault-err-file-capacity-exceeded)
    (asserts! (< revised-byte-capacity u1000000000) vault-err-file-capacity-exceeded)
    (asserts! (> (len revised-description) u0) vault-err-invalid-document-identifier)
    (asserts! (< (len revised-description) u129) vault-err-invalid-document-identifier)
    (asserts! (verify-tag-collection-integrity revised-tag-collection) vault-err-corrupt-document-data)

    ;; Apply document updates to vault
    (map-set property-document-vault
      { document-sequence: sequence-number }
      (merge current-document-record { 
        document-title: revised-title, 
        document-byte-count: revised-byte-capacity, 
        document-description: revised-description, 
        classification-tags: revised-tag-collection 
      })
    )
    (ok true)
  )
)

;; ========================================================================
;; Ownership Transfer and Management Operations
;; ========================================================================

;; Execute ownership transfer of document to new principal
(define-public (execute-ownership-transfer (sequence-number uint) (successor-principal principal))
  (let
    (
      (current-document-record (unwrap! (map-get? property-document-vault { document-sequence: sequence-number }) vault-err-nonexistent-document))
    )
    ;; Document existence and current ownership verification
    (asserts! (document-record-exists sequence-number) vault-err-nonexistent-document)
    (asserts! (is-eq (get document-originator current-document-record) tx-sender) vault-err-restricted-operation)

    ;; Process ownership change in vault
    (map-set property-document-vault
      { document-sequence: sequence-number }
      (merge current-document-record { document-originator: successor-principal })
    )
    (ok true)
  )
)

;; ========================================================================
;; Document Removal and Cleanup Operations
;; ========================================================================

;; Permanently remove document from vault system
(define-public (delete-document-record (sequence-number uint))
  (let
    (
      (target-document-record (unwrap! (map-get? property-document-vault { document-sequence: sequence-number }) vault-err-nonexistent-document))
    )
    ;; Document existence and ownership validation
    (asserts! (document-record-exists sequence-number) vault-err-nonexistent-document)
    (asserts! (is-eq (get document-originator target-document-record) tx-sender) vault-err-restricted-operation)

    ;; Execute document removal from vault
    (map-delete property-document-vault { document-sequence: sequence-number })
    (ok true)
  )
)

;; ========================================================================
;; Document Authentication and Validation Operations
;; ========================================================================

;; Authenticate document through authorized validation agent
(define-public (authenticate-document-record (sequence-number uint) (validation-notes (string-ascii 256)))
  (let
    (
      (target-document-record (unwrap! (map-get? property-document-vault { document-sequence: sequence-number }) vault-err-nonexistent-document))
      (agent-credentials (unwrap! (map-get? authorized-authentication-agents { authentication-agent: tx-sender }) vault-err-restricted-operation))
    )
    ;; Document existence verification
    (asserts! (document-record-exists sequence-number) vault-err-nonexistent-document)

    ;; Agent authorization verification
    (asserts! (get agent-authorization-status agent-credentials) vault-err-restricted-operation)

    (ok true)
  )
)

