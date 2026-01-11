;; Decentralized Banking Platform Smart Contract
;; A comprehensive blockchain-based financial services platform providing secure account 
;; management, transaction processing with configurable daily limits, multi-level security 
;; controls, emergency safeguards, and administrative oversight for decentralized banking 
;; operations on the Stacks blockchain.

;; Error codes for access control violations
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-INSUFFICIENT-FUNDS (err u101))
(define-constant ERR-INVALID-TRANSACTION-AMOUNT (err u102))
(define-constant ERR-DAILY-WITHDRAWAL-LIMIT-EXCEEDED (err u103))
(define-constant ERR-BANKING-SYSTEM-OFFLINE (err u104))
(define-constant ERR-CUSTOMER-ACCOUNT-NOT-EXISTS (err u106))
(define-constant ERR-CUSTOMER-ACCOUNT-ALREADY-EXISTS (err u107))
(define-constant ERR-SELF-TRANSFER-NOT-ALLOWED (err u108))
(define-constant ERR-TRANSACTION-FEE-TOO-HIGH (err u109))
(define-constant ERR-LIMIT-BELOW-MINIMUM-THRESHOLD (err u110))
(define-constant ERR-LIMIT-EXCEEDS-MAXIMUM-THRESHOLD (err u111))
(define-constant ERR-CUSTOMER-ACCOUNT-IS-LOCKED (err u112))
(define-constant ERR-INVALID-SECURITY-CODE (err u113))
(define-constant ERR-MAX-UNLOCK-ATTEMPTS-REACHED (err u114))
(define-constant ERR-SECURITY-ATTEMPT-LIMIT-OUT-OF-BOUNDS (err u116))
(define-constant ERR-ACCOUNT-FREEZE-ACTIVE (err u118))
(define-constant ERR-MAINTENANCE-MODE-ACTIVE (err u119))
(define-constant ERR-INVALID-SECURITY-LEVEL (err u120))

;; Contract deployer address for administrative privileges
(define-constant contract-deployer tx-sender)

;; STX denomination and fee configuration constants
(define-constant micro-stx-per-stx u1000000)
(define-constant base-transaction-fee micro-stx-per-stx)
(define-constant initial-daily-withdrawal-cap (* u1000 micro-stx-per-stx))
(define-constant max-allowed-transaction-fee (* u10 micro-stx-per-stx))
(define-constant min-withdrawal-limit micro-stx-per-stx)
(define-constant max-withdrawal-limit (* u10000 micro-stx-per-stx))

;; Blockchain timing and security configuration
(define-constant blocks-per-calendar-day u144)
(define-constant min-security-attempt-count u1)
(define-constant max-security-attempt-count u10)
(define-constant initial-unlock-attempt-limit u3)

;; Transaction amount boundaries
(define-constant min-deposit-amount (* u1 micro-stx-per-stx))
(define-constant min-withdrawal-amount (* u1 micro-stx-per-stx))
(define-constant min-transfer-amount (* u1 micro-stx-per-stx))
(define-constant max-single-transaction (* u100000 micro-stx-per-stx))

;; Security and calculation constants
(define-constant empty-hash-buffer 0x0000000000000000000000000000000000000000000000000000000000000000)
(define-constant percentage-divisor u100)

;; System operational status flags
(define-data-var is-platform-active bool true)
(define-data-var is-maintenance-mode bool false)
(define-data-var current-withdrawal-fee uint base-transaction-fee)
(define-data-var current-daily-withdrawal-limit uint initial-daily-withdrawal-cap)

;; Platform-wide transaction statistics
(define-data-var total-deposits-processed uint u0)
(define-data-var total-withdrawals-processed uint u0)
(define-data-var total-transfers-processed uint u0)
(define-data-var global-transaction-count uint u0)

;; Security and account management settings
(define-data-var max-unlock-attempt-limit uint initial-unlock-attempt-limit)
(define-data-var total-registered-users uint u0)
(define-data-var total-active-accounts uint u0)
(define-data-var total-locked-accounts uint u0)
(define-data-var is-emergency-pause-enabled bool false)
(define-data-var minimum-account-balance uint u0)

;; Map storing user account balances indexed by principal
(define-map account-balance-ledger principal uint)

;; Map tracking daily withdrawal amounts by user and day index
(define-map daily-withdrawal-tracking 
  { user-principal: principal, day-index: uint } 
  uint)

;; Map storing user registration status
(define-map user-registration-directory principal bool)

;; Map storing comprehensive security configuration per user
(define-map user-security-settings principal { 
  account-locked: bool, 
  unlock-attempt-count: uint, 
  security-hash: (buff 32), 
  security-tier: uint, 
  last-login-block: uint, 
  account-created-block: uint 
})

;; Map storing complete transaction history with detailed metadata
(define-map global-transaction-history uint { 
  tx-id: uint, 
  user-principal: principal, 
  operation-type: (string-ascii 30), 
  amount: uint, 
  timestamp: uint, 
  block-number: uint, 
  fee-charged: uint, 
  recipient-principal: (optional principal), 
  status: (string-ascii 20) 
})

;; Map storing user activity metrics and account information
(define-map user-activity-metrics principal { 
  account-tier: (string-ascii 20), 
  total-deposits: uint, 
  total-withdrawals: uint, 
  total-sent: uint, 
  total-received: uint, 
  creation-block: uint, 
  last-active-block: uint, 
  is-kyc-verified: bool, 
  is-suspended: bool 
})

;; Calculate the current day index based on blockchain height
(define-private (get-current-day-index)
  (/ block-height blocks-per-calendar-day))

;; Calculate transaction fee as percentage with maximum cap
(define-private (calculate-transaction-fee (amount uint))
  (let ((percentage-based-fee (/ (* amount percentage-divisor) u10000)))
    (if (> percentage-based-fee (var-get current-withdrawal-fee))
        (var-get current-withdrawal-fee)
        percentage-based-fee)))

;; Check if account is currently locked
(define-private (is-account-locked (user principal))
  (match (map-get? user-security-settings user)
    settings (get account-locked settings)
    false))

;; Check if account is administratively suspended
(define-private (is-account-suspended (user principal))
  (match (map-get? user-activity-metrics user)
    metrics (get is-suspended metrics)
    false))

;; Get the number of failed unlock attempts for an account
(define-private (get-failed-unlock-attempts (user principal))
  (match (map-get? user-security-settings user)
    settings (get unlock-attempt-count settings)
    u0))

;; Verify if user has a registered account
(define-private (is-user-registered (user principal))
  (default-to false (map-get? user-registration-directory user)))

;; Get total withdrawals made today by user
(define-private (get-todays-withdrawal-total (user principal))
  (default-to u0 (map-get? daily-withdrawal-tracking 
    { user-principal: user, day-index: (get-current-day-index) })))

;; Update daily withdrawal tracking for user
(define-private (record-daily-withdrawal (user principal) (amount uint))
  (let ((today (get-current-day-index))
        (current-total (get-todays-withdrawal-total user)))
    (map-set daily-withdrawal-tracking 
      { user-principal: user, day-index: today } 
      (+ current-total amount))))

;; Create new transaction record in global ledger
(define-private (create-transaction-record 
  (user principal) 
  (tx-type (string-ascii 30)) 
  (amount uint) 
  (fee uint) 
  (recipient (optional principal)))
  (let ((next-tx-id (+ (var-get global-transaction-count) u1)))
    (map-set global-transaction-history next-tx-id
      { 
        tx-id: next-tx-id, 
        user-principal: user, 
        operation-type: tx-type, 
        amount: amount, 
        timestamp: block-height, 
        block-number: block-height, 
        fee-charged: fee, 
        recipient-principal: recipient, 
        status: "completed" 
      })
    (var-set global-transaction-count next-tx-id)
    next-tx-id))

;; Update user's last activity timestamp
(define-private (update-last-activity (user principal))
  (match (map-get? user-activity-metrics user)
    metrics 
      (map-set user-activity-metrics user 
        (merge metrics { last-active-block: block-height }))
    false))

;; Validate that transaction amount is within acceptable bounds
(define-private (is-valid-transaction-amount (amount uint))
  (and (>= amount min-deposit-amount) 
       (<= amount max-single-transaction)))

;; Check if system is available for transactions
(define-private (is-system-available)
  (not (var-get is-maintenance-mode)))

;; Public function to register a new user account
(define-public (create-new-account)
  (begin
    (asserts! (var-get is-platform-active) ERR-BANKING-SYSTEM-OFFLINE)
    (asserts! (is-system-available) ERR-MAINTENANCE-MODE-ACTIVE)
    (asserts! (not (is-user-registered tx-sender)) ERR-CUSTOMER-ACCOUNT-ALREADY-EXISTS)
    
    (map-set user-registration-directory tx-sender true)
    (map-set account-balance-ledger tx-sender u0)
    (map-set user-security-settings tx-sender { 
      account-locked: false, 
      unlock-attempt-count: u0, 
      security-hash: empty-hash-buffer, 
      security-tier: u1, 
      last-login-block: block-height, 
      account-created-block: block-height 
    })
    (map-set user-activity-metrics tx-sender { 
      account-tier: "standard", 
      total-deposits: u0, 
      total-withdrawals: u0, 
      total-sent: u0, 
      total-received: u0, 
      creation-block: block-height, 
      last-active-block: block-height, 
      is-kyc-verified: false, 
      is-suspended: false 
    })
    
    (var-set total-registered-users (+ (var-get total-registered-users) u1))
    (var-set total-active-accounts (+ (var-get total-active-accounts) u1))
    (create-transaction-record tx-sender "account-creation" u0 u0 none)
    (ok true)))

;; Enable security lock on account with password hash
(define-public (enable-account-security 
  (password-hash (buff 32)) 
  (security-level uint))
  (begin
    (asserts! (is-user-registered tx-sender) ERR-CUSTOMER-ACCOUNT-NOT-EXISTS)
    (asserts! (not (is-account-locked tx-sender)) ERR-CUSTOMER-ACCOUNT-IS-LOCKED)
    (asserts! (not (is-account-suspended tx-sender)) ERR-ACCOUNT-FREEZE-ACTIVE)
    (asserts! (not (is-eq password-hash empty-hash-buffer)) ERR-INVALID-SECURITY-CODE)
    (asserts! (and (>= security-level u1) (<= security-level u5)) ERR-INVALID-SECURITY-LEVEL)
    
    (let ((current-settings (unwrap-panic (map-get? user-security-settings tx-sender))))
      (map-set user-security-settings tx-sender (merge current-settings { 
        account-locked: true, 
        unlock-attempt-count: u0, 
        security-hash: password-hash, 
        security-tier: security-level, 
        last-login-block: block-height 
      })))
    
    (var-set total-locked-accounts (+ (var-get total-locked-accounts) u1))
    (var-set total-active-accounts (- (var-get total-active-accounts) u1))
    (update-last-activity tx-sender)
    (create-transaction-record tx-sender "security-enabled" u0 u0 none)
    (ok true)))

;; Unlock account by providing correct password hash
(define-public (unlock-account-with-password (provided-hash (buff 32)))
  (begin
    (asserts! (is-user-registered tx-sender) ERR-CUSTOMER-ACCOUNT-NOT-EXISTS)
    (asserts! (is-account-locked tx-sender) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (not (is-account-suspended tx-sender)) ERR-ACCOUNT-FREEZE-ACTIVE)
    
    (let ((current-settings (unwrap-panic (map-get? user-security-settings tx-sender)))
          (stored-hash (get security-hash current-settings))
          (failed-attempts (get unlock-attempt-count current-settings))
          (max-attempts (var-get max-unlock-attempt-limit)))
      
      (asserts! (< failed-attempts max-attempts) ERR-MAX-UNLOCK-ATTEMPTS-REACHED)
      
      (if (is-eq provided-hash stored-hash)
        (begin
          (map-set user-security-settings tx-sender (merge current-settings { 
            account-locked: false, 
            unlock-attempt-count: u0, 
            security-hash: empty-hash-buffer, 
            last-login-block: block-height 
          }))
          (var-set total-locked-accounts (- (var-get total-locked-accounts) u1))
          (var-set total-active-accounts (+ (var-get total-active-accounts) u1))
          (update-last-activity tx-sender)
          (create-transaction-record tx-sender "account-unlocked" u0 u0 none)
          (ok true))
        (begin
          (map-set user-security-settings tx-sender (merge current-settings { 
            unlock-attempt-count: (+ failed-attempts u1), 
            last-login-block: block-height 
          }))
          ERR-INVALID-SECURITY-CODE)))))

;; Deposit funds into user account
(define-public (deposit-funds (amount uint))
  (begin
    (asserts! (var-get is-platform-active) ERR-BANKING-SYSTEM-OFFLINE)
    (asserts! (is-system-available) ERR-MAINTENANCE-MODE-ACTIVE)
    (asserts! (not (var-get is-emergency-pause-enabled)) ERR-BANKING-SYSTEM-OFFLINE)
    (asserts! (is-valid-transaction-amount amount) ERR-INVALID-TRANSACTION-AMOUNT)
    (asserts! (is-user-registered tx-sender) ERR-CUSTOMER-ACCOUNT-NOT-EXISTS)
    (asserts! (not (is-account-locked tx-sender)) ERR-CUSTOMER-ACCOUNT-IS-LOCKED)
    (asserts! (not (is-account-suspended tx-sender)) ERR-ACCOUNT-FREEZE-ACTIVE)
    
    (try! (stx-transfer? amount tx-sender (as-contract tx-sender)))
    
    (let ((current-balance (default-to u0 (map-get? account-balance-ledger tx-sender)))
          (current-metrics (unwrap-panic (map-get? user-activity-metrics tx-sender))))
      (map-set account-balance-ledger tx-sender (+ current-balance amount))
      (map-set user-activity-metrics tx-sender (merge current-metrics { 
        total-deposits: (+ (get total-deposits current-metrics) amount), 
        last-active-block: block-height 
      }))
      (var-set total-deposits-processed (+ (var-get total-deposits-processed) amount))
      (create-transaction-record tx-sender "funds-deposited" amount u0 none)
      (ok amount))))

;; Withdraw funds from user account with fee
(define-public (withdraw-funds (amount uint))
  (begin
    (asserts! (var-get is-platform-active) ERR-BANKING-SYSTEM-OFFLINE)
    (asserts! (is-system-available) ERR-MAINTENANCE-MODE-ACTIVE)
    (asserts! (not (var-get is-emergency-pause-enabled)) ERR-BANKING-SYSTEM-OFFLINE)
    (asserts! (is-valid-transaction-amount amount) ERR-INVALID-TRANSACTION-AMOUNT)
    (asserts! (is-user-registered tx-sender) ERR-CUSTOMER-ACCOUNT-NOT-EXISTS)
    (asserts! (not (is-account-locked tx-sender)) ERR-CUSTOMER-ACCOUNT-IS-LOCKED)
    (asserts! (not (is-account-suspended tx-sender)) ERR-ACCOUNT-FREEZE-ACTIVE)
    
    (let ((current-balance (default-to u0 (map-get? account-balance-ledger tx-sender)))
          (withdrawal-fee (calculate-transaction-fee amount))
          (total-deduction (+ amount withdrawal-fee))
          (todays-total (get-todays-withdrawal-total tx-sender))
          (daily-limit (var-get current-daily-withdrawal-limit))
          (current-metrics (unwrap-panic (map-get? user-activity-metrics tx-sender))))
      
      (asserts! (>= current-balance total-deduction) ERR-INSUFFICIENT-FUNDS)
      (asserts! (<= (+ todays-total amount) daily-limit) 
        ERR-DAILY-WITHDRAWAL-LIMIT-EXCEEDED)
      (asserts! (>= (- current-balance total-deduction) (var-get minimum-account-balance)) 
        ERR-INSUFFICIENT-FUNDS)
      
      (map-set account-balance-ledger tx-sender (- current-balance total-deduction))
      (record-daily-withdrawal tx-sender amount)
      (map-set user-activity-metrics tx-sender (merge current-metrics { 
        total-withdrawals: (+ (get total-withdrawals current-metrics) amount), 
        last-active-block: block-height 
      }))
      
      (try! (as-contract (stx-transfer? amount tx-sender tx-sender)))
      (var-set total-withdrawals-processed (+ (var-get total-withdrawals-processed) amount))
      (create-transaction-record tx-sender "funds-withdrawn" amount withdrawal-fee none)
      (ok amount))))

;; Transfer funds to another registered user
(define-public (transfer-funds (recipient principal) (amount uint))
  (begin
    (asserts! (var-get is-platform-active) ERR-BANKING-SYSTEM-OFFLINE)
    (asserts! (is-system-available) ERR-MAINTENANCE-MODE-ACTIVE)
    (asserts! (not (var-get is-emergency-pause-enabled)) ERR-BANKING-SYSTEM-OFFLINE)
    (asserts! (is-valid-transaction-amount amount) ERR-INVALID-TRANSACTION-AMOUNT)
    (asserts! (is-user-registered tx-sender) ERR-CUSTOMER-ACCOUNT-NOT-EXISTS)
    (asserts! (is-user-registered recipient) ERR-CUSTOMER-ACCOUNT-NOT-EXISTS)
    (asserts! (not (is-eq tx-sender recipient)) ERR-SELF-TRANSFER-NOT-ALLOWED)
    (asserts! (not (is-account-locked tx-sender)) ERR-CUSTOMER-ACCOUNT-IS-LOCKED)
    (asserts! (not (is-account-locked recipient)) ERR-CUSTOMER-ACCOUNT-IS-LOCKED)
    (asserts! (not (is-account-suspended tx-sender)) ERR-ACCOUNT-FREEZE-ACTIVE)
    (asserts! (not (is-account-suspended recipient)) ERR-ACCOUNT-FREEZE-ACTIVE)
    
    (let ((sender-balance (default-to u0 (map-get? account-balance-ledger tx-sender)))
          (recipient-balance (default-to u0 (map-get? account-balance-ledger recipient)))
          (sender-metrics (unwrap-panic (map-get? user-activity-metrics tx-sender)))
          (recipient-metrics (unwrap-panic (map-get? user-activity-metrics recipient))))
      
      (asserts! (>= sender-balance amount) ERR-INSUFFICIENT-FUNDS)
      (asserts! (>= (- sender-balance amount) (var-get minimum-account-balance)) 
        ERR-INSUFFICIENT-FUNDS)
      
      (map-set account-balance-ledger tx-sender (- sender-balance amount))
      (map-set account-balance-ledger recipient (+ recipient-balance amount))
      (map-set user-activity-metrics tx-sender (merge sender-metrics { 
        total-sent: (+ (get total-sent sender-metrics) amount), 
        last-active-block: block-height 
      }))
      (map-set user-activity-metrics recipient (merge recipient-metrics { 
        total-received: (+ (get total-received recipient-metrics) amount), 
        last-active-block: block-height 
      }))
      
      (var-set total-transfers-processed (+ (var-get total-transfers-processed) amount))
      (create-transaction-record tx-sender "funds-sent" amount u0 (some recipient))
      (create-transaction-record recipient "funds-received" amount u0 (some tx-sender))
      (ok amount))))

;; Admin function to toggle platform operational status
(define-public (set-platform-status (status bool))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (var-set is-platform-active status)
    (create-transaction-record contract-deployer "system-status-updated" (if status u1 u0) u0 none)
    (ok status)))

;; Admin function to toggle maintenance mode
(define-public (set-maintenance-mode (enabled bool))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (var-set is-maintenance-mode enabled)
    (create-transaction-record contract-deployer "maintenance-mode-updated" (if enabled u1 u0) u0 none)
    (ok enabled)))

;; Admin function to update withdrawal fee
(define-public (update-withdrawal-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (<= new-fee max-allowed-transaction-fee) ERR-TRANSACTION-FEE-TOO-HIGH)
    (var-set current-withdrawal-fee new-fee)
    (create-transaction-record contract-deployer "withdrawal-fee-updated" new-fee u0 none)
    (ok new-fee)))

;; Admin function to update daily withdrawal limit
(define-public (update-daily-limit (new-limit uint))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (>= new-limit min-withdrawal-limit) ERR-LIMIT-BELOW-MINIMUM-THRESHOLD)
    (asserts! (<= new-limit max-withdrawal-limit) ERR-LIMIT-EXCEEDS-MAXIMUM-THRESHOLD)
    (var-set current-daily-withdrawal-limit new-limit)
    (create-transaction-record contract-deployer "daily-limit-updated" new-limit u0 none)
    (ok new-limit)))

;; Admin function to force unlock a locked account
(define-public (admin-unlock-account (user principal))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-user-registered user) ERR-CUSTOMER-ACCOUNT-NOT-EXISTS)
    
    (let ((current-settings (unwrap-panic (map-get? user-security-settings user))))
      (map-set user-security-settings user (merge current-settings { 
        account-locked: false, 
        unlock-attempt-count: u0, 
        security-hash: empty-hash-buffer, 
        last-login-block: block-height 
      })))
    
    (if (is-account-locked user)
        (begin
          (var-set total-locked-accounts (- (var-get total-locked-accounts) u1))
          (var-set total-active-accounts (+ (var-get total-active-accounts) u1)))
        true)
    
    (create-transaction-record user "admin-emergency-unlock" u0 u0 none)
    (ok true)))

;; Admin function to update maximum unlock attempts
(define-public (update-unlock-attempt-limit (new-limit uint))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (and (>= new-limit min-security-attempt-count) 
                   (<= new-limit max-security-attempt-count)) 
      ERR-SECURITY-ATTEMPT-LIMIT-OUT-OF-BOUNDS)
    (var-set max-unlock-attempt-limit new-limit)
    (create-transaction-record contract-deployer "unlock-limit-updated" new-limit u0 none)
    (ok new-limit)))

;; Admin function to withdraw contract funds in emergency
(define-public (emergency-withdraw (amount uint))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (> amount u0) ERR-INVALID-TRANSACTION-AMOUNT)
    (asserts! (<= amount (stx-get-balance (as-contract tx-sender))) ERR-INSUFFICIENT-FUNDS)
    (try! (as-contract (stx-transfer? amount tx-sender contract-deployer)))
    (create-transaction-record contract-deployer "emergency-fund-recovery" amount u0 none)
    (ok amount)))

;; Admin function to suspend or unsuspend user account
(define-public (set-account-suspension (user principal) (suspended bool))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-user-registered user) ERR-CUSTOMER-ACCOUNT-NOT-EXISTS)
    
    (let ((current-metrics (unwrap-panic (map-get? user-activity-metrics user))))
      (map-set user-activity-metrics user 
        (merge current-metrics { is-suspended: suspended })))
    
    (create-transaction-record user 
      (if suspended "account-frozen" "account-unfrozen") u0 u0 none)
    (ok suspended)))

;; Admin function to set minimum balance requirement
(define-public (set-minimum-balance (new-minimum uint))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (<= new-minimum (* u100 micro-stx-per-stx)) ERR-LIMIT-EXCEEDS-MAXIMUM-THRESHOLD)
    (var-set minimum-account-balance new-minimum)
    (create-transaction-record contract-deployer "minimum-balance-updated" new-minimum u0 none)
    (ok new-minimum)))

;; Admin function to enable or disable emergency pause
(define-public (set-emergency-pause (paused bool))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (var-set is-emergency-pause-enabled paused)
    (create-transaction-record contract-deployer "emergency-pause-toggled" 
      (if paused u1 u0) u0 none)
    (ok paused)))