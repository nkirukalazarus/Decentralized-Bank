# Decentralized Banking Platform Contract

A comprehensive blockchain-based financial services platform built on the Stacks blockchain, providing secure account management, transaction processing, multi-level security controls, and administrative oversight for decentralized banking operations.

## Overview

This smart contract implements a full-featured banking system with account creation, deposits, withdrawals, transfers, security features, and administrative controls. All operations are executed on-chain with transparency and immutability.

## Features

### Core Banking Operations

- **Account Creation**: Users can register new accounts on the platform
- **Deposits**: Add funds to your account from your STX wallet
- **Withdrawals**: Withdraw funds back to your STX wallet (subject to daily limits and fees)
- **Transfers**: Send funds to other registered platform users instantly

### Security Features

- **Account Locking**: Enable password-protected account security with multi-tier levels
- **Failed Attempt Tracking**: Automatic tracking of failed unlock attempts
- **Account Suspension**: Administrative ability to freeze suspicious accounts
- **Emergency Pause**: Platform-wide transaction freeze capability for emergencies

### Transaction Management

- **Daily Withdrawal Limits**: Configurable per-day withdrawal caps to prevent abuse
- **Transaction Fees**: Percentage-based fees with maximum caps
- **Transaction History**: Complete audit trail of all platform operations
- **Activity Metrics**: Track deposits, withdrawals, transfers per user

### Administrative Controls

- **Platform Status Toggle**: Enable or disable the entire banking system
- **Maintenance Mode**: Temporarily halt operations for system updates
- **Fee Management**: Adjust withdrawal fees within defined bounds
- **Limit Configuration**: Update daily withdrawal limits
- **Emergency Functions**: Force unlock accounts and withdraw contract funds

## Constants and Configuration

### Transaction Limits

- Minimum deposit: 1 STX
- Minimum withdrawal: 1 STX
- Minimum transfer: 1 STX
- Maximum single transaction: 100,000 STX
- Initial daily withdrawal cap: 1,000 STX

### Fees

- Base transaction fee: 1 STX
- Maximum allowed fee: 10 STX
- Fee calculation: Percentage-based with caps

### Security

- Initial unlock attempt limit: 3 attempts
- Security attempt range: 1-10 attempts
- Security tier levels: 1-5

### Blockchain Timing

- Blocks per day: 144 (approximately 10-minute block times)

## Public Functions

### User Functions

#### create-new-account

Creates a new user account on the platform.

```clarity
(create-new-account)
```

Returns: `(ok true)` on success

Requirements:
- Platform must be active
- Not in maintenance mode
- Caller must not already have an account

#### enable-account-security

Enables password protection on your account.

```clarity
(enable-account-security (password-hash (buff 32)) (security-level uint))
```

Parameters:
- `password-hash`: 32-byte hash of your password
- `security-level`: Security tier (1-5)

Requirements:
- Account must exist and be unlocked
- Password hash must be non-empty
- Valid security level

#### unlock-account-with-password

Unlocks a password-protected account.

```clarity
(unlock-account-with-password (provided-hash (buff 32)))
```

Parameters:
- `provided-hash`: 32-byte hash of your password

Requirements:
- Account must be locked
- Must not exceed maximum unlock attempts
- Hash must match stored security hash

#### deposit-funds

Deposits STX into your platform account.

```clarity
(deposit-funds (amount uint))
```

Parameters:
- `amount`: Amount in micro-STX (1 STX = 1,000,000 micro-STX)

Requirements:
- Valid transaction amount
- Account must be unlocked and active
- Platform must be operational

#### withdraw-funds

Withdraws STX from your platform account to your wallet.

```clarity
(withdraw-funds (amount uint))
```

Parameters:
- `amount`: Amount in micro-STX

Requirements:
- Sufficient balance (including fees)
- Within daily withdrawal limit
- Account must be unlocked and active
- Maintains minimum balance requirement

#### transfer-funds

Transfers funds to another registered user.

```clarity
(transfer-funds (recipient principal) (amount uint))
```

Parameters:
- `recipient`: Principal address of the recipient
- `amount`: Amount in micro-STX

Requirements:
- Both sender and recipient must have registered accounts
- Both accounts must be unlocked and active
- Sender must have sufficient balance
- Cannot transfer to yourself

### Administrative Functions

All administrative functions require the caller to be the contract deployer.

#### set-platform-status

Enables or disables the entire platform.

```clarity
(set-platform-status (status bool))
```

#### set-maintenance-mode

Toggles maintenance mode.

```clarity
(set-maintenance-mode (enabled bool))
```

#### update-withdrawal-fee

Updates the withdrawal fee.

```clarity
(update-withdrawal-fee (new-fee uint))
```

Constraints: Must not exceed maximum allowed fee (10 STX)

#### update-daily-limit

Updates the daily withdrawal limit.

```clarity
(update-daily-limit (new-limit uint))
```

Constraints: Must be between minimum (1 STX) and maximum (10,000 STX)

#### admin-unlock-account

Force unlocks a user account.

```clarity
(admin-unlock-account (user principal))
```

#### update-unlock-attempt-limit

Updates maximum failed unlock attempts.

```clarity
(update-unlock-attempt-limit (new-limit uint))
```

Constraints: Must be between 1-10 attempts

#### emergency-withdraw

Withdraws contract funds to deployer address.

```clarity
(emergency-withdraw (amount uint))
```

#### set-account-suspension

Suspends or unsuspends a user account.

```clarity
(set-account-suspension (user principal) (suspended bool))
```

#### set-minimum-balance

Sets the minimum balance requirement.

```clarity
(set-minimum-balance (new-minimum uint))
```

Constraints: Must not exceed 100 STX

#### set-emergency-pause

Enables or disables emergency pause mode.

```clarity
(set-emergency-pause (paused bool))
```

## Error Codes

- `u100`: Unauthorized access
- `u101`: Insufficient funds
- `u102`: Invalid transaction amount
- `u103`: Daily withdrawal limit exceeded
- `u104`: Banking system offline
- `u106`: Customer account does not exist
- `u107`: Customer account already exists
- `u108`: Self-transfer not allowed
- `u109`: Transaction fee too high
- `u110`: Limit below minimum threshold
- `u111`: Limit exceeds maximum threshold
- `u112`: Customer account is locked
- `u113`: Invalid security code
- `u114`: Maximum unlock attempts reached
- `u116`: Security attempt limit out of bounds
- `u118`: Account freeze active
- `u119`: Maintenance mode active
- `u120`: Invalid security level

## Data Structures

### Account Balance Ledger

Stores user account balances indexed by principal.

### Daily Withdrawal Tracking

Tracks withdrawal amounts by user and day to enforce daily limits.

### User Security Settings

Stores comprehensive security configuration including:
- Account lock status
- Failed unlock attempts
- Security hash
- Security tier
- Last login block
- Account creation block

### User Activity Metrics

Tracks user activity and account information:
- Account tier
- Total deposits, withdrawals, sent, received amounts
- Creation and last active blocks
- KYC verification status
- Suspension status

### Global Transaction History

Complete audit trail with transaction metadata:
- Transaction ID
- User principal
- Operation type
- Amount and fees
- Timestamp and block number
- Recipient (for transfers)
- Transaction status

## Security Considerations

1. **Password Security**: Store password hashes, never plain text passwords
2. **Daily Limits**: Withdrawal limits reset daily based on blockchain height
3. **Account Locking**: Automatic lockout after maximum failed attempts
4. **Administrative Oversight**: Contract deployer has emergency controls
5. **Transaction Validation**: Multiple checks on amounts, balances, and account status

## Usage Example

```clarity
;; Create an account
(contract-call? .banking-platform create-new-account)

;; Deposit 10 STX
(contract-call? .banking-platform deposit-funds u10000000)

;; Enable security with level 3
(contract-call? .banking-platform enable-account-security 0x1234...abcd u3)

;; Transfer 5 STX to another user
(contract-call? .banking-platform transfer-funds 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM u5000000)

;; Withdraw 3 STX
(contract-call? .banking-platform withdraw-funds u3000000)
```