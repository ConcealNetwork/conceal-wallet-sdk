# Spec Delta

## Purpose

Defines how a deposit's lock height and term select its interest frame, so interest quoted, cached and redeemed by the SDK matches conceal-core consensus across the V9 upgrade and the end of interest.

## ADDED Requirements

### Requirement: Term is clamped before frame selection
The system MUST treat any term above 1296000 blocks as 1296000 before selecting an interest frame.

#### Scenario: Over-long term prices as the maximum term
- **WHEN** interest is computed for a term of 1314000 blocks
- **THEN** the result MUST equal the result for a term of 1296000 blocks at the same amount and lock height

### Requirement: No interest at or after the end height
The system MUST return 0 interest for any deposit whose lock height is at or above 7883456, for every term.

#### Scenario: Monthly deposit at the end height
- **WHEN** interest is computed for 20001 CCX, 12 months, lock height 7883456
- **THEN** the result MUST be 0

#### Scenario: Last block before the end height
- **WHEN** interest is computed for 20001 CCX, 12 months, lock height 7883455
- **THEN** the result MUST be 1200060000

#### Scenario: Weekly and investment terms at the end height
- **WHEN** interest is computed for a 5040-block or 64800-block term at lock height 7883456
- **THEN** the result MUST be 0

### Requirement: v4 integer interest from V9
For a lock height at or above 2250000 and below 7883456, and a term equal to M * 21900 blocks with M from 1 to 12, the system MUST return `floor(P * M * (i + M - 1) / 12000)`, where P is the principal in atomic units and i is 29 below 10000 CCX, 39 from 10000 CCX below 20000 CCX, and 49 from 20000 CCX. The result MUST be exact for every principal up to the money supply.

#### Scenario: V9 boundary is inclusive
- **WHEN** interest is computed for 20001 CCX and 12 months at lock height 2250000
- **THEN** the result MUST be 1200060000

#### Scenario: Last block before V9 keeps v3
- **WHEN** interest is computed for 20001 CCX and 12 months at lock height 2249999
- **THEN** the result MUST be 1200059904

#### Scenario: Tier edges
- **WHEN** interest is computed at a V9 lock height for 1 CCX and 1 month, 9999.999999 CCX and 12 months, 10000 CCX and 12 months, 19999.999999 CCX and 12 months, and 20000 CCX and 12 months
- **THEN** the results MUST be 2416, 399999999, 500000000, 999999999 and 1200000000

#### Scenario: Money supply
- **WHEN** interest is computed at a V9 lock height for 200000000 CCX and 12 months
- **THEN** the result MUST be 12000000000000

### Requirement: Other terms keep the pre-V9 frames
For a lock height below 7883456, any term that is not exactly 1 to 12 months, and any lock height below 2250000, the system MUST return the same result as before this change.

#### Scenario: Non-monthly terms at a V9 lock height
- **WHEN** interest is computed at lock height 2250000 for a 13-month, 5040-block or 64800-block term
- **THEN** the result MUST equal the pre-V9 result for that amount and term

#### Scenario: Historical lock heights unchanged
- **WHEN** interest is computed for any legal term at a lock height below 2250000
- **THEN** the result MUST equal the pre-change result

### Requirement: Withdrawal interest uses the creation frame
Interest stored for a scanned deposit and interest recomputed when building its withdrawal MUST both be computed from the deposit's creation block height.

#### Scenario: Deposit created at V9
- **WHEN** a deposit of 20001 CCX for 12 months was created at height 2250000
- **THEN** its stored and recomputed interest MUST both be 1200060000

#### Scenario: Deposit created before V9
- **WHEN** the same deposit was created at height 2249999
- **THEN** its stored and recomputed interest MUST both be 1200059904
