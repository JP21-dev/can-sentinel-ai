# UDS Services and Network DTC Reference

Unified Diagnostic Services (UDS, ISO 14229-1) runs over CAN using ISO-TP (ISO 15765-2). Common
11-bit addressing: functional request **0x7DF**, physical requests **0x7E0-0x7E7**, responses
**0x7E8-0x7EF** (request ID + 8). A positive response uses SID + 0x40. A negative response is
`7F <requested SID> <NRC>`.

## Common UDS services

### 0x10 DiagnosticSessionControl

- Request `10 <session>`; positive response `50 <session> <P2 timing>`.
- Sessions: 0x01 default, 0x02 programming, 0x03 extended diagnostic.
- Security relevance: switching to programming (0x02) or extended (0x03) session is a prerequisite for
  reflashing and writes. Session changes while the vehicle is moving, or from an unknown tester,
  are suspicious.

### 0x22 ReadDataByIdentifier

- Request `22 <DID high> <DID low>`; positive response `62 <DID> <data>`.
- Example DIDs (ISO 14229-1 Annex C): 0xF190 VIN, 0xF18C ECU serial number, 0xF187 spare part number.
- Usually read-only and benign, but rapid sweeps across many DIDs indicate reconnaissance.

### 0x27 SecurityAccess

- Seed/key challenge: odd sub-function requests a seed (`27 01`), the next even sub-function sends the
  key (`27 02`). Positive response `67 <sub-function> [seed]`.
- Relevant NRCs: 0x33 securityAccessDenied, 0x35 invalidKey, 0x36 exceededNumberOfAttempts,
  0x37 requiredTimeDelayNotExpired.
- Security relevance: repeated seed requests or many 0x35/0x36 responses indicate key brute-forcing.

### 0x2E WriteDataByIdentifier

- Request `2E <DID> <data>`; positive response `6E <DID>`.
- Normally requires an extended session and unlocked SecurityAccess. Unexpected writes (VIN,
  configuration, calibration DIDs) indicate tampering.

### Related services and frequent NRCs

- 0x19 ReadDTCInformation, 0x14 ClearDiagnosticInformation, 0x11 ECUReset, 0x3E TesterPresent.
- NRCs: 0x11 serviceNotSupported, 0x12 subFunctionNotSupported,
  0x13 incorrectMessageLengthOrInvalidFormat, 0x22 conditionsNotCorrect, 0x31 requestOutOfRange,
  0x78 requestCorrectlyReceived-ResponsePending, 0x7F serviceNotSupportedInActiveSession.

## DTC format and status byte

- DTCs are 3 bytes in UDS. The first 2 bits of the high byte give the system letter:
  00 = P (powertrain), 01 = C (chassis), 10 = B (body), 11 = U (network). U0100 is encoded 0xC100.
- Status byte bits: 0 testFailed, 1 testFailedThisOperationCycle, 2 pendingDTC, 3 confirmedDTC,
  4 testNotCompletedSinceLastClear, 5 testFailedSinceLastClear,
  6 testNotCompletedThisOperationCycle, 7 warningIndicatorRequested.

## Network U-codes (SAE J2012)

- **U0001 - High Speed CAN Communication Bus.** Bus-level communication fault. Typical causes:
  CAN_H/CAN_L short, short to ground or battery, termination failure, bus-off of the reporting
  node. Expect error frames and many ECUs affected.
- **U0100 - Lost Communication With ECM/PCM "A".** Receivers stopped seeing engine controller
  messages (here 0x100 EngineData). Causes: ECM power/ground, fuse, ECM stub wiring, ECM bus-off; also
  set indirectly by a DoS flood that starves ECM frames.
- **U0121 - Lost Communication With Anti-Lock Brake System (ABS) Control Module.** Receivers stopped
  seeing ABS messages (here 0x200 WheelSpeeds). Causes as above for the ABS module.
- Related codes: U0073 Control Module Communication Bus "A" Off (the reporting ECU went bus-off),
  U0131 Lost Communication With Power Steering Control Module (here 0x300),
  U0140 Lost Communication With Body Control Module (here 0x400 BCM heartbeat).
- Lost-communication codes are set by **receivers** after a timeout (typically several missed periods).
  They describe a symptom, not a cause: the same U0100 can come from a broken wire or from a DoS
  flood. Combine with bus evidence (error frames vs. new flood identifiers) to decide.
- Exact DTC descriptions and setting conditions are manufacturer-specific. Treat these as
  generic SAE definitions.

## Diagnostic workflow hints

1. Read DTCs (0x19) from all reachable ECUs. One U01xx from many ECUs points to the named module.
   U0001/U0073 from many ECUs points to the bus itself.
2. Measure CAN_H-CAN_L resistance with power off (expect ~60 ohm) and voltages with power on
   (~2.5 V recessive on both lines).
3. Check power, ground and fuses of the silent module before suspecting software.
4. If wiring is fine but U-codes coincide with high bus load or unknown identifiers, treat the event
   as a possible network attack and preserve a CAN capture.

## Sources

- ISO 14229-1:2020, Road vehicles - Unified diagnostic services (UDS) - Application layer.
- ISO 15765-2:2016, Diagnostic communication over CAN (ISO-TP).
- SAE J2012 / J2012-DA, Diagnostic Trouble Code Definitions; ISO 15031-6.
