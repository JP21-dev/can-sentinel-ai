# CAN Bus Attack Signatures

Reference for recognising message-injection attacks on classic CAN and separating them from
physical faults. CAN has no sender authentication, so any node can transmit any identifier; attacks
show up as anomalies in **timing, identifiers and payload semantics** rather than in electrical errors.

## DoS flooding with identifier 0x000

- Mechanism: CAN arbitration is bitwise and the lowest identifier wins. Identifier **0x000** is
  all-dominant and wins arbitration against every other frame. Flooding it back-to-back starves
  legitimate traffic.
- Signatures:
  - New identifier 0x000 that is not in the DBC/baseline, at a very high rate (e.g. one frame every
    0.3-1 ms; the public HCRL Car-Hacking dataset injects 0x000 every 0.3 ms).
  - Bus load jumps to near saturation; total frames/s many times the baseline.
  - Legitimate periodic messages are delayed or missing because they **lose arbitration**,
    so their inter-arrival jitter rises.
  - Payload is usually constant (often all zeros).
  - **No error frames** are required: losing arbitration is not a CAN error. This is the key
    discriminator from an electrical fault, which produces error frames.
- Impact: ECUs time out on each other's messages, may set lost-communication DTCs (U01xx) even though
  wiring is fine.

## Fuzzing (random identifiers and payloads)

- Mechanism: an attacker or test tool sends random identifiers with random DLC and payload to
  discover hidden functions or crash ECUs.
- Signatures:
  - Many **distinct identifiers never seen in the baseline/DBC**, roughly uniformly distributed over a
    range (e.g. 0x500-0x7FF), each seen only once or a few times.
  - Random DLC values (0-8) and high-entropy payloads.
  - Elevated bus load, but usually less than a 0x000 flood.
  - Possible side effects: unexpected ECU behaviour, UDS negative responses, diagnostic sessions.
- Benign look-alike: a workshop diagnostic tool uses a small fixed set of IDs (0x7DF functional,
  0x7E0-0x7E7 requests, 0x7E8-0x7EF responses) with well-formed ISO-TP / UDS payloads, not random IDs.

## Spoofing and replay (injection of a legitimate identifier)

- Mechanism: the attacker sends frames with an identifier normally owned by another ECU (for example
  wheel speed 0x200) carrying forged values, while the genuine ECU **keeps transmitting**.
- Signatures:
  - **Frequency of that ID increases** (genuine + injected frames). An attacker trying to dominate
    the receiver sends faster than the genuine period, e.g. 5 ms vs 20 ms, giving 2x-5x the baseline rate.
  - **Inter-arrival jitter / bimodal timing**: the regular period is interleaved with a second,
    unrelated cadence. Time-interval IDSs (Song, Kim & Kim, 2016) detect exactly this.
  - **Physically impossible deltas**: values alternate between genuine and forged levels, e.g. wheel
    speed toggling between 30 mph and 180 mph within 5 ms. A real vehicle cannot change speed that fast.
  - **Conflicting alive counters**: two interleaved counter sequences, duplicated counter values, or a
    counter that goes backwards. A genuine ECU increments by exactly 1 per frame (mod N).
  - **Cross-signal inconsistency**: forged wheel speeds disagree with engine RPM/throttle, with the
    other wheels, or with steering; the DLC is usually correct because the attacker copied the format.
  - No error frames and no new identifiers.
- Replay: previously recorded genuine frames are re-sent. Values are plausible on their own but out of
  context. Alive counters / message counters **regress or repeat**, and authenticated messages
  (AUTOSAR SecOC freshness values) fail verification.
- Masquerade (after silencing the real ECU, e.g. by a bus-off attack): frequency returns to normal but
  the clock-skew fingerprint of the sender changes (Cho & Shin, CIDS 2016); preceded by error frames
  targeted at the victim.

## Attack vs. physical fault: decision hints

| Evidence | Points to attack | Points to physical fault |
|---|---|---|
| New/unknown identifiers | Yes (fuzzing, DoS 0x000) | No |
| Rate of an existing ID above baseline | Yes (spoofing) | No (faults remove frames) |
| Impossible signal jumps, alternating values | Yes (spoofing) | Rare (sensor fault affects one signal smoothly or sticks) |
| Duplicated / interleaved alive counters | Yes (injection) | No |
| Counter jump after a gap | Unlikely | Yes (lost frames) |
| Error frames, rising TEC/REC, bus-off | Only for a bus-off attack (targeted, aligned with victim) | Yes |
| All ECUs silent at once | DoS (with flood ID present) | Short / termination (with error frames) |
| One ECU silent, no error frames, no flood | Unlikely | Power, ground or stub fault |

If the evidence fits neither pattern, or only one weak indicator is present, classify as
inconclusive and recommend collecting more data (longer capture, termination resistance
measurement, error counter readout).

## Sources

- C. Miller and C. Valasek, "Adventures in Automotive Networks and Control Units", 2013, and
  "Remote Exploitation of an Unaltered Passenger Vehicle", 2015.
- Hacking and Countermeasure Research Lab (HCRL), Korea University, "Car-Hacking Dataset" (DoS,
  fuzzy, spoofing attacks), Seo, Song & Kim, "GIDS", PST 2018.
- H. M. Song, H. R. Kim and H. K. Kim, "Intrusion detection system based on the analysis of time
  intervals of CAN messages for in-vehicle network", ICOIN 2016.
- K.-T. Cho and K. G. Shin, "Fingerprinting Electronic Control Units for Vehicle Intrusion Detection",
  USENIX Security 2016.
- AUTOSAR, "Specification of Secure Onboard Communication" (SecOC) and E2E Protocol Specification
  (alive counters, CRC).
