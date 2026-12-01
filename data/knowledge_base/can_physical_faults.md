# CAN Physical-Layer Faults (High-Speed CAN, ISO 11898-2)

Reference for distinguishing electrical/physical bus faults from cyberattacks. Values apply to
high-speed CAN (ISO 11898-2, up to 1 Mbit/s classic CAN). In this project's synthetic network,
ECM=0x100, ABS=0x200, EPS=0x300 and BCM=0x400 (heartbeat every 100 ms).

## Bus termination resistance

- A high-speed CAN bus is a twisted pair (CAN_H, CAN_L) terminated at **each physical end** by a
  **120 ohm** resistor matching the cable's characteristic impedance (nominally 120 ohm).
- Two 120 ohm terminators in parallel measure **about 60 ohm** between CAN_H and CAN_L with the vehicle
  powered **off** (measure at the OBD-II connector, pins 6 = CAN_H and 14 = CAN_L).
- Diagnostic interpretation of the off-power CAN_H-to-CAN_L resistance:
  - ~60 ohm: termination correct.
  - ~120 ohm: one terminator missing or an open wire between the meter and one end
    (one end of the bus is unterminated, causing reflections).
  - ~40 ohm: a third 120 ohm terminator is present (e.g. aftermarket device or wrong ECU variant).
  - ~0 ohm: CAN_H shorted to CAN_L.
  - Open circuit (very high): both terminators missing or the harness is open at the meter.
- Symptoms of bad termination: signal reflections and ringing, intermittent bit/stuff/form errors that
  grow with bus length, bit rate and temperature; error frames appear **without** any change in
  message IDs or payload semantics.

## Electrical levels

- Recessive (logical 1): CAN_H and CAN_L both near 2.5 V, differential voltage ~0 V
  (receivers detect recessive below 0.5 V differential).
- Dominant (logical 0): CAN_H ~3.5 V, CAN_L ~1.5 V, differential ~2 V
  (receivers detect dominant above 0.9 V differential).
- Arbitration is bitwise: a dominant bit overwrites a recessive bit, so the **lowest identifier wins**.

## Shorted CAN_H / CAN_L symptoms

- **CAN_H shorted to CAN_L:** the differential voltage cannot reach the dominant level. Every
  transmitter sees bit errors and no acknowledgement; error frames flood the bus, transmit error counters
  climb, nodes go error-passive and then bus-off. Practically **all** periodic messages disappear
  at once, and every ECU logs network DTCs (U0001, U0100, U0121 ...).
- **CAN_H to ground or CAN_L to battery:** dominant bits are suppressed; communication generally
  collapses like the CAN_H-CAN_L short.
- **CAN_H to battery or CAN_L to ground:** levels are pulled out of the common-mode range; behaviour
  depends on the transceiver, typically heavy error frames and loss of communication.
- High-speed CAN (ISO 11898-2) has **no single-wire fallback**, unlike fault-tolerant low-speed CAN
  (ISO 11898-3), so most single-wire shorts disable the whole segment.
- Key discriminator vs. an attack: shorts affect **all nodes simultaneously**, produce error frames,
  and do **not** introduce new arbitration IDs or physically impossible signal values.

## Error confinement and bus-off

Defined by the CAN protocol (Bosch CAN 2.0, ISO 11898-1). Every node keeps a Transmit Error Counter
(TEC) and Receive Error Counter (REC).

- Error types: bit error, stuff error (6 consecutive equal bits), CRC error, form error, ACK error.
- A transmit error usually adds **8** to TEC; a successful transmission subtracts 1. Receive errors
  usually add 1 to REC (8 in some cases).
- **Error active:** TEC <= 127 and REC <= 127. The node signals errors with an active error flag
  (6 dominant bits), which destroys the current frame for everyone.
- **Error passive:** TEC > 127 or REC > 127. The node sends only passive (recessive) error flags.
- **Bus-off:** TEC > 255. The node stops transmitting entirely. It may rejoin only after detecting
  128 occurrences of 11 consecutive recessive bits (and, in most stacks, a software restart).
- A node transmitting alone (no receivers to ACK) gets ACK errors but, by rule, does not go bus-off
  from ACK errors while error-passive.
- Linux SocketCAN reports these as error frames (CAN_ERR_FLAG) with classes such as
  CAN_ERR_PROT (protocol violation, data[2] = bit/form/stuff type), CAN_ERR_ACK, CAN_ERR_CRTL
  (controller warnings: data[1] RX/TX warning or passive), CAN_ERR_BUSOFF and CAN_ERR_BUSERROR;
  data[6]/data[7] carry TEC/REC.
- Physical-fault signature: **error frames precede or coincide with** the disappearance of one or
  more ECUs, error counters ramp up, and the affected node's frames stop (bus-off) rather than change.

## Missing ECU heartbeats

A periodic message (heartbeat, alive counter, status frame) missing for several periods means the
transmitting ECU is not getting its frames onto the bus. Typical causes:

- ECU unpowered: blown fuse, failed power relay, open ground, low battery voltage during cranking.
- ECU in bus-off after repeated transmit errors (see above) - usually accompanied by error frames.
- Open stub wire to that single ECU: only that node disappears, other traffic stays normal and the
  rest of the bus shows few or no error frames.
- ECU reset / watchdog / software crash: the message resumes after a gap with the alive counter
  restarted (often from 0) or jumped forward.
- Gateway routing failure (multi-bus vehicles).

Interpretation hints:

- Single ECU missing, **no** error frames, other IDs unaffected: power/ground/stub or ECU fault.
- Single ECU missing **with** error frames: transceiver or wiring fault at that node, or bus-off.
- All ECUs missing with error-frame storm: bus-level short or termination failure.
- A heartbeat that resumes after a gap with a **counter jump** is consistent with frames being lost,
  not with injection. Injection shows **duplicated or interleaved** counter values instead.
- Caution: a deliberate **bus-off attack** (Cho & Shin, 2016) forces a victim ECU into bus-off by
  colliding with its frames. Signature: error frames aligned exactly with the victim's transmission
  times, only that ECU affected, often followed by a masquerading sender using the victim's ID.

## Sources

- ISO 11898-1:2015 (CAN data link layer) and ISO 11898-2:2016 (high-speed physical layer).
- Robert Bosch GmbH, "CAN Specification Version 2.0", 1991 (error confinement rules).
- Texas Instruments, "Introduction to the Controller Area Network (CAN)", SLOA101; and
  "Controller Area Network Physical Layer Requirements", SLLA270.
- Linux kernel, include/uapi/linux/can/error.h (SocketCAN error frame classes).
- K.-T. Cho and K. G. Shin, "Error Handling of In-vehicle Networks Makes Them Vulnerable",
  ACM CCS 2016 (bus-off attack).
