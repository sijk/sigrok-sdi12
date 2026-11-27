# SDI-12 protocol decoder

Sigrok protocol decoder for **SDI-12**, the Serial-Digital Interface used by
microprocessor-based environmental sensors.

The decoder stacks on top of the `uart` decoder. Configure UART for the
SDI-12 byte format:

- 1200 baud
- 7 data bits
- even parity
- 1 stop bit
- LSB first

Typically the single bidirectional SDI-12 data line is connected to UART RX.

## Features

- Detects BREAK conditions, frame timeouts, inter-character gaps, and
  invalid UART frames.
- Assembles commands terminated by `!` and responses terminated by
  `<CR><LF>`.
- Parses the basic command set:
  - `a!`, `?!`, `aI!`, `aAb!`
  - `aM!`, `aM1!` … `aM9!`, `aMC!`, `aMC1!` … `aMC9!`
  - `aC!`, `aC1!` … `aC9!`, `aCC!`, `aCC1!` … `aCC9!`
  - `aV!`
  - `aD0!` … `aD999!`, `aDB0!` … `aDB999!`
  - `aR0!` … `aR9!`, `aRC0!` … `aRC9!`
  - `aHA!`, `aHB!`
  - Identify measurement and identify measurement parameter commands
  - Manufacturer-specific `aX…!` extended commands
- Parses measurement responses (`attn`, `attnn`, `attnnn`), identification
  fields, measurement values, identify-parameter CSV metadata, service
  requests, and multi-line extended text with STX/ETX.
- Validates the SDI-12 CRC-16 when a CRC was requested.
- Reports responses from the wrong sensor address and caps oversized frames.

## Limitations

High-volume binary responses (`aHB!` / `aDBn!`) use 8 data bits and no parity.
A stacked decoder cannot reconfigure UART mid-capture, so binary payloads are
annotated but not fully decoded. Capture those responses with UART configured
for 8N1 if binary parsing is required.

## Usage

Stack UART and SDI-12 in the same comma-separated `-P` argument:

```bash
sigrok-cli -i capture.vcd -I vcd \
  -P uart:baudrate=1200:data_bits=7:parity=even:stop_bits=1,sdi12
```

In a GUI, add the UART decoder with the settings above, assign its RX channel,
then stack the `sdi12` decoder on top of it.

## Tests

Test captures and a regression test runner are in `tests/`:

```bash
python3 tests/test_sdi12.py
```

Set `SIGROK_CLI` if the CLI is not in `PATH`.
