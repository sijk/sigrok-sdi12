#!/usr/bin/env python3
'''
Regression tests for the SDI-12 protocol decoder.

Run with:

    python3 test_sdi12.py

The test uses the VCD captures in this directory and a sigrok CLI
binary. Set SIGROK_CLI if the binary is not in PATH.
'''

import os
import shutil
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent

def find_cli():
    cli = os.environ.get('SIGROK_CLI')
    if cli:
        return cli
    return shutil.which('sigrok-cli')

CLI = find_cli()

@unittest.skipUnless(CLI, 'sigrok CLI not found')
class Sdi12DecoderTest(unittest.TestCase):
    def decode(self, vcd, timeout=20):
        cmd = [
            CLI,
            '-i', str(HERE / vcd),
            '-I', 'vcd',
            '-P', 'uart:baudrate=1200:data_bits=7:parity=even:'
                  'stop_bits=1,sdi12',
            '-A', 'sdi12',
        ]
        result = subprocess.run(cmd, capture_output=True, text=True,
            timeout=timeout)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout + result.stderr

    def test_basic_capture(self):
        out = self.decode('sdi12_basic.vcd')
        for text in (
                'CRC OK (OqZ)',
                'Value 1: +3.14',
                'Identification: 14SDI-12',
                'Parameter: PR',
                'Units: mm',
                'Service request',
                'End of text (ETX)'):
            self.assertIn(text, out)
        self.assertNotIn('CRC error', out)

    def test_command_variants(self):
        out = self.decode('sdi12_commands.vcd')
        for text in (
                'Address query (?!)',
                'CRC OK (BsI)',
                'CRC OK (D_n)',
                'CRC OK (E`H)',
                'CRC error: got AAA, expected OB^',
                'Measurement count: 12',
                'Value 1: +10.0',
                'Continuous measurement RC1'):
            self.assertIn(text, out)

    def test_error_paths(self):
        # The malformed numeric line used to trigger exponential regex
        # backtracking. A short timeout turns that regression into a test
        # failure instead of a hang.
        out = self.decode('sdi12_errors.vcd', timeout=10)
        for text in (
                'Unexpected responder: 1 (last command addressed 0)',
                'Invalid measurement parameter',
                'Unexpected empty response',
                'Acknowledge (a<CR><LF>)',
                'Frame exceeds 256 characters'):
            self.assertIn(text, out)
        self.assertNotIn('Unexpected responder: 5', out)

if __name__ == '__main__':
    unittest.main()
