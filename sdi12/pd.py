##
## Copyright (C) 2026 Simon Knopp <simon@skware.nz>
##
## This program is free software; you can redistribute it and/or modify
## it under the terms of the GNU General Public License as published by
## the Free Software Foundation; either version 2 of the License, or
## (at your option) any later version.
##
## This program is distributed in the hope that it will be useful,
## but WITHOUT ANY WARRANTY; without even the implied warranty of
## MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
## GNU General Public License for more details.
##
## You should have received a copy of the GNU General Public License
## along with this program; if not, see <http://www.gnu.org/licenses/>.
##

'''
OUTPUT_PYTHON format:

Packet:
[<ptype>, <rxtx>, <data>]

This is the list of <ptype>s and their respective <data> values:
 - 'FRAME': <data> is a tuple with the complete frame's ASCII text and a
   boolean which is True for an incomplete frame (BREAK or timeout).
   The frame text includes the address character, command terminator '!'
   or response terminator <CR><LF> as far as it was captured.
'''

import re
import sigrokdecode as srd

VALID_ADDRESSES = set('0123456789'
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    'abcdefghijklmnopqrstuvwxyz')

# Base measurement commands. A trailing digit 1..9 selects an additional
# measurement, HA/HB are the Version 1.4 high-volume commands. Order matters
# for the regular expression alternation (longest alternatives first).
MEASUREMENT_RE = re.compile(r'(MC|CC|HA|HB|M|C|V)([1-9]?)')
DATA_RE = re.compile(r'(D|DB)([0-9]{1,3})')
CONTINUOUS_RE = re.compile(r'(R|RC)([0-9])')
IDENTIFY_PARAM_RE = re.compile(r'I(.+)_([0-9]{3})')
VALUE_RE = re.compile(r'[+-]?[0-9]+(?:\.[0-9]+)?')

# A normal SDI-12 line is at most about 75 characters. Leave plenty of
# room for extended commands, but stop unbounded growth on malformed input.
MAX_FRAME_CHARS = 256

class Ann:
    BREAK, COMMAND, ADDRESS, COMMAND_NAME, COMMAND_ARG, \
    MEASUREMENT, RESPONDER, RESPONSE, IDENTIFICATION, ID_VERSION, \
    ID_VENDOR, ID_MODEL, ID_FIRMWARE, ID_SERIAL, MEASUREMENT_TIME, \
    MEASUREMENT_COUNT, DATA_VALUE, DATA_TEXT, CRC, SERVICE_REQUEST, \
    WARNING, ERROR = range(22)

def sdi12_crc16(text):
    '''Compute the SDI-12 CRC-16, starting with an all-zero accumulator.'''
    crc = 0
    for char in text:
        crc ^= ord(char)
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc

def sdi12_crc_ascii(crc):
    '''Encode a CRC-16 value as the three SDI-12 ASCII CRC characters.'''
    return ''.join((
        chr(0x40 | ((crc >> 12) & 0x3F)),
        chr(0x40 | ((crc >> 6) & 0x3F)),
        chr(0x40 | (crc & 0x3F)),
    ))

def measurement_count_digits(base):
    '''Return the number of digits in the count field for a command.'''
    if base in ('HA', 'HB'):
        return 3
    if base in ('C', 'CC') or re.fullmatch(r'C[1-9]', base) or \
            re.fullmatch(r'CC[1-9]', base):
        return 2
    return 1

def measurement_crc_data(base):
    '''Whether subsequent data responses carry a CRC.'''
    return base.startswith(('MC', 'CC')) or base in ('HA', 'HB')

def identify_param_crc(base):
    '''Whether an identify measurement parameter response carries a CRC.'''
    return base.startswith(('MC', 'CC', 'RC')) or base in ('HA', 'HB')

class Decoder(srd.Decoder):
    api_version = 3
    id = 'sdi12'
    name = 'SDI-12'
    longname = 'Serial-Digital Interface 1200'
    desc = 'SDI-12 sensor bus (1200 baud, 7E1, ASCII commands/responses).'
    license = 'gplv2+'
    inputs = ['uart']
    outputs = ['sdi12']
    tags = ['Embedded/industrial', 'Sensor']
    options = (
        {'id': 'break_min', 'desc': 'Minimum BREAK length (ms)',
            'default': 12},
        {'id': 'frame_gap', 'desc': 'Frame timeout (ms)', 'default': 100},
        {'id': 'char_gap', 'desc': 'Maximum inter-character gap (us)',
            'default': 1660},
        {'id': 'check_crc', 'desc': 'Validate CRC', 'default': 'yes',
            'values': ('yes', 'no')},
    )
    annotations = (
        ('break', 'BREAK'),
        ('command', 'Command'),
        ('address', 'Command address'),
        ('command-name', 'Command name'),
        ('command-argument', 'Command argument'),
        ('measurement', 'Measurement command/response'),
        ('responder', 'Responding address'),
        ('response', 'Response'),
        ('identification', 'Identification'),
        ('id-version', 'SDI-12 version'),
        ('id-vendor', 'Vendor'),
        ('id-model', 'Model'),
        ('id-firmware', 'Firmware'),
        ('id-serial', 'Serial/metadata'),
        ('measurement-time', 'Wait time'),
        ('measurement-count', 'Measurement count'),
        ('data-value', 'Data value'),
        ('data-text', 'Data text'),
        ('crc', 'CRC'),
        ('service-request', 'Service request'),
        ('warning', 'Warning'),
        ('error', 'Error'),
    )
    annotation_rows = (
        ('bus', 'Bus', (Ann.BREAK, Ann.WARNING, Ann.ERROR)),
        ('commands', 'Commands', (Ann.COMMAND, Ann.ADDRESS,
            Ann.COMMAND_NAME, Ann.COMMAND_ARG)),
        ('responses', 'Responses', (Ann.RESPONSE, Ann.RESPONDER,
            Ann.MEASUREMENT, Ann.MEASUREMENT_TIME, Ann.MEASUREMENT_COUNT,
            Ann.SERVICE_REQUEST)),
        ('ident', 'Identification', (Ann.IDENTIFICATION,
            Ann.ID_VERSION, Ann.ID_VENDOR, Ann.ID_MODEL, Ann.ID_FIRMWARE,
            Ann.ID_SERIAL)),
        ('data', 'Data', (Ann.DATA_VALUE, Ann.DATA_TEXT, Ann.CRC)),
    )

    def __init__(self):
        self.reset()

    def reset(self):
        self.samplerate = None
        self.frame = []
        self.last_char_es = None
        self.cmd_by_addr = {}
        self.last_cmd = None
        self.crc_by_addr = {}
        self.ext_text_active = False
        self.drop_frame = False

    def start(self):
        self.out_ann = self.register(srd.OUTPUT_ANN)
        self.out_python = self.register(srd.OUTPUT_PYTHON)

    def metadata(self, key, value):
        if key == srd.SRD_CONF_SAMPLERATE:
            self.samplerate = value

    def have_samplerate(self):
        return bool(self.samplerate)

    def samples_to_ms(self, samples):
        return samples * 1000.0 / self.samplerate

    def samples_to_us(self, samples):
        return samples * 1000000.0 / self.samplerate

    def ms_to_samples(self, milliseconds):
        return int(milliseconds * self.samplerate / 1000.0)

    def put_ann(self, ss, es, ann, texts):
        self.put(ss, es, self.out_ann, [ann, texts])

    def put_chars(self, chars, start, end, ann, texts):
        '''Annotate a range of captured characters, end is exclusive.'''
        if not chars or start >= len(chars):
            return
        end = min(end, len(chars))
        if end <= start:
            return
        ss, es = chars[start][0], chars[end - 1][1]
        self.put_ann(ss, es, ann, texts)

    def frame_text(self, chars):
        return ''.join(chr(char[2]) for char in chars)

    def decode(self, ss, es, data):
        ptype, rxtx, pdata = data

        if ptype == 'BREAK':
            if self.drop_frame:
                self.drop_frame = False
            self.handle_break(ss, es)
            return
        if self.drop_frame:
            return
        if ptype != 'FRAME':
            return

        value, valid = pdata

        # The UART decoder reports the BREAK condition as an invalid zero
        # byte frame just before the BREAK packet. SDI-12 has no NUL
        # characters, so ignore such a frame while no frame is pending.
        if not valid and value == 0 and not self.frame:
            return

        # Stop unbounded growth on malformed or wrongly configured input.
        # Wait for the next BREAK so that the decoder can resynchronize.
        if len(self.frame) >= MAX_FRAME_CHARS:
            self.put_ann(self.frame[0][0], self.frame[-1][1], Ann.ERROR,
                ['Frame exceeds {} characters; waiting for BREAK'.format(
                     MAX_FRAME_CHARS), 'Oversized frame', 'Frame too long'])
            self.frame = []
            self.ext_text_active = False
            self.drop_frame = True
            return

        # Close a frame when the data line stayed idle for too long. The
        # normal frame terminators ('!' and <CR><LF>) are handled below.
        if self.frame and self.last_char_es is not None and \
                self.have_samplerate():
            gap = ss - self.last_char_es
            if gap > self.ms_to_samples(self.options['frame_gap']):
                self.flush_frame(incomplete=True)
            elif gap > 0 and \
                    self.samples_to_us(gap) > self.options['char_gap']:
                self.put_ann(self.last_char_es, ss, Ann.WARNING,
                    ['Inter-character gap exceeds {:d} us'.format(
                         self.options['char_gap']),
                     'Inter-character gap', 'Gap'])

        # An ETX can follow the final <CR><LF> of a multi-line extended
        # command response and is not preceded by an address character.
        if value == 3 and not self.frame and self.ext_text_active:
            self.put_ann(ss, es, Ann.DATA_TEXT,
                ['End of text (ETX)', 'ETX'])
            self.ext_text_active = False
            self.last_char_es = es
            return

        self.frame.append((ss, es, value, valid, rxtx))
        self.last_char_es = es

        if not valid:
            self.put_ann(ss, es, Ann.ERROR,
                ['Invalid UART frame (framing or parity error)',
                 'Invalid UART frame', 'UART error', 'Error'])

        if valid and value == ord('!'):
            self.flush_frame()
        elif value == 0x0A and len(self.frame) >= 2 and \
                self.frame[-2][2] == 0x0D:
            self.flush_frame()

    def handle_break(self, ss, es):
        self.flush_frame(incomplete=bool(self.frame))

        texts = ['BREAK']
        if self.have_samplerate():
            duration_ms = self.samples_to_ms(es - ss)
            texts = ['BREAK ({:.1f} ms)'.format(duration_ms), 'BREAK']
            if duration_ms < self.options['break_min']:
                self.put_ann(ss, es, Ann.WARNING,
                    ['BREAK shorter than {:d} ms'.format(
                         self.options['break_min']),
                     'Short BREAK', 'BREAK'])
        self.put_ann(ss, es, Ann.BREAK, texts)
        self.ext_text_active = False

    def flush_frame(self, incomplete=False):
        chars = self.frame
        self.frame = []
        if not chars:
            return

        ss, es = chars[0][0], chars[-1][1]
        text = self.frame_text(chars)
        self.put(ss, es, self.out_python,
            ['FRAME', chars[0][4], (text, incomplete)])

        if incomplete:
            self.put_ann(ss, es, Ann.WARNING,
                ['Incomplete frame (BREAK/timeout)', 'Incomplete frame',
                 'Incomplete'])

        if text.endswith('!'):
            self.parse_command(chars, text)
        else:
            self.parse_response(chars, text)

    def store_command(self, ctx):
        self.last_cmd = ctx
        addr = ctx.get('address')
        if addr in VALID_ADDRESSES:
            self.cmd_by_addr[addr] = ctx

    def parse_command(self, chars, text):
        addr = text[0]
        rest = text[1:-1]

        self.put_chars(chars, 0, len(chars), Ann.COMMAND,
            [text, 'Command'])
        if addr in VALID_ADDRESSES:
            self.put_chars(chars, 0, 1, Ann.ADDRESS,
                ['Address: {}'.format(addr), 'Addr: {}'.format(addr),
                 '{}'.format(addr)])
        elif addr == '?':
            self.put_chars(chars, 0, 1, Ann.ADDRESS,
                ['Address: wildcard (?)', 'Wildcard (?)', '?'])
        else:
            self.put_chars(chars, 0, 1, Ann.ERROR,
                ['Invalid SDI-12 address', 'Invalid address', 'Error'])

        bad = [idx for idx, char in enumerate(chars)
            if not 0x20 <= char[2] <= 0x7E]
        if bad:
            self.put_chars(chars, bad[0], bad[0] + 1, Ann.ERROR,
                ['Command contains non-printable character',
                 'Non-printable character', 'Error'])

        if addr == '?' and rest == '':
            self.put_chars(chars, 0, len(chars), Ann.COMMAND_NAME,
                ['Address query (?!)', 'Address query', '?!'])
            self.store_command({'address': addr, 'kind': 'address_query'})
            return

        if rest == '':
            self.put_chars(chars, 0, len(chars), Ann.COMMAND_NAME,
                ['Acknowledge active (a!)', 'Acknowledge active', 'a!'])
            self.store_command({'address': addr, 'kind': 'ack'})
            return

        # Send identification, identify measurement, or identify parameter.
        if rest.startswith('I'):
            base = rest[1:]
            if base == '':
                self.put_chars(chars, 1, len(chars), Ann.COMMAND_NAME,
                    ['Send identification (aI!)', 'Send identification',
                     'aI!'])
                self.store_command({'address': addr,
                    'kind': 'send_identification'})
                return

            param_match = IDENTIFY_PARAM_RE.fullmatch(rest)
            if param_match:
                base = param_match.group(1)
                parameter = int(param_match.group(2))
                if MEASUREMENT_RE.fullmatch(base) or \
                        CONTINUOUS_RE.fullmatch(base):
                    self.put_chars(chars, 1, len(chars), Ann.COMMAND_NAME,
                        ['Identify measurement parameter {} (I{}_{:03d}!)'
                         .format(parameter, base, parameter),
                         'Identify parameter',
                         'I{}_{:03d}'.format(base, parameter)])
                    ctx = {
                        'address': addr,
                        'kind': 'identify_param',
                        'base': base,
                        'parameter': parameter,
                        'crc_response': identify_param_crc(base),
                    }
                    self.store_command(ctx)
                    return

            if MEASUREMENT_RE.fullmatch(base):
                count_digits = measurement_count_digits(base)
                self.put_chars(chars, 1, len(chars), Ann.COMMAND_NAME,
                    ['Identify measurement (I{}!)'.format(base),
                     'Identify measurement', 'I{}'.format(base)])
                ctx = {
                    'address': addr,
                    'kind': 'identify_measurement',
                    'base': base,
                    'count_digits': count_digits,
                    'crc_data': measurement_crc_data(base),
                }
                self.store_command(ctx)
                return

        # Change address command.
        change_match = re.fullmatch(r'A([0-9A-Za-z])', rest)
        if change_match:
            new_address = change_match.group(1)
            self.put_chars(chars, 1, len(chars), Ann.COMMAND_NAME,
                ['Change address (A{}!)'.format(new_address),
                 'Change address', 'A'])
            self.put_chars(chars, 2, 3, Ann.COMMAND_ARG,
                ['New address: {}'.format(new_address),
                 'New addr: {}'.format(new_address), new_address])
            self.store_command({
                'address': addr,
                'kind': 'change_address',
                'new_address': new_address,
            })
            return

        # Start measurement, concurrent measurement, verification or high
        # volume measurement commands.
        measurement_match = MEASUREMENT_RE.fullmatch(rest)
        if measurement_match:
            base = measurement_match.group(1)
            index = measurement_match.group(2)
            count_digits = measurement_count_digits(base)
            crc_data = measurement_crc_data(base)
            descriptions = {
                'M': 'Start measurement',
                'MC': 'Start measurement with CRC',
                'C': 'Start concurrent measurement',
                'CC': 'Start concurrent measurement with CRC',
                'V': 'Start verification',
                'HA': 'Start high-volume ASCII measurement',
                'HB': 'Start high-volume binary measurement',
            }
            desc = descriptions[base]
            if index:
                desc += ' {}'.format(index)
            self.put_chars(chars, 1, len(chars), Ann.COMMAND_NAME,
                ['{} ({}{}!)'.format(desc, base, index), desc,
                 '{}{}'.format(base, index)])
            if base == 'HB':
                self.put_ann(chars[0][0], chars[-1][1], Ann.WARNING,
                    ['High-volume binary data responses use 8 data bits, '
                     'no parity; configure UART as 8N1 for those responses',
                     'Binary response needs 8N1 UART', '8N1 data'])
            if addr in VALID_ADDRESSES:
                self.crc_by_addr[addr] = crc_data
            ctx = {
                'address': addr,
                'kind': 'measurement',
                'base': base,
                'count_digits': count_digits,
                'crc_data': crc_data,
            }
            self.store_command(ctx)
            return

        # Send data command (D0..D999), or high-volume binary data command.
        data_match = DATA_RE.fullmatch(rest)
        if data_match:
            base = data_match.group(1)
            number = int(data_match.group(2))
            if base == 'DB':
                description = 'High-volume binary data'
                kind = 'binary_data'
                crc_data = True
            else:
                description = 'Send data'
                kind = 'data'
                crc_data = self.crc_by_addr.get(addr, False)
            self.put_chars(chars, 1, len(chars), Ann.COMMAND_NAME,
                ['{} D{}{}'.format(description, base[1:], number),
                 description, 'D{}'.format(number)])
            self.put_chars(chars, 2, len(chars) - 1, Ann.COMMAND_ARG,
                ['Data request group {}'.format(number),
                 'Group {}'.format(number), '{}'.format(number)])
            ctx = {
                'address': addr,
                'kind': kind,
                'data_number': number,
                'crc_data': crc_data,
            }
            self.store_command(ctx)
            return

        # Continuous measurement command (R0..R9, RC0..RC9).
        continuous_match = CONTINUOUS_RE.fullmatch(rest)
        if continuous_match:
            base = continuous_match.group(1)
            number = int(continuous_match.group(2))
            crc_data = base == 'RC'
            self.put_chars(chars, 1, len(chars), Ann.COMMAND_NAME,
                ['Continuous measurement R{}{}'.format(base[1:], number),
                 'Continuous measurement',
                 'R{}{}'.format(base[1:], number)])
            ctx = {
                'address': addr,
                'kind': 'continuous',
                'data_number': number,
                'crc_data': crc_data,
            }
            self.store_command(ctx)
            return

        # Extended commands are manufacturer specific. Arbitrary printable
        # text is accepted; the recommended prefix is an upper case X.
        if rest.startswith('X'):
            self.put_chars(chars, 1, len(chars), Ann.COMMAND_NAME,
                ['Extended command ({})'.format(rest), 'Extended command',
                 'Extended'])
        else:
            self.put_chars(chars, 1, len(chars), Ann.COMMAND_NAME,
                ['Unrecognized command ({})'.format(rest),
                 'Unrecognized command', 'Unknown'])
            self.put_chars(chars, 1, len(chars), Ann.WARNING,
                ['Unrecognized SDI-12 command', 'Unknown command',
                 'Unknown'])
        self.store_command({'address': addr, 'kind': 'extended',
            'command': rest})

    def annotate_etx(self, chars, index):
        self.put_chars(chars, index, index + 1, Ann.DATA_TEXT,
            ['End of text (ETX)', 'ETX'])
        self.ext_text_active = False

    def parse_response(self, chars, text):
        raw = text.rstrip('\r\n')
        has_etx = raw.endswith('\x03')
        if has_etx:
            raw = raw[:-1]

        # A multi-line extended command response continues without an
        # address character. Treat every following line as text until ETX.
        if self.ext_text_active:
            if raw:
                body = raw
                self.put_chars(chars, 0, len(raw), Ann.DATA_TEXT,
                    ['Text: {}'.format(body), body, 'Text'])
            if has_etx:
                self.annotate_etx(chars, len(raw))
            return

        if not raw:
            return

        addr = raw[0]
        if addr not in VALID_ADDRESSES:
            # An unknown line could be the continuation of extended text
            # whose first line was not captured.
            self.put_chars(chars, 0, len(raw), Ann.DATA_TEXT,
                ['Text: {}'.format(raw), raw, 'Text'])
            self.put_chars(chars, 0, len(raw), Ann.WARNING,
                ['Response does not start with an address character',
                 'Missing address', 'Warning'])
            if has_etx:
                self.annotate_etx(chars, len(raw))
            return

        self.put_chars(chars, 0, 1, Ann.RESPONDER,
            ['Responder: {}'.format(addr), 'Addr: {}'.format(addr), addr])
        ctx = self.cmd_by_addr.get(addr)
        last = self.last_cmd
        if last:
            expected = last.get('address')
            if expected in VALID_ADDRESSES:
                is_change = last.get('kind') == 'change_address'
                allowed = {expected}
                if is_change:
                    allowed.add(last.get('new_address'))
                if addr in allowed:
                    if is_change:
                        ctx = last
                else:
                    self.put_chars(chars, 0, 1, Ann.ERROR,
                        ['Unexpected responder: {} (last command '
                         'addressed {})'.format(addr, expected),
                         'Unexpected responder', 'Responder'])
                    ctx = None
        kind = ctx.get('kind') if ctx else None

        crc_expected = False
        if kind in ('data', 'continuous'):
            crc_expected = bool(ctx.get('crc_data'))
        elif kind == 'identify_param':
            crc_expected = bool(ctx.get('crc_response'))

        crc_len = 0
        if crc_expected:
            if len(raw) >= 4:
                crc_len = 3
                body, crc_text = raw[:-3], raw[-3:]
                expected = sdi12_crc_ascii(sdi12_crc16(body))
                crc_start = len(raw) - 3
                if self.options['check_crc'] != 'yes':
                    self.put_chars(chars, crc_start, len(raw), Ann.CRC,
                        ['CRC present (not checked)', 'CRC'])
                elif crc_text == expected:
                    self.put_chars(chars, crc_start, len(raw), Ann.CRC,
                        ['CRC OK ({})'.format(crc_text), 'CRC OK', 'CRC'])
                else:
                    self.put_chars(chars, crc_start, len(raw), Ann.ERROR,
                        ['CRC error: got {}, expected {}'.format(crc_text,
                             expected), 'CRC error', 'CRC'])
            else:
                self.put_chars(chars, 0, len(raw), Ann.ERROR,
                    ['Response too short for CRC', 'CRC missing',
                     'Error'])

        content = raw[1:len(raw) - crc_len] if crc_len else raw[1:]
        content_start = 1

        # Text block started with STX directly after the address.
        if content.startswith('\x02'):
            self.ext_text_active = True
            body = content[1:]
            if body:
                self.put_chars(chars, content_start + 1,
                    content_start + len(content), Ann.DATA_TEXT,
                    ['Text: {}'.format(body), body, 'Text'])
            if has_etx:
                self.annotate_etx(chars, len(raw))
            return

        if not content:
            base = ctx.get('base') if ctx else None
            if kind == 'identify_param':
                self.put_chars(chars, 0, len(raw), Ann.WARNING,
                    ['Invalid measurement parameter',
                     'Invalid parameter', 'Invalid'])
            elif kind == 'measurement' and (
                    base == 'V' or (base and base.startswith('M'))):
                self.put_chars(chars, 0, len(raw), Ann.SERVICE_REQUEST,
                    ['Service request / measurement complete',
                     'Service request', 'SR'])
            elif kind in ('measurement', 'identify_measurement',
                    'send_identification'):
                self.put_chars(chars, 0, len(raw), Ann.WARNING,
                    ['Unexpected empty response',
                     'Unexpected empty response', 'Empty'])
            elif kind in ('data', 'continuous', 'binary_data'):
                self.put_chars(chars, 0, len(raw), Ann.DATA_TEXT,
                    ['No data returned (measurement aborted)',
                     'No data', 'Empty'])
            else:
                self.put_chars(chars, 0, len(raw), Ann.SERVICE_REQUEST,
                    ['Acknowledge (a<CR><LF>)', 'Acknowledge', 'ACK'])
            if has_etx:
                self.annotate_etx(chars, len(raw))
            return

        self.put_chars(chars, content_start, content_start + len(content),
            Ann.RESPONSE, ['Response: {}'.format(content), content,
             'Response'])

        if kind == 'send_identification':
            self.parse_identification(chars, content, content_start)
        elif kind in ('measurement', 'identify_measurement'):
            self.parse_measurement_response(chars, content, content_start,
                ctx)
        elif kind == 'identify_param':
            self.parse_identify_parameter(chars, content, content_start)
        elif kind in ('data', 'continuous'):
            self.parse_data_values(chars, content, content_start)
        elif kind == 'binary_data':
            self.put_chars(chars, content_start,
                content_start + len(content), Ann.DATA_TEXT,
                ['Binary data packet (configure UART for 8N1 to decode)',
                 'Binary data', 'Binary'])
        elif kind == 'extended':
            self.put_chars(chars, content_start,
                content_start + len(content), Ann.DATA_TEXT,
                ['Text: {}'.format(content), content, 'Text'])
        else:
            self.infer_response(chars, content, content_start)

        if has_etx:
            self.annotate_etx(chars, len(raw))

    def parse_identification(self, chars, content, offset):
        self.put_chars(chars, offset, offset + len(content),
            Ann.IDENTIFICATION,
            ['Identification: {}'.format(content), content,
             'Identification'])

        if len(content) < 19:
            self.put_chars(chars, offset, offset + len(content), Ann.ERROR,
                ['Identification response too short',
                 'Short identification', 'Error'])
            return

        version = content[0:2]
        vendor = content[2:10]
        model = content[10:16]
        firmware = content[16:19]
        serial = content[19:]

        version_text = version
        if version.isdigit() and len(version) == 2:
            version_text = '{}.{}'.format(version[0], version[1])
        self.put_chars(chars, offset, offset + 2, Ann.ID_VERSION,
            ['SDI-12 version {}'.format(version_text),
             'Version {}'.format(version_text), version_text])
        self.put_chars(chars, offset + 2, offset + 10, Ann.ID_VENDOR,
            ['Vendor: {}'.format(vendor.strip()),
             'Vendor: {}'.format(vendor.strip()), vendor.strip()])
        self.put_chars(chars, offset + 10, offset + 16, Ann.ID_MODEL,
            ['Model: {}'.format(model.strip()),
             'Model: {}'.format(model.strip()), model.strip()])
        self.put_chars(chars, offset + 16, offset + 19, Ann.ID_FIRMWARE,
            ['Firmware: {}'.format(firmware.strip()),
             'Firmware: {}'.format(firmware.strip()), firmware.strip()])
        if serial:
            self.put_chars(chars, offset + 19, offset + len(content),
                Ann.ID_SERIAL,
                ['Serial/metadata: {}'.format(serial.strip()),
                 'Serial: {}'.format(serial.strip()), serial.strip()])

    def parse_measurement_response(self, chars, content, offset, ctx):
        count_digits = None
        if ctx:
            count_digits = ctx.get('count_digits')
        candidates = [count_digits] if count_digits else [1, 2, 3]

        match = None
        for candidate in candidates:
            match = re.fullmatch(r'([0-9]{3})([0-9]{%d})' % candidate,
                content)
            if match:
                break
        if not match:
            # Without command context, accept the unambiguous total length.
            if re.fullmatch(r'[0-9]{4,6}', content):
                digits = len(content) - 3
                match = re.fullmatch(r'([0-9]{3})([0-9]{%d})' % digits,
                    content)
            else:
                self.infer_response(chars, content, offset)
                return

        time_text = match.group(1)
        count_text = match.group(2)
        wait_seconds = int(time_text)
        count = int(count_text)

        self.put_chars(chars, offset, offset + len(content),
            Ann.MEASUREMENT,
            ['Measurement: wait {} s, {} value(s)'.format(wait_seconds,
                 count), 'Wait {} s, {} values'.format(wait_seconds, count),
             'ATTN'])
        self.put_chars(chars, offset, offset + 3, Ann.MEASUREMENT_TIME,
            ['Wait time: {} s'.format(wait_seconds),
             '{} s'.format(wait_seconds), time_text])
        self.put_chars(chars, offset + 3, offset + len(content),
            Ann.MEASUREMENT_COUNT,
            ['Measurement count: {}'.format(count),
             '{} values'.format(count), count_text])

    def parse_data_values(self, chars, content, offset):
        last_end = 0
        values = list(VALUE_RE.finditer(content))
        if not values:
            self.put_chars(chars, offset, offset + len(content),
                Ann.DATA_TEXT,
                ['Data text: {}'.format(content), content, 'Text'])
            self.put_chars(chars, offset, offset + len(content), Ann.ERROR,
                ['No numeric measurement values found', 'Invalid values',
                 'Error'])
            return

        for value_nr, match in enumerate(values, start=1):
            if match.start() != last_end:
                bad_start = offset + last_end
                bad_end = offset + match.start()
                self.put_chars(chars, bad_start, bad_end, Ann.ERROR,
                    ['Unexpected characters between values',
                     'Unexpected separator', 'Error'])
            raw = match.group(0)
            digits = raw.lstrip('+-').replace('.', '')
            if len(digits) > 7 or len(raw) > 9:
                self.put_chars(chars, offset + match.start(),
                    offset + match.end(), Ann.WARNING,
                    ['Data value exceeds the SDI-12 length limit',
                     'Value too long', 'Long'])
            self.put_chars(chars, offset + match.start(),
                offset + match.end(), Ann.DATA_VALUE,
                ['Value {}: {}'.format(value_nr, raw), raw])
            last_end = match.end()

        if last_end != len(content):
            self.put_chars(chars, offset + last_end,
                offset + len(content), Ann.ERROR,
                ['Trailing characters after measurement values',
                 'Trailing data', 'Error'])

    def parse_identify_parameter(self, chars, content, offset):
        if content.startswith(','):
            content = content[1:]
            offset += 1
        self.put_chars(chars, offset, offset + len(content),
            Ann.DATA_TEXT,
            ['Parameter metadata: {}'.format(content), content,
             'Metadata'])
        if not content.endswith(';'):
            self.put_chars(chars, offset, offset + len(content),
                Ann.WARNING,
                ['Identify parameter response does not end with semicolon',
                 'Missing semicolon', 'Warning'])

        body = content[:-1] if content.endswith(';') else content
        fields = body.split(',')
        if len(fields) < 2:
            self.put_chars(chars, offset, offset + len(content), Ann.ERROR,
                ['Identify parameter response needs at least two fields',
                 'Too few fields', 'Error'])
            return

        self.put_chars(chars, offset, offset + len(fields[0]), Ann.DATA_VALUE,
            ['Parameter: {}'.format(fields[0]),
             'Param: {}'.format(fields[0]), fields[0]])
        field_positions = []
        pos = offset
        for field in fields:
            field_positions.append((pos, pos + len(field)))
            pos += len(field) + 1
        field2_start, field2_end = field_positions[1]
        self.put_chars(chars, field2_start, field2_end, Ann.DATA_TEXT,
            ['Units: {}'.format(fields[1]), 'Units: {}'.format(fields[1]),
             fields[1]])
        for field_nr, (start, end) in enumerate(field_positions[2:],
                start=3):
            self.put_chars(chars, start, end, Ann.DATA_TEXT,
                ['Field {}: {}'.format(field_nr, fields[field_nr - 1]),
                 'Field {}'.format(field_nr), 'Field'])

    def infer_response(self, chars, content, offset):
        if re.fullmatch(r'[0-9]{4,6}', content):
            self.parse_measurement_response(chars, content, offset, None)
            return
        if ',' in content and content.endswith(';'):
            self.parse_identify_parameter(chars, content, offset)
            return
        if content and content[0] in '+-0123456789':
            pos = 0
            while pos < len(content):
                match = VALUE_RE.match(content, pos)
                if not match:
                    break
                pos = match.end()
            if pos == len(content):
                self.parse_data_values(chars, content, offset)
                return
        self.put_chars(chars, offset, offset + len(content),
            Ann.DATA_TEXT,
            ['Response text: {}'.format(content), content, 'Text'])
        self.put_chars(chars, offset, offset + len(content), Ann.WARNING,
            ['Response does not match the last command',
             'Unexpected response', 'Warning'])

