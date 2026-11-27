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
This decoder stacks on top of the 'uart' protocol decoder and decodes
SDI-12 (Serial-Digital Interface), a single-wire, half-duplex ASCII bus
for microprocessor-based environmental sensors.

The lower layer 'uart' decoder must be configured for the SDI-12 byte
frame format: 1200 baud, 7 data bits, even parity, one stop bit, LSB
first. All traffic can be captured from the single bidirectional data
line and fed to the UART decoder's RX channel.

SDI-12 commands are terminated by '!' and responses by <CR><LF>. A
BREAK (continuous spacing for at least 12 ms) wakes the sensors and
starts a command sequence. This decoder checks BREAK and inter-character
timings, parses the command/response syntax, validates the SDI-12 CRC-16
when one was requested, and shows measurement values and metadata.

Example command line usage (note that stacked decoders belong to the
same comma-separated -P argument):

  sigrok-cli -i capture.vcd -I vcd \
    -P uart:baudrate=1200:data_bits=7:parity=even:stop_bits=1,sdi12

Note: high-volume binary measurements (aHB! and aDBn!) switch the byte
frame format to 8 data bits, no parity, for the sensor's response. Since
a stacked decoder cannot reconfigure the UART decoder in mid-capture,
the binary payload itself is not decoded here. Capture such traffic with
the UART decoder set to 8N1 if only the binary response is of interest.
'''
from .pd import Decoder
