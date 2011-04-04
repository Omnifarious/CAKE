# This file is part of BirthdayCAKE - Key Addressed Crypto
# Encapsulation reference protocol implementation
#
# Copyright 2003-2010  Eric M. Hopper  <hopper@omnifarious.org>
#
# BirthdayCAKE is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.  BirthdayCAKE is distributed in the
# hope that it will be useful, but WITHOUT ANY WARRANTY; without even
# the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
# PURPOSE.  See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with BirthdayCAKE.  If not, see <http://www.gnu.org/licenses/>.

# Handle names in import statements the way they were meant to be.
from __future__ import absolute_import

try:
    intern
except NameError:
    from sys import intern

__copyright__ = intern(
    """This file is part of BirthdayCAKE - Key Addressed Crypto
Encapsulation reference protocol implementation

Copyright 2003-2010  Eric M. Hopper  <hopper@omnifarious.org>

BirthdayCAKE is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.  BirthdayCAKE is distributed in the
hope that it will be useful, but WITHOUT ANY WARRANTY; without even
the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE.  See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with BirthdayCAKE.  If not, see <http://www.gnu.org/licenses/>.""")

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$AuthorEmail$'[14:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

## _reversetable = [
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x0e', '\x08', '\x1a', '\x1b', '\x1c', '\x1d', '\x1e', '\x1f',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x00', '\x01', '\x02', '\x03', '\x04', '\x05', '\x06',
##     '\x07', '\x08', '\t', '\n', '\x0b', '\x0c', '\r', '\x0e',
##     '\x0f', '\x10', '\x11', '\x12', '\x13', '\x14', '\x15', '\x16',
##     '\x17', '\x18', '\x19', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x00', '\x01', '\x02', '\x03', '\x04', '\x05', '\x06',
##     '\x07', '\x08', '\t', '\n', '\x0b', '\x0c', '\r', '\x0e',
##     '\x0f', '\x10', '\x11', '\x12', '\x13', '\x14', '\x15', '\x16',
##     '\x17', '\x18', '\x19', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20']
_reversetable = b"""                                                \x0e\x08\x1a\x1b\x1c\x1d\x1e\x1f         \x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19      \x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19                                                                                                                                     """
_b32enc = b'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

def b2a_base32(b):
    """(bin) -> ascii.  Encode a chunk binary data in RFC3548 base32."""
    easylen = len(b) - (len(b) % 5)
    remainder = 5 - (len(b) % 5)
    lb32enc = _b32enc
    outstr = b''
    for i in range(0, len(b), 5):
        if i < easylen:
            section = b[i:i+5]
        else:
            assert remainder != 5
            section = b[i:] + (b'\0' * remainder)
        assert len(section) == 5
        out = [None, None, None, None, None, None, None, None]
        if isinstance(section, str):
            section = [ord(x) for x in section]
        out[0] = lb32enc[(section[0] >> 3) & 0x1f]
        out[1] = lb32enc[(section[0] << 2 | section[1] >> 6) & 0x1f]
        out[2] = lb32enc[(section[1] >> 1) & 0x1f]
        out[3] = lb32enc[(section[1] << 4 | section[2] >> 4) & 0x1f]
        out[4] = lb32enc[(section[2] << 1 | section[3] >> 7) & 0x1f]
        out[5] = lb32enc[(section[3] >> 2) & 0x1f]
        out[6] = lb32enc[(section[3] << 3 | section[4] >> 5) & 0x1f]
        out[7] = lb32enc[section[4] & 0x1f]
        if isinstance(section, bytes):
            outstr += bytes(out)
        else:
            outstr += b''.join(out)
    if remainder == 4:
        outstr = outstr[:-6]
    elif remainder == 3:
        outstr = outstr[:-4]
    elif remainder == 2:
        outstr = outstr[:-3]
    elif remainder == 1:
        outstr = outstr[:-1]
    if not isinstance(outstr, str):
        outstr = str(outstr, 'ascii')
    return outstr

def a2b_base32(s):
    """(ascii) -> bin.  Decode a chunk of RFC3548 base32 data."""
    if not isinstance(s, bytes):
        try:
            s = s.encode('ascii')
        except UnicodeEncodeError:
            raise TypeError("Non-base32 digit found.")
    table = _reversetable
    s = s.translate(table, b' \t\r\n\f\v=')
    if any(x > b'\x1f'[0] for x in s):
        raise TypeError("Non-base32 digit found.")
    easylen = len(s) - (len(s) % 8)
    remainder = 8 - (len(s) % 8)
    outstr = b''
    for i in range(0, len(s), 8):
        if i < easylen:
            section = s[i:i+8]
        else:
            assert remainder != 8
            section = s[i:] + (b'\0' * remainder)
        assert len(section) == 8
        if isinstance(section, str):
            section = [ord(x) for x in section]
        out = [None, None, None, None, None]
        out[0] = (section[0] << 3 | section[1] >> 2) & 0xff
        out[1] = (section[1] << 6 | section[2] << 1 | section[3] >> 4) & 0xff
        out[2] = (section[3] << 4 | section[4] >> 1) & 0xff
        out[3] = (section[4] << 7 | section[5] << 2 | section[6] >> 3) & 0xff
        out[4] = (section[6] << 5 | section[7]) & 0xff
        if isinstance(section, bytes):
            outstr += bytes(out)
        else:
            outstr += b''.join(map(chr, out))
    left = b''
    if remainder == 6:
        left = outstr[-4:]
        outstr = outstr[:-4]
    elif remainder == 4:
        left = outstr[-3:]
        outstr = outstr[:-3]
    elif remainder == 3:
        left = outstr[-2:]
        outstr = outstr[:-2]
    elif remainder == 1:
        left = outstr[-1:]
        outstr = outstr[:-1]
    elif remainder != 8:
        raise TypeError("Bad length string for base32 encoding.")
    if any(x != b'\0'[0] for x in left):
        raise TypeError("base32 string didn't properly terminate in trailing 0s.")
    return outstr

from binascii import a2b_base64
from binascii import b2a_base64

from binascii import a2b_hex as a2b_base16
from binascii import b2a_hex as b2a_base16

def _test_string(s, b32s = None):
    intermed = b2a_base32(s)
    if b32s:
        assert intermed == b32s
    assert s == a2b_base32(intermed)

def test():
    _test_string(b'\xf8', '7A')
    _test_string(b'\xff\xc0', '77AA')
    _test_string(b'\xff\xfe', '777A')
    _test_string(b'\xff\xff\xf0', '7777A')
    _test_string(b'\xff\xff\xff\x80', '77777AA')
    _test_string(b'\xff\xff\xff\xfc', '777777A')
    _test_string(b'\xff\xff\xff\xff\xe0', '7777777A')
    _test_string(b'\xff\xff\xff\xff\xff', '77777777')
    _test_string(b'\xff\xff\xff\xff\xff\xf8', '777777777A')
    return 0

if __name__ == "__main__":
    raise SystemExit(test())
