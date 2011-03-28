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

from . import Serializer as _serial
from . import hashing as _hashing
from . import signing as _signing
from . import encryption as _encryption

# All CAKE messages of any version begin with a version number.  After
# determining the version number, parsing is started over.
cake_version = _hashing.Hashed(('h_mac', 'h_sig'), _serial.Count())

# Version 2 CAKE message header
cake_hdr_v2 = _hashing.Hashed(('h_mac', 'h_sig'), _serial.Count()) # Type

# The new session message.
#
# The 'sess_hdr_recvd' trigger is expected to do several things. It is
# expected to set the 'src_key' entry in the context dictionary, as
# well as set the 'h_mac' key, the 'enc' entry, and verify that the
# destination key is one of ours.
cake_newsess_v2 = _serial.CompoundNumbered(
    _serial.DeserializeTrigger(
        'sess_hdr_recvd',  # See explanation for this trigger above
        _hashing.Hashed(
            ('h_mac', 'h_sig'),
            _serial.CompoundNumbered(
                _serial.KeyName(), # Destination key
                _serial.KeyName(), # Source key
                _serial.SmallInt(64, False), # Session serial #
                _encryption.EncryptedKeyEntropySerializer() # Encryption header
                ))), # End CompoundNumbers, Hashed, DeserializeTrigger
    _serial.DeserializeTrigger(
        'sess_hdr_sigverified', # Possibly finalize some session details.
        _encryption.Encrypted(
            'enc',
            _hashing.Hashed(
                'h_mac',
                _signing.SignatureVerifier('h_sig', 'src_key')
                ))),
    _encryption.Encrypted(
        'enc',
        _hashing.MACVerifier('h_mac', 16)) # Header HMAC
    ) # Top level CompoundNumbered

# Session continuation message
cake_sesscont_v2 = _serial.CompoundNumbered(
    _serial.DeserializeTrigger(
        'sesscont_hdr_recvd',  # Sets up the h_mac key and 'enc' context field.
        _hashing.Hashed(
            'h_mac',
            _serial.CompoundNumbered(
                _serial.KeyName(), # Destination key
                _serial.KeyName(), # Source key
                _serial.SmallInt(64, False), # Session serial #
                _serial.SmallInt(64, False) # Session bytepos
                ))), # End CompoundNumbers, Hashed, DeserializeTrigger
    _encryption.Encrypted(
        'enc',
        _hashing.MACVerifier('h_mac', 16)) # Header HMAC
    ) # Top level CompoundNumbered

cake_session_messages_v2 = _encryption.Encrypted(
    'enc',
    _serial.CompoundNumbered(
        _hashing.Hashed(
            'h_mac',
            _serial.CompoundNumbered(
                _serial.Count(), # Capability handle
                _serial.CountDelimitedByteString() # Message data
                )
            ), # end Hashed
        _hashing.MACVerifier('h_mac', 16)
        ) # end CompoundNumbered
    ) # end Encrypted (and message)
