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
from . import encryption as _encryption

# All CAKE messages of any version begin with a version number.  After
# determining the version number, parsing is started over.
cake_version = _hashing.Hashed('msg_mac', _serial.Count())

# Version 2 CAKE message header
cake_hdr_v2 = _hashing.Hashed('msg_mac', _serial.Count()) # Type

cake_newsess_v2 = _serial.CompoundNumbered(
    _hashing.Hashed('msg_mac',
                    _serial.CompoundNumbered(
            _serial.KeyName(), # Destination key
            _serial.KeyName(), # Source key
            _serial.SmallInt(64, False), # Session serial #
            _serial.CountDelimitedByteString(), # Encryption header
            _serial.CountDelimitedByteString(), # Signature.
            )),
    _encryption.Encrypted('encrypter',
                          _hashing.MACVerifier('msg_mac', 16)) # Header HMAC
    )
