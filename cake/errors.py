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

import rfc3548
from .keystuff import KeyName as _KeyName

class CryptographyError(RuntimeError):
    "Something failed for reasons related to cryptography."
    def __init__(self, msg = None):
        RuntimeError.__init__(self, (msg or CryptographyError.__doc__))

class SignatureError(CryptographyError):
    "A signature validated incorrectly."
    def __init__(self, msg = None):
        CryptographyError.__init__(self, (msg or SignatureError.__doc__))

class VerificationError(CryptographyError):
    "A message has a bad HMAC."
    def __init__(self, msg = None):
        CryptographyError.__init__(self, (msg or VerificationError.__doc__))

class BadKeyError(KeyError):
    "Unable to find a key."
    def __init__(self, keyid, msg = None):
        if isinstance(keyid, _KeyName):
            asckeyid = keyid.printableName()
        else:
            asckeyid = rfc3548.b2a_base32(keyid)
        if msg:
            KeyError.__init__(self, asckeyid, msg)
        else:
            KeyError.__init__(self, asckeyid)

class BadPublicKeyError(BadKeyError):
    "Unable to find a public key."
    def __init__(self, keyid, msg = None):
        BadKeyError.__init__(self, keyid, msg)

class BadPrivateKeyError(BadKeyError):
    "Unable to find a private key."
    def __init__(self, keyid, msg = None):
        BadKeyError.__init__(self, keyid, msg)

class SetupError(EnvironmentError):
    def __init__(self, enverr):
        EnvironmentError.__init__(self, "Unable to set up CAKE directories")
        self.errno = enverr.errno
        self.filename = enverr.filename
        self.strerror = enverr.strerror
    def __str__(self):
        s = EnvironmentError.__str__(self)
        return "%s - Unable to set up CAKE directories" % s
