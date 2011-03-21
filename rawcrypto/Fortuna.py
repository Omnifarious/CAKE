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

from .pract_crypto import PRNG as _PRNG
from .pract_crypto import AES_CTR as _AES_CTR
from time import time as _time

class Fortuna(_PRNG):
    def __init__(self, entropy_source = None):
        super(Fortuna, self).__init__()
        self.aes = _AES_CTR()
        self.entropy_source = entropy_source
        self.last_seed = _time()
    def seedSize(self):
        return 32
    def seed(self, seed):
        if len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes long.")
        self.aes.setKey(seed)
    def getRandomOctets(self, num_octets):
        if (num_octets <= 0):
            raise ValueError("num_octets must be greater than 0.")
        if (num_octets > 2**20):
            num_octets = 2**20
        numblocks = (((num_octets % 16) != 0) and 3) or 2
        numblocks += num_octets / 16
        result = self.aes.getBlocks(numblocks)
        newseed = result[num_octets:]
        result = result[:num_octets]
        if self.entropy_source and \
           (self.entropy_source.entropyEstimate() > 32) and \
           ((_time() - self.last_seed) >= 0.1):
            newseed = self.entropy_source.getSeed(32)
            self.last_seed = _time()
        self.seed(newseed[0:32])
        return ''.join(result)
    def setEntropySource(self, entropy_source):
        self.entropy_source = entropy_source
    def getEntropySource(sef):
        return self.entropy_source
