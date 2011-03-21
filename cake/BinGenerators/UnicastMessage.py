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

from .BinGenerator import BinGenerator
from .Message import Message
from ..UnicastMessage import UnicastMessage as _UnicastMessageType
from .. import AdapterLib as _adlib
import struct as _struct
from ..types import longconvert as _longconvert

class UnicastMessage(Message):
    __slots__ = ('_gen')
    def __init__(self, unimsg):
        if not isinstance(unimsg, _UnicastMessageType):
            raise TypeError("I can only generate binary representations for objects of type %s", repr(_UnicastMessageType))
        super(UnicastMessage, self).__init__(unimsg)
        self._gen = None
    def makeUnicastHeader(self):
        msg = self._msg
        s = ''.join((msg.srcname.rawName(), msg.destname.rawName(),
                     msg.srccookie, msg.destcookie))
        assert len(s) == (32 + 32 + 6 + 6)
        return s
    def _wrapBlock(self, parms):
        outdata, outlen, hasher, hmaccer, encryptor = parms
        for i in xrange(0, len(parms)):
            parms[i] = None
        assert len(outdata) == outlen
        outlen = _longconvert.packcount(outlen)
        if hmaccer:
            assert encryptor
            hmaccer.update(outlen)
            hmaccer.update(outdata)
            outdata = encryptor.encryptBytes(outdata)
            outdata = ''.join((outlen, outdata,
                               encryptor.encryptBytes(hmaccer.digest())))
        else:
            outdata = ''.join((outlen, outdata))
        hasher.update(outdata)
        return outdata
    def _gen_next_enc(self):
        from ..EncryptionHeader import EncryptionHeader
        import hmac
        from rawcrypto import shad_256
        from cStringIO import StringIO
        enc = EncryptionHeader(self._msg.destname)
        hmaccer = hmac(enc.decrypted_hmackey, digestmod=shad_256)
        hasher = shad_256()
        d = self.makeMessageHeader()
        hmaccer.update(d)
        hasher.update(d)
        yield d
        d = self.makeUnicastHeader()
        hmaccer.update(d)
        hasher.update(d)
        yield d
        d = ''.join((_longconvert.packcount(len(enc.enckey) + \
                                            len(enc.encrypted_hmackey)),
                     enc.enckey, enc.encrypted_hmackey))
        hmaccer.update(d)
        hasher.update(d)
        yield d
        outstr = StringIO()
        outlen = 0
        for s in _adlib.getAdapter(BinGenerator, self._msg.msg):
            assert isinstance(s, str)
            outlen += len(s)
            outstr.write(s)
            if outlen >= 65536:  #Mostly arbitrary, must be >= 1000
                parms = [outlen, outstr.getvalue(), hasher,
                         hmaccer, enc.encryptor]
                outstr = StringIO()
                yield self._wrapBlock(parms)
                hmaccer = hmac(enc.decrypted_hmackey, digestmod=shad_256)
        if outlen >= 1000:
            tailsize = 64
            if (outlen - tailsize) < 1000:
                tailsize = outlen - 1000
            outstr = outstr.getvalue()
            yield self._wrapBlock([outstr[0:-tailsize], outlen - tailsize,
                                   hasher, hmaccer, enc.encryptor])
            hmaccer = hmac(enc.decrypted_hmackey, digestmod=shad_256)
            outstr = outstr[-tailsize:]
            outlen = tailsize
            assert outlen == len(outstr)
        else:
            outstr = outstr.getvalue()
        yield self._wrapBlock([outstr, outlen, hasher, hmaccer, enc.encryptor])
        yield self.makeSignature(hasher.digest(), self._msg.srcname)
        self._msg = None
    def _gen_next_unenc(self):
        from rawcrypto import shad_256
        from cStringIO import StringIO
        hasher = shad_256()
        d = self.makeMessageHeader()
        hasher.update(d)
        yield d
        d = self.makeUnicastHeader()
        hasher.update(d)
        yield d
        outstr = StringIO()
        outlen = 0
        for s in _adlib.getAdapter(BinGenerator, self._msg.msg):
            assert isinstance(s, str)
            outlen += len(s)
            outstr.write(s)
            if outlen >= 65536:  #Mostly arbitrary, must be >= 1000
                parms = [outlen, outstr.getvalue(), hasher, None, None]
                outstr = StringIO()
                yield self._wrapBlock(parms)
        if outlen >= 1000:
            tailsize = 64
            if (outlen - tailsize) < 1000:
                tailsize = outlen - 1000
            outstr = outstr.getvalue()
            yield self._wrapBlock([outstr[0:-tailsize], outlen - tailsize,
                                   hasher, None, None])
            outstr = outstr[-tailsize:]
            outlen = tailsize
            assert outlen == len(outstr)
        else:
            outstr = outstr.getvalue()
        yield self._wrapBlock([outstr, outlen, hasher, None, None])
        yield self.makeSignature(hasher.digest(), self._msg.srcname)
        self._msg = None
    def next(self):
        if self._gen:
            return self._gen.next()
        elif self._msg:
            if self._msg.encrypted:
                self._gen = self._gen_next_enc()
            else:
                self._gen = self._gen_next_unenc()
            return self._gen.next()
        else:
            raise StopIteration()

_adlib.addAdapter(BinGenerator, _UnicastMessageType, UnicastMessage)
