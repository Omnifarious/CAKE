# CAKE - Key Adressed Crypto Encapsulation reference protocol implementation
# Copyright (C) 2003  Eric M. Hopper  <hopper@omnifarious.org>
#
# This program is free software; you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation; either version 2 of the License, or (at your option) any later
# version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more
# details.
#
# You should have received a copy of the GNU General Public License along with
# this program; if not, write to the Free Software Foundation, Inc., 59 Temple
# Place, Suite 330, Boston, MA 02111-1307 USA

from __future__ import generators

__copyright__ = intern(
    """CAKE - Key Adressed Crypto Encapsulation sample protocol implementation
Copyright (C) 2003  Eric M. Hopper  <hopper@omnifarious.org>

This program is free software; you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation; either version 2 of the License, or (at your option) any later
version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE.  See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
this program; if not, write to the Free Software Foundation, Inc., 59 Temple
Place, Suite 330, Boston, MA 02111-1307 USA""")

__version__ = '$Rev$'
__date__ = '$Date$'
__author__ = '$Author$'
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from BinGenerator import BinGenerator
from Message import Message
from cake.UnicastMessage import UnicastMessage as _UnicastMessageType
import cake.AdapterLib as _adlib
import struct as _struct
import longconvert as _longconvert

class UnicastMessage(Message):
    __slots__ = ('_gen')
    def __init__(self, unimsg):
        if not isinstance(unimsg, _UnicastMessageType):
            raise TypeError("I can only generate binary representations for objects of type %s", repr(_UnicastMessageType))
        super(UnicastMessage, self).__init__(unimsg)
        self._gen = None
    def makeUnicastHeader(self):
        msg = self._msg
        s = ''.join((msg.srcname, msg.destname, msg.srccookie, msg.destcookie))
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
    def _gen_msg_strings(self):
        for m in self._msg.getMessage():
            if isinstance(m, str):
                yield m
            else:
                for s in _adlib.getAdapter(BinGenerator, m):
                    assert isinstance(s, str)
                    yield s
    def _gen_next_enc(self):
        from cake.EncryptionHeader import EncryptionHeader
        from rawcrypto import hmac
        from rawcrypto import shad_256
        from cStringIO import StringIO
        enc = EncryptionHeader(self._msg.destname)
        hmaccer = hmac(shad_256, enc.decrypted_hmackey)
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
        for s in self._gen_msg_strings():
            outlen += len(s)
            outstr.write(s)
            if outlen >= 65536:  #Mostly arbitrary, must be >= 1000
                parms = [outlen, outstr.getvalue(), hasher,
                         hmaccer, enc.encryptor]
                outstr = StringIO()
                yield self._wrapBlock(parms)
                hmaccer = hmac(shad_256, enc.decrypted_hmackey)
        if outlen >= 1000:
            tailsize = 64
            if (outlen - tailsize) < 1000:
                tailsize = outlen - 1000
            outstr = outstr.getvalue()
            yield self._wrapBlock([outstr[0:-tailsize], outlen - tailsize,
                                   hasher, hmaccer, enc.encryptor])
            hmaccer = hmac(shad_256, enc.decrypted_hmackey)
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
        for s in self._gen_msg_strings():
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
