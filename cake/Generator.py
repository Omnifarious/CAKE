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

from Message import Message as _Message
from KeyAssertion import KeyAssertion as _KeyAssertion
from Assertion import Assertion as _Assertion
from cakeutils import fullname as _fullname
from EncryptionHeader import EncryptionHeader as _EncryptionHeader
import longconvert as _longconvert
import struct as _struct
import cake.db as _db

class Generator(object):
    __copyright__ = __copyright__
    def __init__(self, message):
        if not isinstance(message, _Message):
            raise TypeError("message must be of type %s" % _Message)
        if message.protocol != 1:
            raise TypeError("I only know how to handle protocol 1 messages.")
        if message.msg_class is None:
            raise TypeError("I can't handle messages of no class.")
        self._msg = message
        self.fields = []
        self.gen = None
    def __iter__(self):
        return self
    def generateMessage(self):
        packc = _longconvert.packcount
        packl = _longconvert.packl
        msg = self._msg
        fields = self.fields
        data = [None] * 3
        data[0] = packc(msg.protocol)
        flags = (msg.msg_class << 1) | ((msg.encrypted and 1) or 0)
        data[1] = _struct.pack('>H', flags)
        data[2] = packc(msg.msg_type)
        self.fields.append(('protocol', data[0]))
        fields.append(('msg_flags', data[1]))
        fields.append(('msg_type', data[2]))
        return ''.join(data)
    def generateUnicastHeader(self):
        packc = _longconvert.packcount
        packl = _longconvert.packl
        msg = self._msg
        fields = self.fields
        data = [None] * 4
        data[0] = msg.srcname
        data[1] = msg.destname
        data[2] = msg.srccookie
        data[3] = msg.destcookie
        fields.append(('srcname', data[0]))
        fields.append(('destname', data[1]))
        fields.append(('srccookie', data[2]))
        fields.append(('destcookie', data[3]))
        s = ''.join(data)
        assert len(s) == (32 + 32 + 6 + 6)
        return s
    def generateEncryptionHeader(self):
        from rawcrypto import prng
        from rawcrypto import CTRModeAES
        from rawcrypto import shad_256
        from rawcrypto import shad_384
        packl = _longconvert.packl
        destkey = _db.publicKey(self._msg.destname)
        keybits = destkey.maxencryptbits
        if (keybits % 8) != 0:
            randbytes = prng.getRandomOctets(keybits // 8 + 1)
            firstc = chr(ord(randbytes[0]) & (0xff >> (8 - keybits % 8)))
            if firstc != randbytes[0]:
                randbytes = firstc + randbytes[1:]
        else:
            randbytes = prng.getRandomOctets(keybits // 8)
        randbytes = randbytes.lstrip('\0')  # Strip leading 0s.
        hmacbytes = prng.getRandomOctets(64)
        keypieces = shad_384(randbytes).digest()
        self.hmackey = shad_256(hmacbytes).digest()
        self.encryptor = CTRModeAES(keypieces[0:32], keypieces[32:])
        randbytes = destkey.encryptData(randbytes)
        hmacbytes = self.encryptor.encryptBytes(hmacbytes)
        assert len(hmacbytes) == 64
        countdata = _longconvert.packcount(len(randbytes) + len(hmacbytes))
        headerdata = ''.join((countdata, randbytes, hmacbytes))
        self.fields.append(('enchdr', headerdata))
        return headerdata
    def _wrapBlock(self, parmlist):
        outdata, outlen, hmaccer = parmlist
        parmlist[0] = None
        parmlist[1] = None
        parmlist[2] = None
        assert outlen == len(outdata)
        outlenstr = _longconvert.packcount(outlen)
        if hmaccer:
            hmaccer.update(outlenstr)
            hmaccer.update(outdata)
            outdata = self.encryptor.encryptBytes(outdata)
            outhmac = self.encryptor.encryptBytes(hmaccer.digest())
            outdata = ''.join((outlenstr, outdata, outhmac))
        else:
            outdata = outlenstr + outdata
        return outdata
    def generateEncryptedData(self):
        from cStringIO import StringIO
        from rawcrypto import hmac
        from rawcrypto import shad_256
        hmaccer = hmac(shad_256, self.hmackey)
        for field in self.fields:
            hmaccer.update(field[1])
        outstr = StringIO()
        outlen = 0
        for m in self._msg.getMessage():
            outlen += len(m)
            outstr.write(m)
            if outlen >= 1000:
                parmlist = [outstr.getvalue(), outlen, hmaccer]
                outstr = StringIO()
                outlen = 0
                hmaccer = hmac(shad_256, self.hmackey)
                yield self._wrapBlock(parmlist)
                parmlist = None
        assert outlen < 1000
        parmlist = [outstr.getvalue(), outlen, hmaccer]
        outstr = None
        outlen = 0
        hmaccer = None
        yield self._wrapBlock(parmlist)
    def generateData(self):
        from cStringIO import StringIO
        outstr = StringIO()
        outlen = 0
        for m in self._msg.getMessage():
            outlen += len(m)
            outstr.write(m)
            if outlen >= 1000:
                parmlist = [outstr.getvalue(), outlen, None]
                outstr = StringIO()
                outlen = 0
                yield self._wrapBlock(parmlist)
                parmlist = None
        assert outlen < 1000
        parmlist = [outstr.getvalue(), outlen, None]
        outstr = None
        outlen = 0
        yield self._wrapBlock(parmlist)
    def generateAssertionHeader(self):
        return ''.join((self._msg.assertername,
                        _struct.pack('>QQ',
                                     self._msg.starttime,
                                     self._msg.expiretime)))
    def generateAssertionData(self):
        msg = self._msg.msg
        if msg is None:
            raise ValueError("Can't output an assertion message with no "
                             "body.")
        if isinstance(msg, _Assertion):
            return self.generateAssertionDataFromAssertion(msg)
        else:
            from cStringIO import StringIO
            outstr = StringIO()
            outstr.write(_longconvert.packcount(len(msg)))
            outstr.write(msg)
            return outstr.getvalue()
    def generateAssertionDataFromAssertion(self, assertion):
        if not isinstance(assertion, _KeyAssertion):
            raise TypeError("I don't know how to handle Assertion messages "\
                            "of type %s" % _fullname(assertion))
        dropdeadstr = _struct.pack('>Q', assertion.dropdead)
        serkey = _db.serializeKey(assertion.key)
        return ''.join((_longconvert.packcount(len(dropdeadstr) + len(serkey)),
                        dropdeadstr, serkey))
    def generateSignature(self, msghash, signername):
        from rawcrypto.Fortuna import Fortuna
        sourcekey = _db.privateKey(signername)
        prng = Fortuna()
        prng.seed(msghash)
        sigrnd = prng.getRandomOctets(sourcekey.maxmsgdatabits // 8)
        sig = sourcekey.createSignature(sigrnd)
        sigtype = _longconvert.packcount(0)
        siglen = _longconvert.packcount(len(sigtype) + len(sig))
        return ''.join((siglen, sigtype, sig))
    def _next_unicast(self):
        from rawcrypto import shad_256
        hasher = shad_256()
        d = self.generateMessage()
        hasher.update(d)
        yield d
        d = self.generateUnicastHeader()
        hasher.update(d)
        yield d
        if self._msg.encrypted:
            d = self.generateEncryptionHeader()
            hasher.update(d)
            yield d
            for d in self.generateEncryptedData():
                hasher.update(d)
                yield d
        else:
            for d in self.generateData():
                hasher.update(d)
                yield d
        d = None
        yield self.generateSignature(hasher.digest(), self._msg.srcname)
    def _next_assert(self):
        from rawcrypto import shad_256
        hasher = shad_256()
        d = self.generateMessage()
        hasher.update(d)
        yield d
        d = self.generateAssertionHeader()
        hasher.update(d)
        yield d
        d = self.generateAssertionData()
        hasher.update(d)
        yield d
        d = None
        yield self.generateSignature(hasher.digest(), self._msg.assertername)
    def next(self):
        if self.gen is None:
            msgclass = self._msg.msg_class
            if msgclass == _Message.CLS_UNICAST:
                self.gen = self._next_unicast()
            elif msgclass == _Message.CLS_ASSERT:
                self.gen = self._next_assert()
            else:
                raise NotImplementedError("Not sure how to handle %s messages "\
                                          "yet." % \
                                          (_Message.classcode[msgclass],))
        return self.gen.next()

def test():
    from cake.UnicastMessage import UnicastMessage
    import cake._testkeys as testkeys
    from cake.Parser import Parser
    from cake.errors import VerificatinError
    from cake.errors import SignatureError
    m = UnicastMessage(0, testkeys.privkeyname, testkeys.pubkeyname,
                       '123456')
    teststr = "This is just a short little ditty."
    m.addMessage(teststr)
    s = ''.join(Generator(m))
    assert s.find(teststr) == -1
    p = Parser()
    m2 = p.parseStr(s)
    assert m.msg_type == m2.msg_type
    assert ''.join(m.getMessage()) == ''.join(m2.getMessage())
    assert ''.join(m2.getMessage()) == teststr
    assert m.msg_class == m2.msg_class
    assert m.srcname == m2.srcname
    assert m.destname == m2.destname
    assert m.srccookie == m2.srccookie
    assert m.destcookie == m2.destcookie
    s2 = s[0:120] + '0' + s[121:]
    try:
        m2 = p.parseStr(s2)
    except VerificatinError, e:
        p = Parser()
        pass
    s2 = s[0:395] + '0' + s[396:]
    try:
        m2 = p.parseStr(s2)
    except SignatureError, e:
        p = Parser()

if __name__ == "__main__":
    raise SystemExit(test())
