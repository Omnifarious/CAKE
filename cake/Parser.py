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

from longconvert import unpackcount as _unpackcount
from longconvert import unpackcount_off as _unpackcount_off
from longconvert import unpackl as _unpackl
from struct import unpack as _unpack
import errors as _errors
import db as _db

class LengthError(TypeError):
    def __init__(self, length, needed):
        TypeError.__init__(self, "msg isn't long enough!", length, needed)
        self.length = length
        self.needed = needed

class Parser(object):
    __slots__ = ('fields', 'msg', 'decryptor', 'hmackey', 'encrypted')
    def __init__(self):
        self.fields = []
        self.msg = None
        self.decryptor = None
        self.hmackey = None
    def parseStr(self, s):
        from Message import Message
        restof_s = self._parseHeader(s)
        assert self.fields[1][0] == 'msg_flags'
        flags = self.fields[1][1]
        msg_class = (flags >> 1) & 0x07
        self.encrypted = (flags & 0x01 and True) or False
        if msg_class == Message.CLS_UNICAST:
            return self._parseUnicast(s, restof_s)
        elif msg_class == Message.CLS_ASSERT:
            if self.encrypted:
                clsname = Message.classcode.get(msg_class, "Unknown class")
                raise CryptographyError("I can't handle encrypted version of "\
                                        "message class %d (%s) yet." % \
                                        (msg_class, clsname))
            return self._parseAssertion(s, restof_s)
        else:
            clsname = Message.classcode.get(msg_class, "Unknown class")
            raise CryptographyError("I can't handle message class %d (%s) "\
                                    "yet." % (msg_class, clsname))
    def _parseUnicast(self, s, restof_s):
        from UnicastMessage import UnicastMessage
        from rawcrypto import shad_256
        restof_s = self._parseUnicastHeader(restof_s)
        assert map(lambda x: x[0], self.fields) == ['protocol', 'msg_flags',
                                                   'msg_type', 'srcname',
                                                   'destname', 'srccookie',
                                                   'destcookie']
        self.msg = UnicastMessage(self.fields[2][1],
                                  self.fields[3][1], self.fields[4][1],
                                  self.fields[5][1], self.fields[6][1],
                                  self.encrypted)
        if self.encrypted:
            restof_s = self._parseEncHeader(restof_s)
            restof_s = self._parseEncryptedMessages(restof_s)
        else:
            restof_s = self._parseMessages(restof_s)
        msghash = shad_256(s[0:-len(restof_s)]).digest()
#        return str(restof_s)
        self._parseSignature(msghash, restof_s, self.msg.srcname)
        msg = self.msg
        self.__init__()
        return msg
    def _parseAssertion(self, s, restof_s):
        from AssertionMessage import AssertionMessage
        from rawcrypto import shad_256
        restof_s = self._parseAssertionHeader(restof_s)
        assert map(lambda x: x[0], self.fields) == ['protocol', 'msg_flags',
                                                    'msg_type', 'assertername',
                                                    'starttime', 'expiretime']
        self.msg = AssertionMessage(self.fields[2][1], self.fields[3][1],
                                    self.fields[4][1], self.fields[5][1])
        if len(restof_s) < 1:
            raise LengthError(len(restof_s), 1)
        msglen, newoff = _unpackcount_off(restof_s)
        restof_s = buffer(restof_s, newoff)
        if len(s) < msglen:
            raise LengthError(len(restof_s), msglen)
        if self.msg.msg_type == 0:
            self.msg.msg = self._parseKeyAssertion(restof_s, msglen)
        else:
            self.msg.msg = str(restof_s[0:msglen])
        restof_s = buffer(restof_s, msglen)
        msghash = shad_256(s[0:-len(restof_s)]).digest()
        self._parseSignature(msghash, restof_s, self.msg.assertername)
        msg = self.msg
        self.__init__()
        return msg
    def _parseKeyAssertion(self, s, msglen):
        from cake.KeyAssertion import KeyAssertion
        if msglen < 9:
            raise LengthError(msglen, 9)
        dropdead = _unpack(">Q", buffer(s, 0, 8))[0]
        s = buffer(s, 8)
        key = _db.deserializeKey(str(s))
        return KeyAssertion(dropdead, key)
    def _parseHeader(self, s):
        if len(s) < 4:
            raise LengthError(len(s), 4)
        (protocol, newoff) = _unpackcount_off(s, 0)
        self.fields.append(('protocol', protocol, s[0:newoff]))
        s = buffer(s, newoff)
        if protocol != 1:
            raise CryptographyError("Can't handled protocol %d" % protocol)
        if len(s) < 3:
            raise TypeError("msg isn't long enough!", len(s), 3)
        flags = _unpack(">H", buffer(s, 0, 2))
        self.fields.append(('msg_flags', flags[0], s[0:2]))
        s = buffer(s, 2)
        if len(s) < 1:
            raise LengthError(len(s), 1)
        (msg_type, newoff) = _unpackcount_off(s, 0)
        self.fields.append(('msg_type', msg_type, s[0:newoff]))
        s = buffer(s, newoff)
        return s
    def _parseUnicastHeader(self, s):
        if len(s) < 76:  # 32 + 32 + 6 + 6
            raise LengthError(len(s), 76)
        srcname = s[0:32]  # 32
        destname = s[32:64]  # 32
        srccookie = s[64:70]  # 6
        destcookie = s[70:76]  # 6
        self.fields.append(('srcname', srcname, srcname))
        self.fields.append(('destname', destname, destname))
        self.fields.append(('srccookie', srccookie, srccookie))
        self.fields.append(('destcookie', destcookie, destcookie))
        return buffer(s, 76)
    def _parseAssertionHeader(self, s):
        if len(s) < 48:  # 32 + 8 + 8
            raise LengthError(len(s), 48)
        assertername = s[0:32]
        starttime, expiretime = _unpack('>QQ', s[32:48])
        self.fields.append(('assertername', assertername, assertername))
        self.fields.append(('starttime', starttime, s[32:40]))
        self.fields.append(('expiretime', expiretime, s[40:48]))
        return buffer(s, 48)
    def _parseEncHeader(self, s):
        from rawcrypto import CTRModeAES
        from rawcrypto import shad_256
        from rawcrypto import shad_384
        destkey = _db.privateKey(self.msg.destname)
        if len(s) < 2:
            raise LengthError(len(s), 2)
        (lenenc, off) = _unpackcount_off(s)
        if (len(s) - off) < lenenc:
            raise LengthError((len(s) - off), lenenc)
        fullenchdr = s[0:(off + lenenc)] # With the length,
        s = buffer(s, off)
        enchdr = s[0:lenenc]  # Now, without the length.
        s = buffer(s, lenenc)
        if len(enchdr) < 65:
            raise CryptographyError("Somehow, the encryption header is too "
                                    "short!")
        hmacbytes = enchdr[-64:]
        randbytes = enchdr[:-64]
        randbytes = destkey.decryptData(randbytes)
        keypieces = shad_384(randbytes).digest()
        self.decryptor = CTRModeAES(keypieces[0:32], keypieces[32:])
        hmacbytes = self.decryptor.decryptBytes(hmacbytes)
        self.hmackey = shad_256(hmacbytes).digest()
        self.fields.append(('enchdr',
                            (keypieces[0:32], keypieces[32:], self.hmackey),
                            fullenchdr))  # Save that data for HMAC
        return s
    def _parseMessages(self, s):
        msglen = 1000
        while msglen >= 1000:
            if len(s) < 1:
                raise LengthError(len(s), 1)
            (msglen, newoff) = _unpackcount_off(s)
            s = buffer(s, newoff)
            if len(s) < msglen:
                raise LengthError(len(s), msglen)
            self.msg.addMessage(s[0:msglen])
            s = buffer(s, msglen)
        return s
    def _parseEncryptedMessages(self, s):
        from rawcrypto import hmac
        from rawcrypto import shad_256
        hmaccer = hmac(shad_256, self.hmackey)
        for field in self.fields:
            hmaccer.update(field[2])
        msglen = 1000
        while msglen >= 1000:
            if len(s) < 1:
                raise LengthError(len(s), 1)
            (msglen, newoff) = _unpackcount_off(s)
            hmaccer.update(s[0:newoff])
            s = buffer(s, newoff)
            if len(s) < msglen:
                raise LengthError(len(s), msglen)
            msgstr = self.decryptor.decryptBytes(s[0:msglen])
            s = buffer(s, msglen)
            hmaccer.update(msgstr)
            self.msg.addMessage(msgstr)
            if len(s) < 32:
                raise LengthError(len(s), 32)
            msghmac = self.decryptor.decryptBytes(s[0:32])
            s = buffer(s, 32)
            if msghmac != hmaccer.digest():
                raise _errors.VerificatinError()
            hmaccer = hmac(shad_256, self.hmackey)
        return s
    def _parseSignature(self, msghash, s, srcname):
        from rawcrypto.Fortuna import Fortuna
        if len(s) < 3:
            raise LengthError(len(s), 3)
        (siglen, newoff) = _unpackcount_off(s)
        s = buffer(s, newoff)
        if len(s) < siglen:
            raise LengthError(len(s), siglen)
        (sigtype, newoff) = _unpackcount_off(s)
        if sigtype != 0:
            raise _errors.CryptographyError("I only know how to handle type "\
                                            "0 signatures, not type %d!" %\
                                            sigtype)
        sigdata = s[newoff:siglen]
        s = buffer(s, siglen)
        sourcekey = _db.publicKey(srcname)
        prng = Fortuna()
        prng.seed(msghash)
        msgsigrnd = prng.getRandomOctets(sourcekey.maxmsgdatabits // 8)
        if not sourcekey.checkSignature(msgsigrnd, sigdata):
            raise _errors.SignatureError()
        return s

def test():
    import cake.Generator as Generator
    # Generator's test also tests Parser
    return Generator.test()

if __name__ == "__main__":
    raise SystemExit(test())
