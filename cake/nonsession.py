# CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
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

__copyright__ = intern(
    """CAKE - Key Addressed Crypto Encapsulation sample protocol implementation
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

import longconvert
from rawcrypto.pubkey import AsymmetricKey
from rawcrypto.pubkey import PrivateKey
from rawcrypto.pubkey import PublicKey
from rawcrypto import shad_256
from rawcrypto import shad_384
from rawcrypto import hmac
from rawcrypto import sha2_256
from errors import CryptographyError
from errors import SignatureError
from errors import VerificationError
import db

class EncryptionHeader(object):
    """This class mainly exists for the pieces of data it holds that are set
in the constructor.

   headerdata = The raw encryption header data.  If passed into the
                constructor, you must have access to the private key, and the
                class will set the other variables from the passed in header.
                If it isn't passed in, you must have access to the public key,
                and the class will create one using the default prng to
                generate the values.
   encryptor = A CTR mode encryptor to be used for encrypting the message
               data.
   usehmac = Whether or not this encryption header contains an HMAC key as
             well as an AES256 key.
   hmackey = If usehmac, then this member contains the HMAC key."""

    __slots__ = ('headerdata', 'key', 'encryptor', 'usehmac', 'hmackey')

    def __init__(self, destkey, headerdata = None, usehmac = 0):
        if headerdata and (not isinstance(destkey, PrivateKey)):
            raise TypeError("If headerdata is given, destkey must be of "\
                            "type %s" % PrivateKey)
        elif not headerdata:
            if not isinstance(destkey, AsymmetricKey):
                raise TypeError("If headerdata isn't given, destkey must be "\
                                "of type %s or %s" % (PublicKey, PrivateKey))
            if isinstance(destkey, PrivateKey):
                destkey = destkey.publicKey()
            assert isinstance(destkey, PublicKey)
        self.key = destkey
        self.headerdata = headerdata
        self.usehmac = usehmac
        if not headerdata:
            self.__createHeaderData()
        else:
            self.__decodeHeaderData()

    def __createHeaderData(self):
        assert not self.headerdata
        from rawcrypto import prng
        from rawcrypto import CTRModeAES
        from longconvert import unpackl
        keybits = self.key.maxencryptbits
        if (keybits % 8) != 0:
            randbytes = prng.getRandomOctets(keybits // 8 + 1)
            firstc = chr(ord(randbytes[0]) & (0xff >> (8 - keybits % 8)))
            if firstc != randbytes[0]:
                randbytes = firstc + randbytes[1:]
        else:
            randbytes = prng.getRandomOctets(keybits // 8)
        if self.usehmac:
            hmacbytes = prng.getRandomOctets(64)
            self.hmackey = self.__HMACKeyFromRandom(hmacbytes)
        else:
            self.hmackey = None
        self.encryptor = self.__EncryptorFromRandom(randbytes)
        randbytes = self.key.encryptData(randbytes)
        if self.usehmac:
            hmacbytes = self.encryptor.encryptBytes(hmacbytes)
            assert len(hmacbytes) == 64
            self.headerdata = randbytes + hmacbytes
        else:
            self.headerdata = randbytes

    def __decodeHeaderData(self):
        assert self.headerdata
        if len(self.headerdata) <= 0:
            raise CryptographyError('Encryption header too short.')
        if self.usehmac:
            if len(self.headerdata) <= 64:
                raise CryptographyError('Encryption header too short for HMAC.')
            hmacbytes = self.headerdata[-64:]
            randbytes = self.headerdata[:-64]
        else:
            randbytes = self.headerdata
        randbytes = self.key.decryptData(randbytes)
        randsize = self.key.maxdecryptbits // 8
        if self.key.maxdecryptbits % 8:
            randsize += 1
        if randsize > len(randbytes):
            randbytes = ('\0' * (randsize - len(randbytes))) + randbytes
        self.encryptor = self.__EncryptorFromRandom(randbytes)
        if self.usehmac:
            self.hmackey = self.encryptor.decryptBytes(hmacbytes)
            self.hmackey = self.__HMACKeyFromRandom(self.hmackey)
        else:
            self.hmackey = None

    def __EncryptorFromRandom(self, data):
        from rawcrypto import CTRModeAES
        h = shad_384(data)
        hash = h.digest()
        return CTRModeAES(hash[0:32], hash[32:])

    def __HMACKeyFromRandom(self, data):
        return shad_256(data).digest()

def createSignatureData(key, message):
    from rawcrypto.Fortuna import Fortuna
    prng = Fortuna()
    prng.seed(shad_256(message).digest())
    return prng.getRandomOctets(key.maxmsgdatabits // 8)

def createSignature(key, message):
    sigdata = longconvert.packcount(0)
    sigdata += key.createSignature(createSignatureData(key, message))
    return sigdata

def checkSignature(key, message, signature):
    (type, sigdata) = longconvert.unpackcount(signature)
    if type != 0:
        raise TypeError("Signature isn't of a type I know how to verify.")
    msgdata = createSignatureData(key, message)
    return key.checkSignature(msgdata, sigdata)

def createFullMessage(source, dest, message):
    """createFullMessage(source <private key>, dest <public key>,
                  message)
   -> message

The created message looks like this:
  signedpart = [
     (hmacpart, msgbody) = [
        protocol <count>,
        msgtype <count>,
        namesource <32 byte key name>,
        namedest <32 byte key name>,
        lenenc <count>,
        enchdr <lenenc bytes of header containing keys>,
        lenmsg <count>,
        Only in hmacpart:
           msg <message data>
        Only in msgbody:
           encmsg <lenmsg bytes encrypt(enchdr.symkey, message data)>
     ],
     hmacval <encrypt(enchdr.symkey(hmac(enchdr.hmackey,
                                    hmacpart (with decrypted msg)))> ],
  lensig <count>,
  signature <lensig bytes of signature data signing signedpart>"""
    if not isinstance(source, PrivateKey):
        raise TypeError("source must be of type %s" % PrivateKey)
    if not isinstance(dest, AsymmetricKey):
        raise TypeError("dest must be of type %s or %s" % \
                        (PublicKey, PrivateKey))
    if isinstance(dest, PrivateKey):
        dest = dest.publicKey()
    packcount = longconvert.packcount
    protocol = packcount(0)
    msgtype = packcount(0)
    namesource = db.nameKey(source)
    assert len(namesource) == 32
    namedest = db.nameKey(dest)
    assert len(namedest) == 32
    enchdr = EncryptionHeader(dest, headerdata = None, usehmac = 1)
    lenenc = packcount(len(enchdr.headerdata))
    encmsg = enchdr.encryptor.encryptBytes(message)
    lenmsg = packcount(len(encmsg))
    hmachdr = ''.join((protocol, msgtype, namesource, namedest,
                       lenenc, enchdr.headerdata, lenmsg))
    global savethis
    savethis = (hmachdr, enchdr.hmackey)
    hmaccalc = hmac(sha2_256, enchdr.hmackey)
    hmaccalc.update(hmachdr)
    hmaccalc.update(message)
    message = None
    hmacval = hmaccalc.digest()
    hmacval = enchdr.encryptor.encryptBytes(hmacval)
    assert len(hmacval) == 32
    signedpart = ''.join((hmachdr, encmsg, hmacval))
    hmachdr = None
    encmsg = None
    hmacval = None
    signature = createSignature(source, signedpart)
    lensig = packcount(len(signature))
    return ''.join((signedpart, lensig, signature))

def deconstructFullMessage(msg):
    """See documentation for createFullMessage."""
    totlenmsg = len(msg)
    if totlenmsg < (96 + 8):  # 3 32 byte hashes + 8 other things.
        raise TypeError("msg isn't long enough!")
    unpackcount_off = longconvert.unpackcount_off
    off = 0
    (protocol, off) = unpackcount_off(msg, off)
    if protocol != 0:
        raise CryptographyError("Unknown protocol %d" % protocol)
    if (totlenmsg - off) < (96 + 7):
        raise TypeError("msg isn't long enough!")
    (msgtype, off) = unpackcount_off(msg, off)
    if msgtype != 0:
        raise CryptographyError("Unhandled message type %d" % msgtype)
    if (totlenmsg - off) < (96 + 6):
        raise TypeError("msg isn't long enough!")
    namesource = msg[off:(off+32)]
    off += 32
    source = db.publicKey(namesource)
    namedest = msg[off:(off+32)]
    off += 32
    (lenenc, off) = unpackcount_off(msg, off)
    if (totlenmsg - off) < (32 + 4 + lenenc):
        raise TypeError("msg isn't long enough!")
    enchdr = msg[off:(off + lenenc)]
    (lenmsg, off) = unpackcount_off(msg, off + lenenc)
    if (totlenmsg - off) < (32 + 2 + lenmsg):
        raise TypeError("msg isn't long enough!", totlenmsg, off, lenmsg)
    hmachdrend = off
    encmsg = msg[off:(off + lenmsg)]
    off += lenmsg
    hmacval = msg[off:(off + 32)]
    off += 32
    signedpartend = off
    (lensig, off) = unpackcount_off(msg, off)
    if (totlenmsg - off) < lensig:
        raise TypeError("msg isn't long enough!")
    signature = msg[off:(off + lensig)]
    if not checkSignature(source, msg[0:signedpartend], signature):
        raise SignatureError()
    dest = db.privateKey(namedest)
    enchdr = EncryptionHeader(dest, headerdata = enchdr, usehmac = 1)
    message = enchdr.encryptor.decryptBytes(encmsg)
    hmacval = enchdr.encryptor.decryptBytes(hmacval)
    hmaccalc = hmac(sha2_256, enchdr.hmackey)
    hmaccalc.update(msg[0:hmachdrend])
    hmaccalc.update(message)
    if hmacval != hmaccalc.digest():
        raise VerificationError()
    return (source, dest, message)
