_version = """$Id$
$URL$"""

import longconvert
import sha2_256
import sha2_384
from pract_crypto import RawRSAPrivate
from pract_crypto import RawRSAPublic

class shad_256(sha2_256.sha2_256):
    def digest(self):
        return sha2_256.sha2_256(sha2_256.sha2_256.digest(self)).digest()
    def hexdigest(self):
        return sha2_256.sha2_256(sha2_256.sha2_256.digest(self)).hexdigest()

class shad_384(sha2_384.sha2_384):
    def digest(self):
        return sha2_384.sha2_384(sha2_384.sha2_384.digest(self)).digest()
    def hexdigest(self):
        return sha2_384.sha2_384(sha2_384.sha2_384.digest(self)).hexdigest()

def AESKeyFromHash(data):
    h = shad_384(data)
    hash = h.digest()
    return (hash[0:32], hash[32:])

def newMessage(key, message, prng):
    from longconvert import packcount
    from CTRMode import CTRModeAES
    keybits = key.keyBits() - 1
    if (keybits % 8) != 0:
        randbytes = prng.getRandomOctets(keybits // 8 + 1)
        firstc = chr(ord(randbytes[0]) & (0xff >> (8 - keybits % 8)))
        if firstc != randbytes[0]:
            randbytes = firstc + randbytes[1:]
    else:
        randbytes = prng.getRandomOctets(keybits // 8)
    keydata = key.encryptData(randbytes)
    keydata = packcount(len(keydata)) + keydata
    symkey = AESKeyFromHash(randbytes)
    symciph = CTRModeAES(symkey[0], symkey[1])
    return ''.join((keydata, symciph.encryptBytes(message)))

def decryptMessage(key, message):
    from longconvert import unpackcount
    from CTRMode import CTRModeAES
    (lenkeydata, message) = unpackcount(message)
    assert lenkeydata < len(message)
    keydata = message[0:lenkeydata]
    message = message[lenkeydata:]
    randbytes = key.decryptData(keydata)
    symkey = AESKeyFromHash(randbytes)
    symciph = CTRModeAES(symkey[0], symkey[1])
    return symciph.decryptBytes(message)

def createSignatureData(key, message):
    from Fortuna import Fortuna
    prng = Fortuna()
    prng.seed(shad_256(message).digest())
    keybits = key.keyBits() - 1
    return prng.getRandomOctets(keybits // 8)

def createSignature(key, message):
    sigdata = createSignatureData(key, message)
    sigdata = key.createSignature(sigdata)
    sigdata = longconvert.packcount(0) + sigdata
    return sigdata

def checkSignature(key, message, signature):
    (type, sigdata) = longconvert.unpackcount(signature)
    if type != 0:
        raise TypeError("Signature isn't of a type I know how to verify.")
    msgdata = createSignatureData(key, message)
    return msgdata == key.decryptSignature(sigdata)

def packRSAPublicKey(key):
    if isinstance(key, RawRSAPrivate):
        key = key.newPublic()
    elif not isinstance(key, RawRSAPublic):
        raise TypeError('Key must be of type %s or %s' % (RawRSAPublic, RawRSAPrivate))
    keyver = 0L
    keyval = key.getN()
    keylen = len(keyval)
    return ''.join((longconvert.packcount(keyver),
                    longconvert.packcount(keylen),
                    keyval))

def nameRSAKey(key):
    packed = packRSAPublicKey(key)
    return shad_256(packed).digest()

def createFullMessage(source, dest, message, prng):
# length
#   sign( protocol, msgtype, source, dest, lenmsg, msg ), lensig, signature
    if isinstance(dest, RawRSAPrivate):
        dest = dest.newPublic()
    protocol = longconvert.packcount(0)
    msgtype = longconvert.packcount(0)
    namesource = nameRSAKey(source)
    assert len(namesource) == 32
    namedest = nameRSAKey(dest)
    assert len(namedest) == 32
    msg = newMessage(dest, message, prng)
    lenmsg = longconvert.packcount(len(msg))
    signedpart = ''.join((protocol, msgtype, namesource, namedest, lenmsg, msg))
    signature = createSignature(source, signedpart)
    lensig = longconvert.packcount(len(signature))
    length = longconvert.packcount(len(signedpart) + len(lensig) + len(signature))
    return ''.join((length, signedpart, lensig, signature))
