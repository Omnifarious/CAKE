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

def nameRSAKey(key):
    if isinstance(key, RawRSAPrivate):
        key = key.newPublic()
    packed = serializeKey(key)
    return shad_256(packed).digest()

def createFullMessage(source, dest, message, prng):
"""
createFullMessage(source <private key>, dest <public key>,
                  message, prng <random number generator>)
   -> message

The created message looks like this:
  signedpart = [ protocol <count>,
                 msgtype <count>,
                 source <32 byte key name>,
                 dest <32 byte key name>,
                 lenmsg <count>,
                 msg <count bytes of message data as created by newMessage> ],
  lensig <count>,
  signature <lensig bytes of signature data signing signedpart>
"""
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
    return ''.join((signedpart, lensig, signature))

class CryptographyError(RuntimeError):
    "Something failed for reasons related to cryptography."
    def __init__(self, msg = None):
        RuntimeError.__init__(self, (msg or CryptographyError.__doc__))

class SignatureError(CryptographyError):
    "A signature validated incorrectly."
    def __init__(self, msg = None):
        CryptographyError.__init__(self, (msg or SignatureError.__doc__))

def deconstructFullMessage(msg, db):
    unpackcount = longconvert.unpackcount
    signedpart = msg
    (protocol, msg) = unpackcount(msg)
    if protocol != 0:
        raise TypeError("Message uses unknown protocol!")
    (msgtype, msg) = unpackcount(msg)
    if msgtype != 0:
        raise TypeError("I only know how to deconstruct type 0 messages.")
    if len(msg) <= 64:
        raise TypeError("Message not long enough!")
    source = msg[0:32]
    dest = msg[32:64]
    (lenmsg, msg) = unpackcount(msg[64:])
    if len(msg) <= lenmsg:
        raise TypeError("Message not long enough!")
    msgbody = msg[0:lenmsg]
    msg = msg[lenmsg:]
    signedpart = signedpart[0:(-len(msg))]
    (lensig, msg) = unpackcount(msg)
    if len(msg) < lensig:
        raise TypeError("Message not long enough!")
    msgsig = msg[0:lensig]
    msg = None
    pubkey = db.pubkey[source]
    privkey = db.privkey[dest]
    if not checkSignature(pubkey, signedpart, msgsig):
        raise SignatureError()
    signedpart = None
    msgbody = decryptMessage(privkey, msgbody)
    return (source, dest, msgbody)

def serializeKey(key):
    if isinstance(key, RawRSAPublic):
        n = key.getN()
        keydat = ''.join((longconvert.packcount(0),
                          longconvert.packcount(len(n)), n))
        return keydat
    elif isinstance(key, RawRSAPrivate):
        p = key.getP()
        q = key.getQ()
        keydat = ''.join((longconvert.packcount(2),
                          longconvert.packcount(len(p)), p,
                          longconvert.packcount(len(q)), q))
        return keydat
    else:
        raise TypeError("I don't know how to serialize %s as a key." % type(key))

def deserializeKey(keydat):
    (keytype, keydat) = longconvert.unpackcount(keydat)
    if keytype == 0:
        (lenn, keydat) = longconvert.unpackcount(keydat)
        if lenn > len(keydat):
            raise TypeError("Bad length string given for deserializeKey")
        return RawRSAPublic(keydat[0:lenn])
    elif keytype == 2:
        (lenp, keydat) = longconvert.unpackcount(keydat)
        if lenp >= len(keydat):
            raise TypeError("Bad length string given for deserializeKey")
        p = keydat[0:lenp]
        keydat = keydat[lenp:]
        (lenq, keydat) = longconvert.unpackcount(keydat)
        if lenq > len(keydat):
            raise TypeError("Bad length string given for deserializeKey")
        q = keydat[0:lenq]
        return RawRSAPrivate(p, q)
    else:
        raise TypeError("Unknown key type 0x%x" % keytype)
