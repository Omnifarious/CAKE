_version = """$Id$
$URL$"""

import longconvert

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

def packRSAPublicKey(key):
    from pract_crypto import RawRSAPrivate
    from pract_crypto import RawRSAPublic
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
    import sha2_256
    packed = packRSAPublicKey(key)
    hash = sha2_256.new(packed).digest()
    hash = sha2_256.new(hash)
    hash.update(packed)
    return hash.digest()


# length
#   sign( protocol, msgtype, source, dest, lenmsg, msg ), signature, sourcekey
