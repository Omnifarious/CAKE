_version = """$Id$
$URL$"""

import longconvert
from rawcrypto import RawRSAPrivate
from rawcrypto import RawRSAPublic
from rawcrypto import shad_256
import os
import os.path
import errors
import rfc3548

path = [ os.path.abspath('.') ]
if os.environ.get('HOME'):
    path.append(os.path.join(os.environ['HOME'], '.cake'))

def nameKey(key):
    if isinstance(key, RawRSAPrivate):
        key = key.newPublic()
        key.thisown = 1
    packed = serializeKey(key)
    return shad_256(packed).digest()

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

def publicKey(keyid):
    asckeyid = rfc3548.b2a_base32(keyid)
    isfile = os.path.isfile
    pjoin = os.path.join
    for dir in path:
        testname = pjoin(dir, 'pubkeys', asckeyid)
        if isfile(testname):
            return deserializeKey(file(testname, 'r').read())
        elif isfile(testname + '.pubkey'):
            return deserializeKey(file(testname + '.pubkey', 'r').read())
    try:
        prvkey = privateKey(keyid)
        pubkey = prvkey.getPublic()
        pubkey.thisown = 1
        return pubkey
    except errors.BadPrivateKeyError:
        pass
    raise errors.BadPublicKeyError(keyid)

def privateKey(keyid):
    keyid = rfc3548.b2a_base32(keyid)
    isfile = os.path.isfile
    pjoin = os.path.join
    for dir in path:
        testname = pjoin(dir, 'prvkeys', keyid)
        if isfile(testname):
            return deserializeKey(file(testname, 'r').read())
        elif isfile(testname + '.prvkey'):
            return deserializeKey(file(testname + '.prvkey', 'r').read())
    raise errors.BadPrivateKeyError(keyid)
