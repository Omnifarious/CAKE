__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

import longconvert
import rawcrypto.pubkey as _pubkey
from rawcrypto import shad_256
import os
import os.path
import errors
import rfc3548

path = [ os.path.abspath('.') ]
if os.environ.get('HOME'):
    path.append(os.path.join(os.environ['HOME'], '.cake'))

def nameKey(key):
    if isinstance(key, _pubkey.PrivateKey):
        key = key.publicKey()
    packed = serializeKey(key)
    return shad_256(packed).digest()

def serializeKey(key):
    return longconvert.packcount(key.keytype) + key.serialize()

def deserializeKey(keydat):
    import rawcrypto.rsapubkey as _rsapubkey
    (keytype, keydat) = longconvert.unpackcount(keydat)
    if keytype == 0:
        return _rsapubkey.PublicKey.deserialize(keydat)
    elif keytype == 2:
        return _rsapubkey.PrivateKey.deserialize(keydat)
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
