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
from weakref import WeakValueDictionary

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

_pubkeycache = WeakValueDictionary()

def publicKey(keyid):
    pubkey = _pubkeycache.get(keyid)
    if pubkey:
        assert nameKey(pubkey) == keyid
        return pubkey
    asckeyid = rfc3548.b2a_base32(keyid)
    isfile = os.path.isfile
    pjoin = os.path.join
    for dir in path:
        testname = pjoin(dir, 'pubkeys', asckeyid)
        if isfile(testname):
            pubkey = deserializeKey(file(testname, 'r').read())
        elif isfile(testname + '.pubkey'):
            pubkey = deserializeKey(file(testname + '.pubkey', 'r').read())
        if pubkey:
            if nameKey(pubkey) != keyid:
                raise BadKeyError(keyid, "Retrieved key %s from file %s and "\
                                  "the ID doesn't match the file name." % \
                                  (rfc3548.b2a_base32(nameKey(pubkey)),
                                   testname))
            break
    if not pubkey:
        try:
            prvkey = privateKey(keyid)
            pubkey = prvkey.getPublic()
            pubkey.thisown = 1
        except errors.BadPrivateKeyError:
            pass
    if pubkey:
        assert nameKey(pubkey) == keyid
        _pubkeycache[keyid] = pubkey
        return pubkey
    raise errors.BadPublicKeyError(keyid)

_privkeycache = WeakValueDictionary()

def privateKey(keyid):
    privkey = _privkeycache.get(keyid)
    if privkey:
        assert nameKey(privkey) == keyid
        return privkey
    asckeyid = rfc3548.b2a_base32(keyid)
    isfile = os.path.isfile
    pjoin = os.path.join
    for dir in path:
        testname = pjoin(dir, 'prvkeys', asckeyid)
        if isfile(testname):
            privkey = deserializeKey(file(testname, 'r').read())
        elif isfile(testname + '.prvkey'):
            privkey = deserializeKey(file(testname + '.prvkey', 'r').read())
        if privkey:
            if nameKey(privkey) != keyid:
                raise BadKeyError(keyid, "Retrieved key %s from file %s and "\
                                  "the ID doesn't match the file name." % \
                                  (rfc3548.b2a_base32(nameKey(privkey)),
                                   testname))
            break
    if privkey:
        assert nameKey(privkey) == keyid
        _privkeycache[keyid] = privkey
        return privkey
    raise errors.BadPrivateKeyError(keyid)
