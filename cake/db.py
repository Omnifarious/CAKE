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
    privkey = None
    if isinstance(key, _pubkey.PrivateKey):
        privkey = key
        key = key.publicKey()
    packed = serializeKey(key)
    name = shad_256(packed).digest()
    if privkey:
        _privkeycache[name] = privkey
    _pubkeycache[name] = key
    return name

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
                BadKeyError = errors.BadKeyError
                raise BadKeyError(keyid, "Retrieved key %s from file %s and "\
                                  "the ID doesn't match the file name." % \
                                  (rfc3548.b2a_base32(nameKey(pubkey)),
                                   testname))
            break
    if not pubkey:
        try:
            prvkey = privateKey(keyid)
            pubkey = prvkey.publicKey()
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
                BadKeyError = errors.BadKeyError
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
