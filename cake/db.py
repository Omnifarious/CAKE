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
import rawcrypto.pubkey as _pubkey
from rawcrypto import shad_256
import os
import os.path
import errors
import config
import errno
import rfc3548
import re
from weakref import WeakValueDictionary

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

def checkName(key, msg="Type"):
    if isinstance(key, str) and (len(key) == 32):
        return key
    else:
        raise TypeError("%s must be a keyname, a 32 character string." % msg)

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
    # If it's in the cache, I'm done!
    if pubkey:
        # Make sure the impossible hasn't happened.
        assert nameKey(pubkey) == keyid
        # Houston, we have a key!
        return pubkey
    asckeyid = rfc3548.b2a_base32(keyid)
    BadKeyError = errors.BadKeyError
    # Try to load the key from all the places it could be in.
    for fname in config.pubKeyLocations(asckeyid):
        try:
            pubkey = deserializeKey(file(fname, 'rb').read())
        except:
            # Assume an error in loading just means I can't get it from there,
            # and move on to the next one.
            pass
        else:
            # If loaded key's name doesn't match filename, complain.
            if nameKey(pubkey) != keyid:
                raise BadKeyError(keyid, "Retrieved key %s from file %s and "\
                                  "the ID doesn't match the file name." % \
                                  (rfc3548.b2a_base32(nameKey(pubkey)),
                                   fname))
            # I've found a key, stop looking.
            break
    # If I still wasn't able to find a public key, try to create one from a
    # private key that we do have.
    if not pubkey:
        try:
            prvkey = privateKey(keyid)
            pubkey = prvkey.publicKey()
            pubkey.thisown = 1
            # If I don't have a private key by the right name, ignore the error
            # since the caller was looking for a public key, not a private key.
        except errors.BadPrivateKeyError:
            pass
    if not pubkey:
        # Still no public key?  Complain!
        raise errors.BadPublicKeyError(keyid)
    # Make sure there haven't been any horrible errors in which I have a key
    # who's name doesn't match the one I'm looking for.  Should be impossible.
    assert nameKey(pubkey) == keyid
    _pubkeycache[keyid] = pubkey
    return pubkey

_privkeycache = WeakValueDictionary()

def privateKey(keyid):
    privkey = _privkeycache.get(keyid)
    # If it's in the cache, I'm done!
    if privkey:
        # Assert that the impossible hasn't happened.
        assert nameKey(privkey) == keyid
        # Houston, we have a key!
        return privkey
    asckeyid = rfc3548.b2a_base32(keyid)
    BadKeyError = errors.BadKeyError
    # Try to load the key from all the places it could be in.
    for fname in config.privKeyLocations(asckeyid):
        try:
            privkey = deserializeKey(file(fname, 'rb').read())
        except:
            # Assume an error in loading just means I can't get it from there,
            # and move on to the next one.
            pass
        else:
            # If loaded key's name doesn't match filename, complain.
            if nameKey(privkey) != keyid:
                raise BadKeyError(keyid, "Retrieved key %s from file %s and "\
                                  "the ID doesn't match the file name." % \
                                  (rfc3548.b2a_base32(nameKey(privkey)),
                                   testname))
            # I've found a key, stop looking.
            break
    # If I didn't find a private key, complain.
    if not privkey:
        raise errors.BadPrivateKeyError(keyid)
    # Make sure there haven't been any horrible errors in which I have a key
    # who's name doesn't match the one I'm looking for.  Should be impossible.
    assert nameKey(privkey) == keyid
    _privkeycache[keyid] = privkey
    return privkey

def addKey(key):
    namek = nameKey(key)
    asckeyname = rfc3548.b2a_base32(namek)
    if isinstance(key, _pubkey.PublicKey):
        keyfile = config.newPubKeyLocation(asckeyname)
    elif isinstance(key, _pubkey.PrivateKey):
        keyfile = config.newPrivKeyLocation(asckeyname)
    else:
        raise TypeError("Unknown key type: %r" % key)
    try:
        infiledata = file(keyfile, 'rb').read()
    except:
        pass
    else:
        filekey = deserializeKey(infiledata)
        if nameKey(filekey) != namek:
            os.unlink(keyfile)
        elif infiledata != serializeKey(key):
            raise AssertionError("The impossible has happened!  Two different"
                                 " keys with the same name!")
        else:
            # No need to write the file if it already has what it's supposed to.
            return
    file(keyfile, 'wb').write(serializeKey(key))

def addAssert(asrt, asrtmsg = None):
    from AssertionMessage import AssertionMessage as asrt_t
    from rawcrypto import sha2_256
    from rfc3548 import b2a_base32 as b2a_32
    from longconvert import packl
    if not isinstance(asrt, asrt_t):
        raise TypeError("asrt must be of type %r" % asrt_t)
    if not asrtmsg:
        from Generator import Generator as _gen
        asrtmsg = ''.join(_gen(asrt))
    elif not isinstance(asrtmsg, str):
        asrtmsg = ''.join(asrtmsg)
    if not isinstance(asrtmsg, str):
        raise TypeError("asrtmsg must be of type %r" % str)
    asrthash = sha2_256(asrtmsg).digest()
    asrtname = b2a_32(asrthash) + '.asrt'
    loclist = [('signed', b2a_32(asrt.assertername), asrtname)]
    for about in asrt.getKeyNamesAbout():
        loclist.append(('about', b2a_32(about), asrtname))
    loclist.append(('type', b2a_32(packl(asrt.msg_type, 5)), asrtname))
    loclist = config.newAssertLocations(loclist)
    baseloc = loclist.pop()
    try:
        oldcontents = file(baseloc, 'rb').read()
    except:
        oldcontents = None
        pass
    else:
        if oldcontents != asrtmsg:
            if sha2_256(oldcontents).digest() == asrthash:
                raise AssertionError("The impossible has happened!  Two "
                                     "different AssertionMessages with the "
                                     "same hash!")
            else:
                os.unlink(baseloc)
                oldcontents = None
        else:
            oldcontents = asrtmsg
    if not oldcontents:
        file(baseloc, 'wb').write(asrtmsg)
    for diritem in loclist:
        try:
            os.unlink(diritem)
        except:
            pass
        os.link(baseloc, diritem)

import re
asrtfile_re = re.compile('^[a-zA-Z0-9]*\.asrt$')

def fetchAsserts(cnr):
    from rfc3548 import b2a_base32 as b2a_32
    from longconvert import packl
    import os
    import os.path
    isfile = os.path.isfile
    pjoin = os.path.join
    asckeyname = b2a_32(cnr.keyname)
    if cnr.bykey:
        loclist = (('signed', asckeyname),)
    else:
        loclist = (('about', asckeyname),)
    asrtlist = {}
    for loclist in config.combineAssertLocations(loclist):
        try:
            curlist = filter(lambda x, r=asrtfile_re: r.match(x) is not None,
                             os.listdir(loclist[0]))
            for fname in curlist:
                asrtlist[fname] = asrtlist.get(fname, loclist[0])
        except OSError, e:
            pass
    if cnr.bykey:
        loclist = map(lambda x, c=b2a_32: ('about', c(x)), cnr.relevantkeys)
    else:
        loclist = map(lambda x, c=b2a_32: ('signed', c(x)), cnr.relevantkeys)
    filteredlist = ((len(loclist) <= 0) and asrtlist) or {}
    for loclist in config.combineAssertLocations(loclist):
        for path in loclist:
            for asrt in asrtlist.keys():
                if isfile(pjoin(path, asrt)):
                    filteredlist[asrt] = asrtlist[asrt]
                    del asrtlist[asrt]
            if len(asrtlist) <= 0:
                break
        if len(asrtlist) <= 0:
            break
    asrtlist = filteredlist
    loclist = map(lambda x, p=packl, c=b2a_32: ('type', c(p(x, 5))),
                  cnr.asserttypes)
    filteredlist = ((len(loclist) <= 0) and asrtlist) or {}
    for loclist in config.combineAssertLocations(loclist):
        for path in loclist:
            for asrt in asrtlist.keys():
                if isfile(pjoin(path, asrt)):
                    filteredlist[asrt] = asrtlist[asrt]
                    del asrtlist[asrt]
            if len(asrtlist) <= 0:
                break
        if len(asrtlist) <= 0:
            break
    asrtlist = map(lambda x, p=pjoin, f=filteredlist: p(f[x], x),
                   filteredlist.iterkeys())
    filteredlist = None
    return asrtlist

def fetchPrivateKeyNames():
    names = {}
    osp = os.path
    fnamestr = '<fname>'
    fnamestr_esc = re.escape(fnamestr)
    for p in config.privKeyLocations(fnamestr):
        dr = osp.dirname(p)
        if dr == '':
            dr = '.'
        fname = osp.basename(p)
        fname = re.escape(fname)
        fname = fname.replace(fnamestr_esc, '(?P<keyname>[A-Za-z0-7]{52})')
        fnamere = re.compile('^' + fname + '$')
        for dfname in os.listdir(dr):
            m = fnamere.match(dfname)
            if m:
                keyname = rfc3548.a2b_base32(m.group('keyname'))
                names[keyname] = osp.join(dr, dfname)
    return names.keys()
