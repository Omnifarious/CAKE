# This file is part of BirthdayCAKE - Key Addressed Crypto
# Encapsulation reference protocol implementation
#
# Copyright 2003-2010  Eric M. Hopper  <hopper@omnifarious.org>
#
# BirthdayCAKE is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.  BirthdayCAKE is distributed in the
# hope that it will be useful, but WITHOUT ANY WARRANTY; without even
# the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
# PURPOSE.  See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with BirthdayCAKE.  If not, see <http://www.gnu.org/licenses/>.

# Handle names in import statements the way they were meant to be.
from __future__ import absolute_import

try:
    intern
except NameError:
    from sys import intern

__copyright__ = intern(
    """This file is part of BirthdayCAKE - Key Addressed Crypto
Encapsulation reference protocol implementation

Copyright 2003-2010  Eric M. Hopper  <hopper@omnifarious.org>

BirthdayCAKE is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.  BirthdayCAKE is distributed in the
hope that it will be useful, but WITHOUT ANY WARRANTY; without even
the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE.  See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with BirthdayCAKE.  If not, see <http://www.gnu.org/licenses/>.""")

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$AuthorEmail$'[14:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from cake.types import longconvert
from cake import keystuff as _keystuff
from cake.types import keys as _keys
import rawcrypto.pubkey as _pubkey
import os
import os.path
from cake import errors
from cake import config
import errno
import rfc3548
import re
from weakref import WeakValueDictionary

_pubkeycache = WeakValueDictionary()

def publicKey(keyid, no_disk_access = False):
    keyid = _keystuff.KeyName(keyid)
    pubkey = _pubkeycache.get(keyid.rawName())
    # If it's in the cache, I'm done!
    if pubkey:
        # Make sure the impossible hasn't happened.
        assert _keystuff.KeyName(pubkey) == keyid
        # Houston, we have a key!
        return pubkey
    BadKeyError = errors.BadKeyError
    asckeyid = keyid.printableName()
    if no_disk_access:
        raise BadKeyError(keyid, "Key %s is not directly in memory and "\
                          "no_disk_access was specified.." % (asckeyid,))
    # Try to load the key from all the places it could be in.
    for fname in config.pubKeyLocations(asckeyid):
        try:
            pubkey = _keys.bytes_as_key(file(fname, 'rb').read())
        except:
            # Assume an error in loading just means I can't get it from there,
            # and move on to the next one.
            pass
        else:
            # If loaded key's name doesn't match filename, complain.
            if _keystuff.KeyName(pubkey) != keyid:
                raise BadKeyError(keyid, "Retrieved key %s from file %s and "\
                                  "the ID doesn't match the file name." % \
                                  (_keystuff.KeyName(pubkey).printableName(),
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
    assert _keystuff.KeyName(pubkey) == keyid
    _pubkeycache[keyid.rawName()] = pubkey
    return pubkey

_privkeycache = WeakValueDictionary()

def privateKey(keyid, no_disk_access = False):
    keyid = _keystuff.KeyName(keyid)
    privkey = _privkeycache.get(keyid.rawName())
    # If it's in the cache, I'm done!
    if privkey:
        # Assert that the impossible hasn't happened.
        assert _keystuff.KeyName(privkey) == keyid
        # Houston, we have a key!
        return privkey
    asckeyid = keyid.printableName()
    BadKeyError = errors.BadKeyError
    if no_disk_access:
        raise BadKeyError(keyid, "Key %s is not directly in memory and "\
                          "no_disk_access was specified.." % (asckeyid,))
    # Try to load the key from all the places it could be in.
    for fname in config.privKeyLocations(asckeyid):
        try:
            privkey = _keys.bytes_as_key(file(fname, 'rb').read())
        except:
            # Assume an error in loading just means I can't get it from there,
            # and move on to the next one.
            pass
        else:
            # If loaded key's name doesn't match filename, complain.
            if _keystuff.KeyName(privkey) != keyid:
                raise BadKeyError(keyid, "Retrieved key %s from file %s and "\
                                  "the ID doesn't match the file name." % \
                                  (_keystuff.KeyName(privkey).printableName(),
                                   fname))
            # I've found a key, stop looking.
            break
    # If I didn't find a private key, complain.
    if not privkey:
        raise errors.BadPrivateKeyError(keyid)
    # Make sure there haven't been any horrible errors in which I have a key
    # who's name doesn't match the one I'm looking for.  Should be impossible.
    assert _keystuff.KeyName(privkey) == keyid
    _privkeycache[keyid.rawName()] = privkey
    return privkey

def addKeyOnlyToCache(key):
    namek = _keystuff.KeyName(key)
    if isinstance(key, _pubkey.PublicKey):
        _pubkeycache[namek.rawName()] = key
    elif isinstance(key, _pubkey.PrivateKey):
        _privkeycache[namek.rawName()] = key
    else:
        raise TypeError("Unknown key type: %r" % key.__class__)

def addKey(key):
    namek = _keystuff.KeyName(key)
    asckeyname = namek.printableName()
    if isinstance(key, _pubkey.PublicKey):
        keyfile = config.newPubKeyLocation(asckeyname)
    elif isinstance(key, _pubkey.PrivateKey):
        keyfile = config.newPrivKeyLocation(asckeyname)
    else:
        raise TypeError("Unknown key type: %r" % key.__class__)
    try:
        infiledata = file(keyfile, 'rb').read()
    except:
        pass
    else:
        filekey = _keys.bytes_as_key(infiledata)
        if keystuf.KeyName(filekey) != namek:
            os.unlink(keyfile)
        elif infiledata != _keys.key_as_bytes(key):
            raise AssertionError("The impossibly improbable has happened!  Two "
                                 "different keys with the same name!")
        else:
            # No need to write the file if it already has what it's supposed to.
            return
    file(keyfile, 'wb').write(_keys.key_as_bytes(key))

def addAssert(asrt, asrtmsg = None):
    from AssertionMessage import AssertionMessage as asrt_t
    from rawcrypto import sha2_256
    from rfc3548 import b2a_base32 as b2a_32
    from .types.longconvert import packl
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
    from .types.longconvert import packl
    import os
    import os.path
    isfile = os.path.isfile
    pjoin = os.path.join
    asckeyname = cnr.keyname.printableName()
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
        loclist = map(lambda x: ('about', x.printableName()), cnr.relevantkeys)
    else:
        loclist = map(lambda x: ('signed', x.printableName()), cnr.relevantkeys)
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
    loclist = map(lambda x, p=packl, c=rfc3548.b2a_base32: ('type', c(p(x, 5))),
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
