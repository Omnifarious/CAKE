# CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
# Copyright (C) 2004  Eric M. Hopper  <hopper@omnifarious.org>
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
Copyright (C) 2004  Eric M. Hopper  <hopper@omnifarious.org>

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

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$Author$'[9:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from urlparse import urlparse as _urlparse
import time as _time
from cake.Parser import Parser as _Parser
import cake.keystuff as _keystuff
from cake.OutgoingTransport import OutgoingTransport as _OutTransport
from cake.LocationAssertion import LocationAssertion as _locassert
from cake.CAKENIPMessage import CAKENIPRequest as _CAKENIPRequest
import cake.db as _cdb
import itertools as _it
import sys

transport_factories = {}

def _mapfetch(fnamelst):
    return _it.imap(lambda x: file(x, 'rb').read(), fnamelst)

def _mapparse(fdatalst):
    parser = _Parser()
    return _it.imap(parser.parseStr, fdatalst)

def _timefilter(now, assertlst):
    return _it.ifilter(
        lambda x: (now >= x.starttime) and (now < x.expiretime),
        assertlst
        )

def _schemefilter(schemes, qryres):
    urlparse = _urlparse
    return _it.ifilter(lambda x: urlparse(x.msg.url)[0] in schemes, qryres)

def _chooseurl(a, b):
    if a is None:
        return b
    if b is None:
        return a
    val = cmp(a.starttime, b.starttime) or cmp(a.expiretime, b.expiretime)
    if val <= 0:
        return a
    else:
        return b

def validLocationAssertionsForKey(addr, now):
    """This is set later in the module."""
    addr = _keystuff.asKeyName(addr)
    prvkeynames = list(_cdb.fetchPrivateKeyNames())
    request = _CAKENIPRequest(addr, False, asserttypes = (1,),
                              relevantkeys = ([addr] + prvkeynames))
    assertfnames = _cdb.fetchAsserts(request)
    return _timefilter(now, _mapparse(_mapfetch(assertfnames)))

validLocationAssertionsForKey.__doc__ = \
"""Returns an iterator over all
%r objects with
recognized signatures and for which 'now' is between starttime and
expiretime.""" % (_locassert,)

def bestDestinationURL(addr, schemes=None, now=None):
    addr = _keystuff.asKeyName(addr)
    now = now or long(_time.time() * 1000L)
    asserts = validLocationAssertionsForKey(addr, now)
    if schemes is not None:
        asserts = _schemefilter(schemes, asserts)
    bestlocassert = reduce(_chooseurl, asserts, None)
    return bestlocassert and bestlocassert.msg.url

def _overrideableURLSearch(addr, scheme, now, force):
    addr = _keystuff.asKeyName(addr)
    ((now is None) and long(time.time() * 1000L)) or now
    if now is None:
        now = long(_time.time() * 1000L)
    besturl = force or bestDestinationURL(addr, scheme, now)

def transportForDestination(addr, scheme=None, now=None, hints=None):
    """This is set later in the module."""
    (besturl, urlparts) = _overrideableURLSearch(addr, scheme, now,
                                                 hints and hints.get('desturl',
                                                                     None))
    return transport_factories[urlparts[0]](besturl, hints)

transportForDestination.__doc__ = \
"""Return the best %r for a particular destination %r.

        addr -> %r of destination.
        scheme -> A URL scheme (like mailto: or http:), if None the
                  match isn't restricted to a particular scheme.
        now -> The time to use in filtering out currently irrelevant
               AssertionMessages by virtue of their start time or
               expire time.
        hints -> Hints from the socket.  Currently, only the 'desturl'
                 hint is recognized, and it overrides all searching
                 through AssertionMessages""" % (_OutTransport,
                                                 _keystuff.KeyName,
                                                 _keystuff.KeyName)

def URLForSource(addr, scheme, now=None, hints=None):
    return _overrideableURLSearch(addr, scheme, now,
                                  (hints and hints.get('srcurl', None)))

def _mod_init():
    import urlparse as mod_urlparse
    if 'mailto' not in mod_urlparse.uses_query:
        mod_urlparse.uses_query.append('mailto')
        mod_urlparse.clear_cache()

_mod_init()
