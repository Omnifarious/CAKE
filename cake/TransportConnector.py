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
from cake.CAKENIPMessage import CAKENIPRequest as _CAKENIPRequest
import cake.db as _cdb
import itertools
import sys

transport_factories = {}

def _mapfetch(fnamelst):
    return itertools.imap(lambda x: file(x, 'rb').read(), fnamelst)

def _mapparse(fdatalst):
    parser = _Parser()
    return itertools.imap(parser.parseStr, fdatalst)

def _timefilter(now, assertlst):
    return itertools.ifilter(
        lambda x: (now >= x.starttime) and (now < x.expiretime),
        assertlst
        )

def _schemefilter(schemes, qryres):
    urlparse = _urlparse
    return itertools.ifilter(lambda x: urlparse(x.msg.url)[0] in schemes, qryres)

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

def bestDestinationURL(addr, schemes=None, now=None):
    addr = _keystuff.asKeyName(addr)
    now = now or long(_time.time() * 1000L)
    prvkeynames = list(_cdb.fetchPrivateKeyNames())
    request = _CAKENIPRequest(addr, False, asserttypes = (1,),
                              relevantkeys = ([addr] + prvkeynames))
    assertfnames = _cdb.fetchAsserts(request)
    asserts = _timefilter(now, _mapparse(_mapfetch(assertfnames)))
    if schemes is not None:
        asserts = _schemefilter(schemes, asserts)
    return reduce(_chooseurl, asserts).msg.url

def transportForDestination(addr, scheme=None, now=None, hints=None):
    now = now or long(_time.time() * 1000L)
    besturl = hints.get('desturl', None) or bestDestinationURL(addr, scheme, now)
    urlparts = _urlparse(x.url)
    return transport_factories[urlparts[0]](besturl, urlparts, hints)

def _mod_init():
    import urlparse as mod_urlparse
    if 'mailto' not in mod_urlparse.uses_query:
        mod_urlparse.uses_query.append('mailto')
        mod_urlparse.clear_cache()

_mod_init()
