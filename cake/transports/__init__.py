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

__version__ = '$Rev$'
__date__ = '$Date$'
__author__ = '$Author$'
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from urlparse import urlparse as _urlparse
import time as _time
from cake.Parser import Parser as _Parser
from cake.CAKENIPMessage import CAKENIPRequest as _CAKENIPRequest
import itertools

def _timefilter(qryres, now):
    parser = _Parser()
    mapi = itertools.imap(lambda x, p = parser.parseStr: (x,p(x)), qryres)
    timefilter = lambda x,n=now:
        (now < x[1].starttime) and (now >= x[1].expire)
    return itertools.ifilter(timefilter, mapi)

def transportsForDestinations(destknames, scheme=None, now=None, hints=None):
    now = now or long(_time.time() * 1000L)
    addrmap = dict()
    prvkeynames = list(_cdb.fetchPrivateKeyNames())
    for addr in destknames:
        qryres = _cdb.fetchAsserts(
            _CAKENIPRequest(addr, False, asserttypes = (1,),
                            relevantkeys = ([addr] + prvkeynames))
            )
        for am in _timefilter(qryres, now):
            if scheme and (scheme != _urlparse(url)[0]):
                continue
            if not addrmap.has_key(url):
                addrmap[url] = [(addr, start, expire)]
            else:
                addrmap[url].append((addr, start, expire))

def _mod_init():
    import urlparse as mod_urlparse
    if 'mailto' not in mod_urlparse.uses_query:
        mod_urlparse.uses_query.append('mailto')
        mod_urlparse.clear_cache()

_mod_init()
