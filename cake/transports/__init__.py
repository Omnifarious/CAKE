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
import cake.db as _cdb
import itertools
import sys

def _fetchfile(fname):
    return file(fname, 'rb').read()

def _parsefile(fdata, p):
    result = p(fdata)
    return result

def _timetest(msg, now):
    return (now > msg.starttime) and (now <= msg.expiretime)

def _timefilter(qryres, now):
    parser = _Parser()
    mapi = itertools.imap(lambda x,pf=_parsefile,p=parser.parseStr: pf(x,p),
                          itertools.imap(_fetchfile, qryres))
    return itertools.ifilter(lambda x,tt=_timetest,n=now: tt(x,now), mapi)

def transportsForDestination(addr, scheme=None, now=None, hints=None):
    now = now or long(_time.time() * 1000L)
    prvkeynames = list(_cdb.fetchPrivateKeyNames())
    qryres = _cdb.fetchAsserts(
        _CAKENIPRequest(addr, False, asserttypes = (1,),
                        relevantkeys = ([addr] + prvkeynames))
        )
    curloc = None
    for am in _timefilter(qryres, now):
        if scheme and (scheme != _urlparse(am.url)[0]):
            continue
        if curloc is None:
            curloc = am
        elif curloc.starttime < am.starttime:
            curloc = am
        elif (curloc.starttime == am.starttime) and \
             (curloc.expiretime < am.expiretime):
            curloc = am
    return curloc

def _mod_init():
    import urlparse as mod_urlparse
    if 'mailto' not in mod_urlparse.uses_query:
        mod_urlparse.uses_query.append('mailto')
        mod_urlparse.clear_cache()

_mod_init()
