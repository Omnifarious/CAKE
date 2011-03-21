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

import os
import os.path
import errno

path = [ os.path.abspath('.') ]
if os.environ.has_key('HOME'):
    path.append(os.path.join(os.path.abspath(os.environ['HOME']), '.cake'))

defaultnew = path[-1]

def pubKeyLocations(name):
    pjoin = os.path.join
    nameext = name + '.pubkey'
    for p in path:
        yield pjoin(p, 'pubkeys', nameext)
        yield pjoin(p, 'pubkeys', name)

def privKeyLocations(name):
    pjoin = os.path.join
    nameext = name + '.prvkey'
    for p in path:
        yield pjoin(p, 'prvkeys', nameext)
        yield pjoin(p, 'prvkeys', name)

def newPubKeyLocation(name):
    return os.path.join(defaultnew, 'pubkeys', name + '.pubkey')

def newPrivKeyLocation(name):
    return os.path.join(defaultnew, 'prvkeys', name + '.prvkey')

def combineAssertLocations(nameseq):
    pjoin = os.path.join
    if not (isinstance(nameseq, tuple) or isinstance(nameseq, list)):
        nameseq = tuple(nameseq)
    for p in path:
        retlist = list()
        for name in nameseq:
            nametuple = tuple(name)
            retlist.append(pjoin(p, 'asserts', *nametuple))
        yield retlist

import errno

def _makepath(p, mode = 0775):
    if p == '':
        return
    try:
        os.mkdir(p)
    except OSError, e:
        if e.errno == errno.EEXIST:
            return
        elif e.errno == errno.ENOENT:
            _makepath(os.path.dirname(p))
            os.mkdir(p)
        else:
            raise
    os.chmod(p, mode)

def newAssertLocations(nameseq):
    pjoin = os.path.join
    dirname = os.path.dirname
    p = defaultnew
    retlist = list()
    for name in nameseq:
        nametuple = tuple(name)
        fullname = pjoin(p, 'asserts', *nametuple)
        retlist.append(fullname)
        _makepath(dirname(fullname))
    return retlist

from .errors import SetupError

def _mk_onecakedir(d):
    try:
        _makepath(d, 0700)
    except EnvironmentError, e:
        raise SetupError(e)

def setup():
    opath = os.path
    pjoin = opath.join
    cakehome = defaultnew
    _mk_onecakedir(cakehome)
    _mk_onecakedir(pjoin(cakehome, 'prvkeys'))
    _mk_onecakedir(pjoin(cakehome, 'pubkeys'))
    _mk_onecakedir(pjoin(cakehome, 'asserts'))

setup()
