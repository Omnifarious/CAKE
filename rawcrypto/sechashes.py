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

"""This module provides a set of classes for various secure hash
functions.  It brings all the secure hash functions together 'under
one roof' and wraps them all in a standard interface.

Here is the standard interface for a hash class:

Class constants:
   blocksize - Should always be one.  Supposedly, if this isn't one,
               the hash function will only accept string updates that
               are a multiple of this size.
   digestsize - The number of bytes in the hash function result.
   digest_size - Another name for digestsize
   internal_blocksize - Most hash functions are iterative.  They
                        internally collect a block of information and
                        run it, and the result from the last round
                        through a compression functions to produce the
                        next round's result.  Normally, this is an
                        implementation detail, but some
                        meta-algorithms, like HMAC, need to know the
                        size of this internal block in order to be
                        secure.

Class member functions:
   copy - Produce a copy of the hash object, including the hash function state.
   digest - Get the current hash function result.
   hexdigest - The hex string encoding of digest()
   update(s) - Add the string 's' to the text being hashed.

You can look in 'hashdict' in this module for a dictionary of hash
function names and the corresponding classes."""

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

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$Author$'[9:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from sha2_256 import sha2_256
from sha2_384 import sha2_384
from sha2_512 import sha2_512

class shad_256(sha2_256):
    """Double SHA - SHA2_256(SHA2_256(data))
Less susceptible to various attacks that SHA2_256 alone."""
    def digest(self):
        return sha2_256(sha2_256.digest(self)).digest()
    def hexdigest(self):
        return sha2_256(sha2_256.digest(self)).hexdigest()

class shad_384(sha2_384):
    """Double SHA - SHA2_384(SHA2_384(data))
Less susceptible to various attacks that SHA2_384 alone."""
    def digest(self):
        return sha2_384(sha2_384.digest(self)).digest()
    def hexdigest(self):
        return sha2_384(sha2_384.digest(self)).hexdigest()

class shad_512(sha2_512):
    """Double SHA - SHA2_512(SHA2_512(data))
Less susceptible to various attacks that SHA2_512 alone."""
    def digest(self):
        return sha2_512(sha2_512.digest(self)).digest()
    def hexdigest(self):
        return sha2_512(sha2_512.digest(self)).hexdigest()

class md5(object):
    """The venerable and vulnerable MD5 algorithm.
A wrapper around Python's built-in md5 module."""
    import md5 as _md5
    __slots__ = ('md5', '__weakref__')
    blocksize = 1
    digestsize = _md5.digest_size
    digest_size = _md5.digest_size
    internal_blocksize = 64
    def __init__(self, s = None):
        if s:
            self.md5 = md5._md5.new(s)
        else:
            self.md5 = md5._md5.new()
    def copy(self):
        n = self.__class__()
        n.md5 = self.md5.copy()
        return n
    def digest(self):
        return self.md5.digest()
    def hexdigest(self):
        return self.md5.hexdigest()
    def update(self, s):
        return self.md5.update(s)

class sha1(object):
    """The SHA1 algorithm.
A wrapper around Python's built-in sha module."""
    import sha as _sha1
    __slots__ = ('sha1', '__weakref__')
    blocksize = _sha1.blocksize
    digestsize = _sha1.digestsize
    digest_size = _sha1.digest_size
    internal_blocksize = 64
    def __init__(self, s = None):
        if s:
            self.sha1 = sha1._sha1.new(s)
        else:
            self.sha1 = sha1._sha1.new()
    def copy(self):
        n = self.__class__()
        n.sha1 = self.sha1.copy()
        return n
    def digest(self):
        return self.sha1.digest()
    def hexdigest(self):
        return self.sha1.hexdigest()
    def update(self, s):
        return self.sha1.update(s)

hashdict = {
    'sha2_256': sha2_256,
    'sha2_384': sha2_384,
    'sha2_512': sha2_512,
    'shad_256': shad_256,
    'shad_384': shad_384,
    'shad_512': shad_512,
    'md5': md5,
    'sha1': sha1
    }
