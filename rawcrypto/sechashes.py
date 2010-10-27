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
   digestsize - The number of bytes in the hash function result.
   digest_size - Another name for digestsize
   block_size - Most hash functions are iterative.  They internally
                collect a block of information and run it, and the
                result from the last round through a compression
                functions to produce the next round's result.
                Normally, this is an implementation detail, but some
                meta-algorithms, like HMAC, need to know the size of
                this internal block in order to be secure.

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

from hashlib import sha256 as sha2_256
from hashlib import sha384 as sha2_384
from hashlib import sha512 as sha2_512
from hashlib import md5 as md5
from hashlib import sha1 as sha1

class _shad_wrapper(type):
    def __new__(mcs, name, bases, clsdct):
        (wrapped,) = bases
        clsdct['__slots__'] = ('__weakref__', '_wrapped')
        def cls_init(self, *args):
            self._wrapped = wrapped(*args)
        def cls_digest(self):
            return wrapped(self._wrapped.digest()).digest()
        def cls_hexdigest(self):
            return wrapped(self._wrapped.digest()).hexdigest()
        def cls_getattr(self, name):
            return getattr(self._wrapped, name)
        clsdct['__init__'] = cls_init
        clsdct['digest'] = cls_digest
        clsdct['hexdigest'] = cls_hexdigest
        clsdct['__getattr__'] = cls_getattr
        return type.__new__(mcs, name, (object,), clsdct)

class shad_256(sha2_256):
    """Double SHA - SHA2_256(SHA2_256(data))
Less susceptible to length extension attacks than SHA2_256 alone."""
    __metaclass__ = _shad_wrapper

class shad_384(sha2_384):
    """Double SHA - SHA2_384(SHA2_384(data))
Less susceptible to length extension attacks that SHA2_384 alone."""
    __metaclass__ = _shad_wrapper

class shad_512(sha2_512):
    """Double SHA - SHA2_512(SHA2_512(data))
Less susceptible to length extension attacks that SHA2_512 alone."""
    __metaclass__ = _shad_wrapper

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
