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

__version__ = '$Rev$'[6:-2]
__date__ = '$Date$'[7:-2]
__author__ = '$Author$'[9:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

def _xorchars(a, b):
    return chr(ord(a) ^ ord(b))

class hmac:
    __slots__ = ('hashmod', 'hash', 'outerprefix',
                 'blocksize', 'digestsize', 'digest_size', 'internal_blocksize')
    def __init__(self, *args):
        if (len(args) < 1) or (len(args) > 2):
            raise TypeError("__init__() takes 2 or 3 arguments (%d given)" %
                            len(args) + 1)
        if len(args) == 1:
            if not isinstance(args[0], self.__class__):
                raise TypeError("__init__() with 2 arguments requires an " \
                                "instance of %s as the second argument." %
                                (self.__class__))
            other = args[0]
            self.hash = other.hash.copy()
            # START: Mass copying of member variables
            (self.hashmod, self.outerprefix, self.blocksize, self.digestsize,\
             self.digest_size, self.internal_blocksize) = \
             (other.hashmod, other.outerprefix, other.blocksize,\
              other.digestsize, other.digest_size, other.internal_blocksize)
            # END: Mass copying of member variables
        else:
            hashmod = args[0]
            key = args[1]
            self.hashmod = hashmod
            self.hash = (callable(hashmod) and hashmod()) or hashmod.new()
            digestsize = self.hash.digestsize
            blocksize = self.hash.internal_blocksize
            self.blocksize = self.hash.blocksize
            self.digestsize = digestsize
            self.digest_size = digestsize
            self.internal_blocksize = blocksize
            assert digestsize <= blocksize
            if len(key) > blocksize:
                keyhash = (callable(hashmod) and hashmod()) or hashmod.new()
                keyhash.update(key)
                key = keyhash.digest()
                keyhash = None
            if len(key) < blocksize:
                key += '\0' * (blocksize - len(key))
            innerprefix = ''.join(map(_xorchars, key, '\x36' * blocksize))
            self.outerprefix = ''.join(map(_xorchars, key, '\x5C' * blocksize))
            assert self.hash.internal_blocksize == len(innerprefix)
            self.hash.update(innerprefix)
    def copy(self):
        return self.__class__(self)
    def __initialdigesthash(self):
        hashmod = self.hashmod
        tmphash = (callable(hashmod) and hashmod()) or hashmod.new()
        assert tmphash.internal_blocksize == len(self.outerprefix)
        tmphash.update(self.outerprefix)
        tmphash.update(self.hash.digest())
        return tmphash
    def digest(self):
        return self.__initialdigesthash().digest()
    def hexdigest(self):
        return self.__initialdigesthash().hexdigest()
    def update(self, s):
        self.hash.update(s)

def _doTest():
    import md5
    class mymd5:
        __slots__ = ('md5')
        blocksize = 1
        digestsize = md5.digest_size
        digest_size = md5.digest_size
        internal_blocksize = 64
        def __init__(self):
            self.md5 = md5.new()
        def copy(self):
            n = self.__class__()
            n.md5 = self.md5.copy()
        def digest(self):
            return self.md5.digest()
        def hexdigest(self):
            return self.md5.hexdigest()
        def update(self, s):
            return self.md5.update(s)
    # Test vectors taken from RFC 2104
    h = hmac(mymd5, '\x0b' * 16)
    h.update("Hi There")
    assert h.hexdigest() == "9294727a3638bb1c13f48ef8158bfc9d"
    print "OK"
    h = hmac(mymd5, "Jefe")
    h.update("what do ya want for nothing?")
    assert h.hexdigest() == "750c783e6ab0b503eaa86e310a5db738"
    print "OK"
    h = hmac(mymd5, '\xaa' * 16)
    h.update('\xdd' * 50)
    assert h.hexdigest() == "56be34521d144c88dbb8c733f0e8b3f6"
    print "OK"

if __name__ == '__main__':
    _doTest()
