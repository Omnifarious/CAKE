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

def checkMaxBits(bits, strval):
    bytes = bits // 8 + 1
    lens = len(strval)
    return lens <= bytes
##     if lens <= bytes:
##         return 1
##     else:
##         if lens > (bytes + 1):
##             return 0
##         else:
##             remainbits = bits % 8
##             if (ord(strval[0]) >> remainbits) != 0:
##                 return 0
##             else:
##                 return 1

class AsymmetricKey(object):
    pass

class PublicKey(AsymmetricKey):
    def checkSignature(self, msgdata, sigdata):
        if not isinstance(msgdata, ''.__class__):
            raise TypeError('msgdata must be a string.')
        if not isinstance(sigdata, ''.__class__):
            raise TypeError('sigdata must be a string.')
        maxmdbits = self.maxmsgdatabits
        if not checkMaxBits(maxmdbits, msgdata):
            raise TypeError('msgdata must be less than %d bits' \
                            % maxmdbits)
        maxsdbits = self.maxsigdatabits
        if not checkMaxBits(maxsdbits, sigdata):
            raise TypeError('sigdata must be less than %d bits' \
                            % maxsdbits)
        return self._checkSignature(msgdata, sigdata)
    def encryptData(self, data):
        if not isinstance(data, ''.__class__):
            raise TypeError('sigdata must be a string.')
        maxencbits = self.maxencryptbits
        if not checkMaxBits(maxencbits, data):
            raise TypeError('data must be less than %d bits' \
                            % maxencbits)
        return self._encryptData(data)
    def serialize(self):
        raise NotImplementedError(self.__class__.__name__,
                                  'PublicKey.serialize')
    def _checkSignature(self, msgdata, sigdata):
        raise NotImplementedError(self.__class__.__name__,
                                  'PublicKey._checkSignature')
    def _encryptData(self, data):
        raise NotImplementedError(self.__class__.__name__,
                                  'PublicKey._encryptData')

class PrivateKey(AsymmetricKey):
    def createSignature(self, msgdata):
        if not isinstance(msgdata, ''.__class__):
            raise TypeError('sigdata must be a string.')
        maxmdbits = self.maxmsgdatabits
        if not checkMaxBits(maxmdbits, msgdata):
            raise TypeError('msgdata must be less than %d bits' \
                            % maxmdbits)
        return self._createSignature(msgdata)
    def decryptData(self, data):
        if not isinstance(data, ''.__class__):
            raise TypeError('sigdata must be a string.')
        maxdecbits = self.maxdecryptbits
        if not checkMaxBits(maxdecbits, data):
            raise TypeError('data must be less than %d bits' \
                            % maxdecbits)
        return self._decryptData(data)
    def serialize(self):
        raise NotImplementedError(self.__class__.__name__,
                                  'PrivateKey.serialize')
    def publicKey(self):
        raise NotImplementedError(self.__class__.__name__,
                                  'PrivateKey.publicKey')

    def _createSignature(self, msgdata):
        raise NotImplementedError(self.__class__.__name__,
                                  'PrivateKey._checkSignature')

    def _decryptData(self, data):
        raise NotImplementedError(self.__class__.__name__,
                                  'PrivateKey._encryptData')
