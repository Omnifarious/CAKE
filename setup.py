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
__author__ = '$Author$'[9:-2]
__verinfo__ = {
    'URL': '$URL$',
    'Id': '$Id$'
    }

from distutils.core import setup, Extension
from distutils import sysconfig as _sysconf
import os.path as _osp

VERSION = "1.0"
incdir = _osp.join(_sysconf.PREFIX, 'include')
libdir = _osp.join(_sysconf.PREFIX, 'lib')
setup(name="pract_crypto", version=VERSION,
      ext_modules=[Extension("rawcrypto.pract_crypto",
                             ["rawcrypto/GMPInteger.cpp",
                              "rawcrypto/RawRSAPrivate.cpp",
                              "rawcrypto/RawRSAPublic.cpp",
                              "rawcrypto/namespacedocs.cpp",
                              "rawcrypto/PRNG.cpp",
                              "rawcrypto/AES256.cpp", "rawcrypto/AES_CTR.cpp",
                              "rawcrypto/gladman-aes/aescrypt.c",
                              "rawcrypto/gladman-aes/aeskey.c",
                              "rawcrypto/gladman-aes/aestab.c",
                              "rawcrypto/pract_crypto_boost.cpp"],
                             libraries=["gmp", "boost_python"],
                             include_dirs=[incdir],
                             library_dirs=[libdir])])
