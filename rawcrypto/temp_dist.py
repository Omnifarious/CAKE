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

__version__ = '$Rev: 255 $'
__date__ = '$Date: 2004-06-23 14:21:56 -0700 (Wed, 23 Jun 2004) $'
__author__ = '$Author: hopper $'
__verinfo__ = {
    'URL': '$URL: https://svn.generalpresence.com:5131/cake/trunk/C++/pract_crypto/templates/pythoncake.py $',
    'Id': '$Id: pythoncake.py 255 2004-06-23 21:21:56Z hopper $'
    }

from distutils.core import setup, Extension

setup(name="_pract_crypto", version="1.0",
      ext_modules=[Extension("rawcrypto._pract_crypto",
                             ["SHA2_512.cpp", "SHA2_384.cpp", "SHA2_256.cpp",
                              "GMPInteger.cpp",
                              "RawRSAPrivate.cpp", "RawRSAPublic.cpp",
                              "namespacedocs.cpp",
                              "PRNG.cpp",
                              "AES256.cpp", "AES_CTR.cpp",
                              "gladman-aes/aescrypt.c",
                              "gladman-aes/aeskey.c",
                              "gladman-aes/aestab.c",
                              "pract_crypto_wrap.cxx", "mysha2.c"],
                             libraries=["gmp"],
                             include_dirs=["/sw/include"])])
