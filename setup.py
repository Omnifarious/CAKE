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

from setuptools import setup, Extension
from distutils import sysconfig as _sysconf
import os.path as _osp

VERSION = "0.1"
incdir = _osp.join(_sysconf.PREFIX, 'include')
libdir = _osp.join(_sysconf.PREFIX, 'lib')
long_desc = """
BirthdayCAKE is the Python reference implementation of the CAKE
protocol.

The CAKE protocol is intended as a general purpose protocol that fits
somewhere in the presentation, session and/or transport layers of the
OSI model.

All messages in the CAKE protocol are addressed to 'capabilities'
owned by public keys.  All messages are also encrypted to the
destination public key and integrity protected..

For a more complete description of the protocol as well as information
on the motiviation for creating it, visit http://www.cakem.net/
"""

setup(name="BirthdayCAKE", version=VERSION,
      author="Eric Hopper",
      author_email="hopper@omnifarious.org",
      url="http://www.cakem.net/",
      license="GPLv3+",
      description="The Python reference implementation of the CAKE protocol.",
      long_description=long_desc,
      classifiers=[
        "License :: OSI Approved :: GNU General Public License (GPL)",
        "Development Status :: 2 - Pre-Alpha",
        "Intended Audience :: Developers",
        "Operating System :: MacOS :: MacOS X",
        "Operating System :: POSIX :: Linux",
        "Programming Language :: C++",
        "Programming Language :: C",
        "Programming Language :: Python",
        "Topic :: Internet",
        "Topic :: Software Development :: Libraries",
        "Topic :: Security :: Cryptography",
        "Topic :: System :: Networking"],
      setup_requires=['Python >=2.7, <3.0'],
      namespace_packages=['cake'],
      packages=['cake', 'cake.types', 'cake.BinGenerators', 'rawcrypto'],
      py_modules=['cakeutils', 'imapssl', 'rfc3548'],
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
                             include_dirs=[incdir, 'rawcrypto'],
                             library_dirs=[libdir])])
