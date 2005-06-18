#ifndef _EHCRYPT_SHA2_384_H_  // -*-c++-*-

/* CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
 * Copyright (C) 2003 Eric M. Hopper <hopper@omnifarious.org>
 *
 *   This program is free software; you can redistribute it and/or modify it
 *   under the terms of the GNU Lesser General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or (at your
 *   option) any later version.
 *
 *   This program is distributed in the hope that it will be useful, but WITHOUT
 *   ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 *   FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 *   License for more details.
 *
 *   You should have received a copy of the GNU Lesser General Public License
 *   along with this program; if not, write to the Free Software Foundation,
 *   Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */

#define _EHCRYPT_SHA2_384_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "cryptotypes.h"
#include <stdint.h>
#include <cstddef>

namespace eh {
namespace pract_crypto {

class SHA2_384
{
 public:
   SHA2_384();
   SHA2_384(const uint8_t *data, ::std::size_t len);
   ~SHA2_384() {  }

   void update(const uint8_t *data, ::std::size_t len);
   const octet_string getDigest() const;
   const octet_string getHexDigest() const;

   static ::std::size_t digestSize() { return 48; }
   static ::std::size_t internalBlockSize() { return 128; }

 private:
   // Yes, this is ugly.
   union storage_t {
      uint64_t align;
      uint8_t data[sizeof(uint64_t) * 8 +
                   sizeof(uint64_t) * 2 +
                   sizeof(uint8_t) * 128 +
                   8];
   } storage;
};

} // namespace pract_crypto
} // namespace eh

#endif
