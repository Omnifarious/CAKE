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

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#ifdef __GNUG__
#  pragma implementation "SHA2_512.h"
#endif

#include "SHA2_512.h"
#include "CompileTimeAssert.h"
#include "sha2.h"
#include <cstddef>

namespace eh {
namespace pract_crypto {

namespace {
inline ::SHA512_CTX *as_CTX(uint8_t *data)
{
   return reinterpret_cast< ::SHA512_CTX *>(data);
}
}

using ::std::size_t;

SHA2_512::SHA2_512()
{
   STATIC_CHECK(sizeof(::SHA512_CTX) <= sizeof(storage.data),
                storage_union_is_too_small);
   STATIC_CHECK(offsetof(storage_t, align) == offsetof(storage_t, data[0]),
                alignment_must_be_the_same);
   ::SHA512_Init(as_CTX(storage.data));
}

SHA2_512::SHA2_512(const uint8_t *data, size_t len)
{
   STATIC_CHECK(sizeof(::SHA512_CTX) <= sizeof(storage.data),
                storage_union_is_too_small);
   STATIC_CHECK(offsetof(storage_t, align) == offsetof(storage_t, data[0]),
                alignment_must_be_the_same);
   ::SHA512_Init(as_CTX(storage.data));
   SHA512_Update(as_CTX(storage.data), data, len);
}

void SHA2_512::update(const uint8_t *data, size_t len)
{
   SHA512_Update(as_CTX(storage.data), data, len);
}

const octet_string SHA2_512::getDigest() const
{
   uint8_t result[SHA512_DIGEST_LENGTH];
   ::SHA512_CTX context(*(reinterpret_cast<const ::SHA512_CTX *>(storage.data)));
   SHA512_Final(result, &context);
   return octet_string(result, result + SHA512_DIGEST_LENGTH);
}

const octet_string SHA2_512::getHexDigest() const
{
   char result[SHA512_DIGEST_STRING_LENGTH];
   ::SHA512_CTX context(*(reinterpret_cast<const ::SHA512_CTX *>(storage.data)));
   SHA512_End(&context, result);
   return octet_string(result, result + SHA512_DIGEST_STRING_LENGTH - 1);
}

} // namespace pract_crypto
} // namespace eh
