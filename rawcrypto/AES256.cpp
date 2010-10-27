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
#  pragma implementation "AES256.h"
#endif

#include "AES256.h"
#include "gladman-aes/aes.h"
#include "CompileTimeAssert.h"
#include <cstddef>

namespace eh {
namespace pract_crypto {

namespace {

inline ::aes_encrypt_ctx &as_enc_context(uint8_t *data)
{
   ::aes_encrypt_ctx *ctx = reinterpret_cast< ::aes_encrypt_ctx * >(data);
   return *ctx;
}

inline const ::aes_encrypt_ctx &as_enc_context(const uint8_t *data)
{
   const ::aes_encrypt_ctx *ctx =
      reinterpret_cast< const ::aes_encrypt_ctx * >(data);
   return *ctx;
}

inline ::aes_decrypt_ctx &as_dec_context(uint8_t *data)
{
   ::aes_decrypt_ctx *ctx = reinterpret_cast< ::aes_decrypt_ctx * >(data);
   return *ctx;
}

inline const ::aes_decrypt_ctx &as_dec_context(const uint8_t *data)
{
   const ::aes_decrypt_ctx *ctx =
      reinterpret_cast< const ::aes_decrypt_ctx * >(data);
   return *ctx;
}
}

void AES256::setKey(const void *key)
{
   STATIC_CHECK(sizeof(::aes_encrypt_ctx) <= sizeof(enc_context_.data),
                storage_union_is_too_small);
   STATIC_CHECK(sizeof(::aes_decrypt_ctx) <= sizeof(dec_context_.data),
                storage_union_is_too_small);
   STATIC_CHECK(offsetof(context_t, align) == offsetof(context_t, data[0]),
                alignment_must_be_the_same);
   aes_encrypt_key256(key, as_enc_context(enc_context_.data));
   aes_decrypt_key256(key, as_dec_context(dec_context_.data));
}

void AES256::encrypt(const void *indata, void *outdata) const
{
   aes_encrypt(indata, outdata, as_enc_context(enc_context_.data));
}

void AES256::decrypt(const void *indata, void *outdata) const
{
   aes_decrypt(indata, outdata, as_dec_context(dec_context_.data));
}

} // namespace pract_crypto
} // namespace eh
