#ifndef _EHCRYPT_AES256_H_  // -*-c++-*-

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

#define _EHCRYPT_AES256_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include <stdint.h>

namespace eh {
namespace pract_crypto {

class AES256
{
 public:
   enum {
      blocksize = 16,  //!< Algorithm blocksize in bytes as a compile time constant.
      keysize = 32 //!< Algorithm keysize in bytes as a compile time constant.
   };

   //! Set up with a key of all 0s.
   AES256() {
      const char key[32] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                             0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
      setKey(key);
   }
   //! \c key MUST point at at least 32 bytes (256 bits) of data to use as a key.
   AES256(void *key) {
      setKey(key);
   }

   /** \brief Set the key to a new value.
    * @param key This MUST point to at least 32 byts (256 bits) of data to use as the key.
    */
   void setKey(const void *key);

   /** \brief Encrypt some data using AES
    * @param indata The data to encrypt, must  point at 16 bytes (128 bits) of data to transform
    * @param outdata Where encrypted data is stored, must  point at 16 bytes (128 bits) of storage
    */
   void encrypt(const void *indata, void *outdata) const;

   /** \brief Decrypt some data using AES
    * @param indata The data to decrypt, must  point at 16 bytes (128 bits) of data to transform
    * @param outdata Where decrypted data is stored, must  point at 16 bytes (128 bits) of storage
    */
   void decrypt(const void *indata, void *outdata) const;

 private:
   union context_t {
      uint32_t align;
      uint8_t data[sizeof(uint32_t) * 68];
   };
   context_t enc_context_;
   context_t dec_context_;
};

} // namespace pract_crypto
} // namespace eh

#endif
