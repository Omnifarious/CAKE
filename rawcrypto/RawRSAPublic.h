#ifndef _EHCRYPT_RawRSAPublic_H_  // -*-c++-*-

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

#define _EHCRYPT_RawRSAPublic_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "cryptotypes.h"
#include <memory>

namespace eh {
namespace pract_crypto {

class RawRSAPublic
{
 public:
   //! Construct one from a string of digits that's supposedly the product of two large primes.
   explicit RawRSAPublic(const octet_string &n);
   //! virtual destructor just in case we're a base class.
   virtual ~RawRSAPublic();

   unsigned int keyBits() const {
      return keybits_;
   }
   const octet_string getN() const;
   unsigned long int getSignE() const {
      return 3U;
   }
   unsigned long int getEncryptE() const {
      return 5U;
   }

   const octet_string decryptSignature(const octet_string &signature) const;
   const octet_string encryptData(const octet_string &data) const;

 private:
   class Impl;
   unsigned int keybits_;
   const ::std::auto_ptr<Impl> pimpl_;

   // Hide these away to avoid copies.
   RawRSAPublic(const RawRSAPublic &);
   const RawRSAPublic &operator =(const RawRSAPublic &);
};

} // namespace pract_crypto
} // namespace eh

#endif
