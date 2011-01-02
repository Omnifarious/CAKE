#ifndef _EHCRYPT_RawRSAPublic_H_  // -*-c++-*-

/* This file is part of BirthdayCAKE - Key Addressed Crypto
 * Encapsulation reference protocol implementation
 *
 * Copyright 2003-2010  Eric M. Hopper  <hopper@omnifarious.org>
 *
 * BirthdayCAKE is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.  BirthdayCAKE is distributed in the
 * hope that it will be useful, but WITHOUT ANY WARRANTY; without even
 * the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
 * PURPOSE.  See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with BirthdayCAKE.  If not, see <http://www.gnu.org/licenses/>.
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
