#ifndef _EHCRYPT_RawRSAPrivate_H_  // -*-c++-*-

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

#define _EHCRYPT_RawRSAPrivate_H_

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

class PRNG;

class RawRSAPrivate
{
 public:
   RawRSAPrivate(const octet_string &p, const octet_string &q,
                 const octet_string &d_sign, const octet_string &d_decrypt);
   RawRSAPrivate(const octet_string &p, const octet_string &q);
   virtual ~RawRSAPrivate();

   unsigned int keyBits() const {
      return keybits_;
   }
   const octet_string getP() const;
   const octet_string getQ() const;
   const octet_string getN() const;
   const octet_string getSignD() const;
   const octet_string getDecryptD() const;

   const octet_string createSignature(const octet_string &signed_data) const;
   const octet_string decryptData(const octet_string &data) const;

   //! Create the public key associated with this private key.
   RawRSAPublic *newPublic() const;

   //! Create a new private key from a source of random numbers.
   static RawRSAPrivate *newRandomKey(PRNG &prng);

 private:
   class Impl;
   unsigned int keybits_;
   const ::std::auto_ptr<Impl> pimpl_;

   void initPQ(const octet_string &p, const octet_string &q);

   // Hide these away to avoid copies.
   RawRSAPrivate(const RawRSAPrivate &);
   const RawRSAPrivate &operator =(const RawRSAPrivate &);
};

} // namespace pract_crypto
} // namespace eh

#endif
