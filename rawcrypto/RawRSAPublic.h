#ifndef _EHCRYPT_RawRSAPublic_H_  // -*-c++-*-

#define _EHCRYPT_RawRSAPublic_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "cryptotypes.h"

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

   const octet_string encryptData(const octet_string &data) const;
   const octet_string decryptSignature(const octet_string &signature) const;

 private:
   class Impl;
   unsigned int keybits_;
   Impl * const pimpl_;

   // Hide these away to avoid copies.
   RawRSAPublic(const RawRSAPublic &);
   const RawRSAPublic &operator =(const RawRSAPublic &);
};

} // namespace pract_crypto
} // namespace eh

#endif
