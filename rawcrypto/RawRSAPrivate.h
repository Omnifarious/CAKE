#ifndef _EHCRYPT_RawRSAPrivate_H_  // -*-c++-*-

#define _EHCRYPT_RawRSAPrivate_H_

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
   Impl * const pimpl_;

   void initPQ(const octet_string &p, const octet_string &q);
};

} // namespace pract_crypto
} // namespace eh

#endif
