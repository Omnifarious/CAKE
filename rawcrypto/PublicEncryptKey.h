#ifndef _EHCRYPT_PublicEncryptKey_H_  // -*-c++-*-

#define _EHCRYPT_PublicEncryptKey_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "cryptotypes.h"

namespace eh {
namespace crypto {

/** \class PublicEncryptKey
 * \brief An interface class for public keys capable of encrypting information.
 */
class PublicEncryptKey
{
 public:
   //! Empty constructor for abstract base
   PublicEncryptKey() {}
   //! Virtual destructor for abstract base
   virtual ~PublicEncryptKey() {}

   //! How many bits does the key have?
   virtual unsigned int keyBits() const = 0;

   //! How many bits can this key encrypt?
   virtual unsigned int maxEncryptBits() const = 0;

   /** \brief Encrypt a string of raw octets.
    * @param bits The bits to encrypt,  must contain maxEncryptBits() or fewer bits.
    * @return The encrypted bits.
    *
    * If <code>bits</code> contains more than maxSignatureBits(), the result is
    * undefined.
    */
   virtual const octet_string encryptBits(const octet_string &bits) const = 0;

 private:
   // Make these private like a good abstract base class should.
   PublicEncryptKey(const PublicEncryptKey &);
   const PublicEncryptKey &operator =(const PublicEncryptKey &);
};

} // namespace crypto
} // namespace eh

#endif
