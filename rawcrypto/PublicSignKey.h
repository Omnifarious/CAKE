#ifndef _EHCRYPT_PublicSignKey_H_  // -*-c++-*-

#define _EHCRYPT_PublicSignKey_H_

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

/** \class PublicSignKey
 * \brief An interface class for verifying public key based digital signatures
*/
class PublicSignKey
{
 public:
   //! Empty constructor for abstract base
   PublicSignKey() {}
   //! Virtual destructor for abstract base
   virtual ~PublicSignKey() {}

   //! How many bits does the key have?
   virtual unsigned int keyBits() const = 0;

   //! How many bits can this key sign?
   virtual unsigned int maxSignatureBits() const = 0;

   /** \brief Check that a digital signature is correct.
    * @param expected The expected value of the signature, like the hash of the signed text.
    * @param signature The raw signature data to be checked against expected
    * @return true if the signatures match, false otherwise.
    *
    * If <code>expected</code> contains more than maxSignatureBits(), the result
    * is undefined.
    */
   virtual bool verifySignature(const octet_string &expected,
                                const octet_string &signature) const = 0;

 private:
   // Make these private like a good abstract base class should.
   PublicSignKey(const PublicSignKey &);
   const PublicSignKey &operator =(const PublicSignKey &);
};

} // namespace crypto
} // namespace eh

#endif
