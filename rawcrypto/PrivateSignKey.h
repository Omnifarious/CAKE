#ifndef _EHCRYPT_PrivateSignKey_H_  // -*-c++-*-

#define _EHCRYPT_PrivateSignKey_H_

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

/** \class PrivateSignKey
 * \brief An interface class for creating public key based digital signatures
*/
class PrivateSignKey
{
 public:
   //! Empty constructor for abstract base
   PrivateSignKey() {}
   //! Virtual destructor for abstract base
   virtual ~PrivateSignKey() {}

   //! How many bits does the key have?
   virtual unsigned int keyBits() const = 0;

   //! How many bits can this key sign?
   virtual unsigned int maxSignatureBits() const = 0;

   /** \brief Create a digital signature
    * @param msgid Some way (often a hash) to uniquely and unforgeably identify the message being signed.
    * @return The raw signature data.
    *
    * If <code>msgid</code> contains more than maxSignatureBits(), the result is
    * undefined.
    */
   virtual const octet_string createSignature(const octet_string &msgid) const = 0;

 private:
   // Make these private like a good abstract base class should.
   PrivateSignKey(const PrivateSignKey &);
   const PrivateSignKey &operator =(const PrivateSignKey &);
};

} // namespace crypto
} // namespace eh

#endif
