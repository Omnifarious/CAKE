#ifndef _EHCRYPT_PrivateDecryptKey_H_  // -*-c++-*-

#define _EHCRYPT_PrivateDecryptKey_H_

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

/** \class PrivateDecryptKey
 * \brief An interface class for private keys capable of decrypting information.
 */
class PrivateDecryptKey
{
 public:
   //! Empty constructor for abstract base
   PrivateDecryptKey() {}
   //! Virtual destructor for abstract base
   virtual ~PrivateDecryptKey() {}

   //! How many bits does the key have?
   virtual unsigned int keyBits() const = 0;

   //! How many bits can this key decrypt?
   virtual unsigned int maxDecryptBits() const = 0;

   /** \brief Decrypt the string of raw octets.
    * @param bits The bits to decrypt.
    * @return The decrypted bits.
    *
    * If <code>bits</code> has more bits than maxDecryptBits(), then the result is undefined.
    *
    * Also note that this does no verification whatsoever.  If someone flips a
    * bit of your encrypted data, this function won't detect it.
    */
   virtual const octet_string decryptBits(const octet_string &bits) const = 0;

 private:
   // Make these private like a good abstract base class should.
   PrivateDecryptKey(const PrivateDecryptKey &);
   const PrivateDecryptKey &operator =(const PrivateDecryptKey &);
};


} // namespace crypto
} // namespace eh

#endif
