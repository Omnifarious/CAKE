#ifndef _EHCRYPT_RSAPrivateKey_H_  // -*-c++-*-

#define _EHCRYPT_RSAPrivateKey_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "PrivateDecryptKey.h"
#include "PrivateSignKey.h"
#include "cryptotypes.h"

namespace eh {
namespace crypto {
namespace rsa {

/** \class PrivateParameters
 * \brief An interface class for fetching the private parameters of an RSA key.
 */
class PrivateParameters
{
 public:
   //! Empty constructor for abstract base
   PrivateParameters() {}
   //! Virtual destructor for abstract base
   virtual ~PrivateParameters() {}

   //! Get the parameter p, which is one of the two primes.
   virtual const octet_string getP() const = 0;
   //! Get the parameter q which is the other of the two primes
   virtual const octet_string getQ() const = 0;
   //! Get the parameter d, which is the multiplicative inverse of E mod N from PublicParameters
   virtual unsigned int getD() const = 0;

 private:
   PrivateParameters(const PrivateParameters &);
   const PrivateParameters &operator =(const PrivateParameters &);
};

/** \class PrivateDecryptKey
 * \brief An interface class for RSA private keys capable of decrypting information.
 */
class PrivateDecryptKey : public crypto::PrivateDecryptKey,
                          public PrivateParameters
{
 public:
   //! Empty constructor for abstract base
   PrivateDecryptKey() {}

   virtual unsigned int keyBits() const = 0;
   virtual unsigned int maxDecryptBits() const = 0;
   virtual const octet_string decryptBits(const octet_string &bits) const = 0;

   virtual const octet_string getP() const = 0;
   virtual const octet_string getQ() const = 0;
   virtual unsigned int getD() const = 0;

 private:
   // Make these private like a good abstract base class should.
   PrivateDecryptKey(const PrivateDecryptKey &);
   const PrivateDecryptKey &operator =(const PrivateDecryptKey &);
};

/** \class PrivateSignKey
 * \brief An interface class for creating RSA public key based digital signatures
*/
class PrivateSignKey : public crypto::PrivateSignKey,
                       public PrivateParameters
{
 public:
   //! Empty constructor for abstract base
   PrivateSignKey() {}

   virtual unsigned int keyBits() const = 0;
   virtual unsigned int maxSignatureBits() const = 0;
   virtual const octet_string createSignature(const octet_string &msgid) const = 0;

   virtual const octet_string getP() const = 0;
   virtual const octet_string getQ() const = 0;
   virtual unsigned int getD() const = 0;

 private:
   // Make these private like a good abstract base class should.
   PrivateSignKey(const PrivateSignKey &);
   const PrivateSignKey &operator =(const PrivateSignKey &);
};

} // namespace rsa
} // namespace crypto
} // namespace eh

#endif
