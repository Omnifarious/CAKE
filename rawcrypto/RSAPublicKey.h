#ifndef _EHCRYPT_RSAPublicKey_H_  // -*-c++-*-

#define _EHCRYPT_RSAPublicKey_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "PublicEncryptKey.h"
#include "PublicSignKey.h"
#include "cryptotypes.h"

namespace eh {
namespace crypto {
namespace rsa {

/** \class PublicParameters
 * \brief An interface class for fetching the public parameters of an RSA key.
 */
class PublicParameters
{
 public:
   //! Empty constructor for abstract base
   PublicParameters() {}
   //! Virtual destructor for abstract base
   virtual ~PublicParameters() {}

   //! Get the parameter n, which is p * q
   virtual const octet_string getN() const = 0;
   //! Get the parameter e
   virtual unsigned int getE() const = 0;

 private:
   PublicParameters(const PublicParameters &);
   const PublicParameters &operator =(const PublicParameters &);
};

/** \class PublicEncryptKey
 * \brief An RSA public key used for encryption.
 */
class PublicEncryptKey : public crypto::PublicEncryptKey,
                         public PublicParameters
{
 public:
   //! Empty constructor for abstract base
   PublicEncryptKey() {}

   virtual unsigned int keyBits() const = 0;
   virtual unsigned int maxEncryptBits() const = 0;
   virtual const octet_string encryptBits(const octet_string &bits) const = 0;

   virtual const octet_string getN() const = 0;
   virtual unsigned int getE() const = 0;

 private:
   // Make these private like a good abstract base class should.
   PublicEncryptKey(const PublicEncryptKey &);
   const PublicEncryptKey &operator =(const PublicEncryptKey &);
};

/** \class PublicSignKey
 * \brief An RSA public key used for verifying digital signatures.
*/
class PublicSignKey : public crypto::PublicSignKey,
                      public PublicParameters
{
 public:
   //! Empty constructor for abstract base
   PublicSignKey() {}

   virtual unsigned int keyBits() const = 0;
   virtual unsigned int maxSignatureBits() const = 0;
   virtual bool verifySignature(const octet_string &expected,
                                const octet_string &signature) const = 0;

   virtual const octet_string getN() const = 0;
   virtual unsigned int getE() const = 0;

 private:
   // Make these private like a good abstract base class should.
   PublicSignKey(const PublicSignKey &);
   const PublicSignKey &operator =(const PublicSignKey &);
};

} // namespace rsa
} // namespace crypto
} // namespace eh

#endif
