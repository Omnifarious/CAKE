#ifndef _EHCRYPT_PCRSAPublic_H_  // -*-c++-*-

#define _EHCRYPT_PCRSAPublic_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "RSAPublicKey.h"

namespace eh {
namespace crypto {
namespace pract_crypto {
namespace priv_ {

/** \brief Thunk class to seperate out the RSA signing exponent from the
 * encryption exponent in the derived class.
 */
class SignKeyThunk : public crypto::rsa::PublicSignKey {
 public:
   //! Return the RSA signing exponent
   unsigned int getSignE() const     { return 3; }

 private:
   virtual unsigned int getE() const { return getSignE(); }
};

/** \brief Thunk class to seperate out the RSA signing exponent from the
 * encryption exponent in the derived class.
 */
class EncryptKeyThunk : public crypto::rsa::PublicEncryptKey {
 public:
   //! Return the RSA encryption exponent
   unsigned int getEncryptE() const     { return 5; }

 private:
   virtual unsigned int getE() const { return getEncryptE(); }
};

} // namespace priv_

/** \brief An RSA public key for signing and encryption using implementation ideas suggested in Practical Cryptography.
*/
class PublicKey : public priv_::SignKeyThunk, public priv_::EncryptKeyThunk
{
 public:
   //! Create a key from it's public modulo value.
   PublicKey(const octet_string &n);
   //! It destroys it, what more can you say?
   virtual ~PublicKey();

   virtual unsigned int keyBits () const {
      return keybits_;
   }
   virtual const octet_string getN() const;
   unsigned int getSignE() const {
      return priv_::SignKeyThunk::getSignE();
   }
   unsigned int getEncryptE() const {
      return priv_::EncryptKeyThunk::getEncryptE();
   }

   /** \brief Create a symmetric key and encrypt it using this public key.
    *
    * @param bits IN: How many bits is the symmetric key supposed to have?
    * @param key OUT: The symmetric key value created.
    * @param encrypted_key OUT: <code>key</code> encrypted with the public key.
    *
    * Internally this actually creates a random bitstring, then encrypts that
    * bitstring using the public key, then hashes the bitstring to produce the
    * symmetric key.  The other side will be expected to decrypt the bitstring,
    * then hash it to obtain the symmetric key.
    */
   virtual void createSymmetricKey(unsigned int bits,
                                   octet_string &key,
                                   octet_string &encrypted_key) const;

   /** \brief Create a digital signature using the algorithm from Practical Cryptography
    * @param msgid A hash of the message who's signature is to be verified.
    * @param signature The signature data to be check the msgid against.
    * @return true if the signature matches, false otherwise.
    *
    * This differs from verifySignature (hidden in this class) in that it uses
    * the algorithm from Practical Cryptography.  This uses the
    * <code>msgid</code> as a seed for a cryptographically secure random number
    * generator, then generates a random number and verifies that
    * <code>signature</code> decrypts (using the public signature exponent) to
    * the same random number.
    */
   bool verifySignature_PC(const octet_string &msgid,
                           const octet_string &signature) const;

 private:
   class Impl;
   unsigned int keybits_;
   Impl * const pimpl_;

   virtual unsigned int maxSignatureBits() const {
      return keybits_ - 1;
   }
   virtual bool verifySignature(const octet_string &expected,
                                const octet_string &signature) const;
   virtual unsigned int maxEncryptBits() const {
      return keybits_ - 1;
   }
   virtual const octet_string encryptBits(const octet_string &bits) const;

   // Make these private like most classes with virtual functions should.
   PublicKey(const PublicKey &);
   const PublicKey &operator =(const PublicKey &);
};

} // namespace pract_crypto
} // namespace crypto
} // namespace eh

#endif
