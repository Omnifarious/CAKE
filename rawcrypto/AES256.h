#ifndef _EHCRYPT_AES256_H_  // -*-c++-*-

#define _EHCRYPT_AES256_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include <stdint.h>

namespace eh {
namespace pract_crypto {

class AES256
{
 public:
   enum {
      blocksize = 16,  //!< Algorithm blocksize in bytes as a compile time constant.
      keysize = 32 //!< Algorithm keysize in bytes as a compile time constant.
   };

   //! Set up with a key of all 0s.
   AES256() {
      const char key[32] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                             0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
      setKey(key);
   }
   //! \c key MUST point at at least 32 bytes (256 bits) of data to use as a key.
   AES256(void *key) {
      setKey(key);
   }

   /** \brief Set the key to a new value.
    * @param key This MUST point to at least 32 byts (256 bits) of data to use as the key.
    */
   void setKey(const void *key);

   /** \brief Encrypt some data using AES
    * @param indata The data to encrypt, must  point at 16 bytes (128 bits) of data to transform
    * @param outdata Where encrypted data is stored, must  point at 16 bytes (128 bits) of storage
    */
   void encrypt(const void *indata, void *outdata) const;

   /** \brief Decrypt some data using AES
    * @param indata The data to decrypt, must  point at 16 bytes (128 bits) of data to transform
    * @param outdata Where decrypted data is stored, must  point at 16 bytes (128 bits) of storage
    */
   void decrypt(const void *indata, void *outdata) const;

 private:
   union context_t {
      uint32_t align;
      uint8_t data[sizeof(uint32_t) * 68];
   };
   context_t enc_context_;
   context_t dec_context_;
};

} // namespace pract_crypto
} // namespace eh

#endif
