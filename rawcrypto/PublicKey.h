#ifndef _EHCRYPT_PublicKey_H_  // -*-c++-*-

#define _EHCRYPT_PublicKey_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include <string>

namespace eh {
namespace crypto {

class PublicKey
{
   typedef ::std::string string;
 public:
   virtual ~PublicKey() {}

   //! How many bits can this key encrypt?
   virtual unsigned int maxEncryptBits() = 0;

   /** \brief Encrypt the string of raw octets.
    * The return value, and string to encrypt are treated as a list of raw
    * octets in MSB first order.  If maxEncryptBits() does not evenly divide
    * into octets (for example, if it is 9), the spare 0 bits occur at the
    * beginning of the first octet of the string.
    *
    * Any extra bits at the front of the <code>bits</code> parameter are thrown
    * away.
    *
    * @param bits The bits to encrypt, read the function description for precise details.
    * @retval bits The encrypted bits.
    */
   virtual const string encryptBits(const string &bits) = 0;

   //! How many bits can this key sign?
   virtual unsigned int maxSignatureBits() = 0;

   /** \brief Check that a digital signature is correct.
    * Both parameters are treated as a list of octets in MSB first order.  The
    * total number of bits in the octets must not exceed maxSignatureBits().  If
    * maxSignatureBits() does notevenly divide into octets (for example, it is
    * 14), the first octet in each string must begin with 0 bits until the first
    * relevant bit.
    *
    * For example, if maxSignatureBits() is 14, and the expected bit pattern is
    * <code>11 0111 0100 0110</code>, expected would contain two bytes,
    * <code>\x37 \x46</code> having the bit pattern <code>0011 0111 0100
    * 0110</code>.
    *
    * @param expected The expected value of the signature, like the hash of the signed text.
    * @param signature The raw signature data to be checked against expected
    * @retval true if the signatures match, false otherwise.
    */
   virtual bool verifySignature(const string &expected,
                                const string &signature) = 0;
};

} // namespace crypto
} // namespace eh

#endif
