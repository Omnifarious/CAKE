#ifndef _EHCRYPT_PrivateKey_H_  // -*-c++-*-

#define _EHCRYPT_PrivateKey_H_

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

class PrivateKey
{
   typedef ::std::string string;
 public:
   virtual ~PrivateKey() {}

   //! How many bits can this key decrypt?
   virtual unsigned int maxDecryptBits() = 0;

   /** \brief Decrypt the string of raw octets.
    * The return value, and string to decrypt are treated as a list of raw
    * octets in MSB first order.  If maxDecryptBits() does not evenly divide
    * into octets (for example, if it is 9), the spare 0 bits occur at the
    * beginning of the first octet of the string.
    *
    * Any extra bits at the front of the <code>bits</code> parameter are thrown
    * away.
    *
    * @param bits The bits to decrypt, read the function description for precise details.
    * @retval bits The decrypted bits.
    */
   virtual const string decryptBits(const string &bits) = 0;

   //! How many bits can this key sign?
   virtual unsigned int maxSignatureBits() = 0;

   /** \brief Create a digital signature
    * <code>msgid</code> is treated as a list of octets in MSB first order.  The
    * total number of bits in the octets must not exceed maxSignatureBits().  If
    * maxSignatureBits() does not evenly divide into octets (for example, it is
    * 14), the first octet in each string must begin with 0 bits until the first
    * relevant bit.
    *
    * For example, if maxSignatureBits() is 14, and the msgid bit pattern is
    * <code>11 0111 0100 0110</code>, msgid would contain two bytes, <code>\x37
    * \x46</code> having the bit pattern <code>0011 0111 0100 0110</code>.
    *
    * @param msgid Some way to uniquely and unforgeably identify the message being signed.
    * @retval The signature information.
    */
   virtual const string createSignature(const string &msgid) = 0;
};
};


} // namespace crypto
} // namespace eh

#endif
