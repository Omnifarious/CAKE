#ifndef _EHCRYPTO_cryptotypes_H_  // -*-c++-*-

#define _EHCRYPTO_cryptotypes_H_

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

/** A list of 8 bit values, generally a typedef for the STL string type.
 *
 * This type is used to hold a long string of bits as a string of characters,
 * each character holding one octet (i.e. 8 bits).  Bits in the string are
 * always most-significant-bit first.  The last bit of the string always
 * contains the least significant bit of the whole string.
 *
 * The first byte of the string should never be <code>'\\0'</code>.
 *
 * For example, here are a few example numbers, their bit strings and the
 * characters used to hold them.
 * - <code>value: 0 bits: 0 string: ""</code>
 * - <code>value: 1 bits: 1 string: "\x01"</code>
 * - <code>value: 255 bits:1111 11118 string: "\xff"</code>
 * - <code>value: 257: bits: 1 0000 0001  string: "\x01\x01"</code>
 * - <code>value: 32767 bits: 111 1111 1111 1111  string: "\x7f\xff"</code>
 *
 * The count of the number of bits in the string shall start at the first 1 bit
 * in the string, counting bits until the last bit in the string is reached.
*/
typedef ::std::string octet_string;

class PublicEncryptKey;
class PublicSignKey;
class PrivateDecryptKey;
class PrivateSignKey;

} // namespace crypto
} // namespace eh

#endif
