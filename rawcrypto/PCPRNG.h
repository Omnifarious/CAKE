#ifndef _EHCRYPTO_PCPRNG_H_  // -*-c++-*-

/* CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
 * Copyright (C) 2003 Eric M. Hopper <hopper@omnifarious.org>
 *
 *   This program is free software; you can redistribute it and/or modify it
 *   under the terms of the GNU Lesser General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or (at your
 *   option) any later version.
 *
 *   This program is distributed in the hope that it will be useful, but WITHOUT
 *   ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 *   FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 *   License for more details.
 *
 *   You should have received a copy of the GNU Lesser General Public License
 *   along with this program; if not, write to the Free Software Foundation,
 *   Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */

#define _EHCRYPTO_PCPRNG_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "cryptotypes.h"
#include <stddef>

namespace eh {
namespace pract_crypto {

/** \brief PRNG = Psuedo Random Number Generator, in this case, a cryptographically secure one.
 *
 * A random generator that should be a good random number generator for
 * cryptographic quantities.  This means that not only should it's output be
 * free of statistical artifacts, but it should also be unpredictable, even if
 * someone can observe a long string of values that it produces.
 *
 * Additionally, it should be able to automatically periodically reseed itself
 * from a source of random data that an attacker can't predict.
 *
 * Also, various algorithms require that the generator always produce the same
 * sequence after being given a certain starting seed value.  In order for this
 * to work, the ability to reseed itself needs to be an option instead of a
 * requirement.
*/
class PRNG
{
 public:
   //! Empty constructor for an abstract base.
   PRNG() { }
   //! Empty virtual destructor for an abstract base.
   virtual ~PRNG() { }

   virtual const octet_string generateRandomBits(::std::size_t numbits) = 0;

   static PRNG &globalPRNG();
};

} // namespace crypto
} // namespace eh

#endif
